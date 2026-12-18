#!/usr/bin/env bash
# ryeos:signed:2026-12-18T10:31:52Z:cea95a4bc9eb387810090b6b2a48fde78c03882b4ffb08bc15108319b775c31f:6K28hn9td6p5D2xVjcliUmLiq1wpLM1sLnlMSCWvtcEEfOWUHhaHfT7QHlrZYuwvTn+frovrQ2Tt3+hNPHjVAg==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no ryeos authority.
#
# X-25 acceptance 4 only: online garbage collection on a live node with no
# live persistent session reports an empty parked list, and a turn after it
# still succeeds. (Acceptance 7's held session and its typed
# gc_session_not_parked refusal need a worker fixture that a plain local node
# cannot launch; that half stays open on the row.)
#
#   a directive turn on the node completes (the stub answers "done")
#   service:maintenance/gc answers with parked_sessions == []
#   a second directive turn, after the GC, completes
#
# The model is ryeos-chat-stub on 127.0.0.1:8000, the address the shipped
# `local-openai` provider names. Dispatch with extra_packages=ryeos-chat-stub.
# Runs against node 1 of the node-proof workflow. Reads NODE_PROOF_1_APP_ROOT,
# NODE_PROOF_1_WORK, NODE_PROOF_RYEOS, NODE_PROOF_BIN_DIR and NODE_PROOF_LOGS.
# Writes its transcript to $NODE_PROOF_LOGS/gc-empty-parked.txt.

set -euo pipefail
export LC_ALL=C

app_root="${NODE_PROOF_1_APP_ROOT:?NODE_PROOF_1_APP_ROOT is not set}"
work="${NODE_PROOF_1_WORK:?NODE_PROOF_1_WORK is not set}"
ryeos="${NODE_PROOF_RYEOS:?NODE_PROOF_RYEOS is not set}"
bin_dir="${NODE_PROOF_BIN_DIR:?NODE_PROOF_BIN_DIR is not set: dispatch with extra_packages=ryeos-chat-stub}"
logs="${NODE_PROOF_LOGS:?NODE_PROOF_LOGS is not set}"
[[ -x "$ryeos" ]] || { printf 'no ryeos binary at %s\n' "$ryeos" >&2; exit 2; }
stub="$bin_dir/ryeos-chat-stub"
[[ -x "$stub" ]] || { printf 'no ryeos-chat-stub at %s: dispatch with extra_packages=ryeos-chat-stub\n' "$stub" >&2; exit 2; }
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(git -C "$here" rev-parse --show-toplevel)"
transcript="$logs/gc-empty-parked.txt"
record="$logs/gc-empty-parked-stub-requests.jsonl"
: >"$transcript"
: >"$record"

failed=0
note() { printf '%s\n' "$*" | tee -a "$transcript"; }
pass() { note "PASS $*"; }
fail_check() { note "FAIL $*"; failed=1; }

tmp="$(mktemp -d)"
stub_pid=
cleanup() {
    [[ -z "$stub_pid" ]] || kill "$stub_pid" 2>/dev/null || true
    rm -rf "$tmp"
}
trap cleanup EXIT

# call SERVICE JSON: the operator calls SERVICE. Leaves the answer in
# $tmp/call.out and prints the exit status.
call() {
    local rc=0
    RYEOS_APP_ROOT="$app_root" timeout 120 "$ryeos" execute "service:$1" \
        --no-project --no-stream --input "$2" >"$tmp/call.out" 2>"$tmp/call.err" </dev/null || rc=$?
    printf '%s' "$rc"
}

# field PATH: a dotted path of the JSON answer in $tmp/call.out, also looked
# up under its `result` object; empty when absent.
field() {
    python3 -I - "$tmp/call.out" "$1" <<'PY'
import json, sys
try:
    doc = json.load(open(sys.argv[1]))
except Exception:
    sys.exit(0)
for root in (doc, doc.get("result") if isinstance(doc, dict) else None):
    node = root
    for key in sys.argv[2].split("."):
        node = node.get(key) if isinstance(node, dict) else None
    if node is not None:
        print(node if isinstance(node, str) else json.dumps(node))
        break
PY
}

note "gc empty parked: online GC with no live session, then a turn"
note "commit: $(git -C "$repo" rev-parse HEAD); run: ${GITHUB_RUN_ID:-local}/${GITHUB_RUN_ATTEMPT:-1}"
note "ryeos: $("$ryeos" --version 2>&1 | head -n 1)"

# The stub answers every request "done" at once.
cat >"$tmp/script.yaml" <<'EOF'
steps:
  - text: "done"
  - text: "done"
EOF
"$stub" "$tmp/script.yaml" --port 8000 --record "$record" >"$tmp/stub.log" 2>&1 &
stub_pid=$!
for _ in $(seq 1 50); do
    python3 -I -c 'import socket,sys; s=socket.socket(); s.settimeout(0.2); sys.exit(0 if s.connect_ex(("127.0.0.1", 8000)) == 0 else 1)' && break
    sleep 0.1
done
kill -0 "$stub_pid" 2>/dev/null || { note "FAIL the stub did not stay up: $(tail -n 3 "$tmp/stub.log")"; exit 1; }
note "stub listening on 127.0.0.1:8000 (pid $stub_pid)"

project="$work/gc-empty-parked-project"
rm -rf "$project"
mkdir -p "$project/.ryeos/config/ryeos-runtime" "$project/.ryeos/directives/proof"
cat >"$project/.ryeos/config/ryeos-runtime/model_routing.yaml" <<'EOF'
category: "ryeos-runtime"
tiers:
  general:
    provider: local-openai
    model: stub-model
    context_window: 32000
EOF
cat >"$project/.ryeos/directives/proof/turn.md" <<'EOF'
---
name: turn
category: "proof"
description: "gc empty parked proof"
model:
  tier: general
---
Answer the operator.
EOF
printf 'name: gc-empty-parked-proof\nversion: "0.1.0"\n' >"$project/.ryeos/manifest.source.yaml"
rc=0
(cd "$project" && RYEOS_APP_ROOT="$app_root" timeout 180 "$ryeos" sign \
    config:ryeos-runtime/model_routing directive:proof/turn --project "$project" \
    >"$tmp/sign.out" 2>"$tmp/sign.err" </dev/null) || rc=$?
note "ryeos sign (operator key): exit $rc: $(tr -d '\n' <"$tmp/sign.out" | cut -c1-300) $(tail -c 300 "$tmp/sign.err")"
((rc == 0)) || { note "FAIL the operator could not sign the project's items"; exit 1; }

# run_turn LABEL: open a fresh directive thread and wait for it to finish.
run_turn() {
    local label="$1" input rc thread_id state deadline
    input="$(python3 -I -c 'import json,sys; print(json.dumps({"input": "Begin.", "target": {"kind": "fresh", "item_ref": "directive:proof/turn", "project_path": sys.argv[1], "ref_bindings": {}}}))' "$project")"
    rc="$(call threads/input "$input")"
    note "$label threads/input (fresh): exit $rc: $(tr -d '\n' <"$tmp/call.out" | cut -c1-300) $(tail -c 300 "$tmp/call.err")"
    thread_id="$(field thread_id)"
    if [[ "$rc" != 0 || -z "$thread_id" ]]; then
        return 1
    fi
    deadline=$((SECONDS + 120))
    while ((SECONDS < deadline)); do
        call threads/get "$(python3 -I -c 'import json,sys; print(json.dumps({"thread_id": sys.argv[1]}))' "$thread_id")" >/dev/null
        state="$(field thread.status)"
        [[ "$state" == running || "$state" == created || "$state" == pending || "$state" == queued || -z "$state" ]] || break
        sleep 1
    done
    note "$label thread $thread_id ended: $state"
    [[ "$state" == completed ]]
}

# 1. A turn before the GC completes.
if run_turn "1."; then
    pass "1. a directive turn completed before the GC"
else
    fail_check "1. the first directive turn did not complete"
    note "gc empty parked proof FAILED"
    exit 1
fi

# 2. Online GC with no live session: an empty parked list.
rc="$(call maintenance/gc '{}')"
note "maintenance/gc: exit $rc: $(tr -d '\n' <"$tmp/call.out" | cut -c1-600) $(tail -c 300 "$tmp/call.err")"
parked="$(field parked_sessions)"
if [[ "$rc" == 0 && "$parked" == "[]" ]]; then
    pass "2. service:maintenance/gc answered with parked_sessions []"
else
    fail_check "2. service:maintenance/gc did not answer with an empty parked list (exit $rc, parked '$parked')"
fi

# 3. A turn after the GC succeeds.
if run_turn "3."; then
    pass "3. a directive turn completed after the GC"
else
    fail_check "3. the directive turn after the GC did not complete"
fi

requests="$(wc -l <"$record")"
note "stub requests recorded: $requests"

if ((failed)); then
    note "gc empty parked proof FAILED"
    exit 1
fi
note "gc empty parked proof passed (acceptance 4 only)"
