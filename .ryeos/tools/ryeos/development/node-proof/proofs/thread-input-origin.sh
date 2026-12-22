#!/usr/bin/env bash
# ryeos:signed:2026-12-18T16:24:20Z:81620a3fc9fc9ad54f4df2686ff20ce2082263d6dc5a873a53fe63d0dcb7870d:ed25519.zlD5p5a8VRkE+vuZdwuasYTAz5ZLOBB6gg0bFk9enCiAkxWO9+j9lXjnYvsPf16IAFjSRFebsB3dg0xZIlilAw==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no ryeos authority.
#
# A thread's inputs are named by what they are, on a real node: the input
# that opens a directive thread carries origin `launch`, and an input sent to
# it while it runs carries origin `input`.
#
# The model is ryeos-chat-stub on 127.0.0.1:8000, the address the shipped
# `local-openai` provider names, so no provider record is written. The stub's
# first reply waits before its first byte, which holds the thread running;
# its second reply is "done". A project the operator signs with `ryeos sign`
# routes the general tier to that provider and holds one directive. Then:
#
#   the operator opens a thread with threads/input (a fresh target)  launched
#   the operator sends one input while it runs                       submitted
#   the thread finishes                                              completed
#   its stored cognition_in events, in order                         launch, input
#   the stub's second request carries the later input's text
#
# Dispatch with extra_packages=ryeos-chat-stub. Runs against node 1 of the
# node-proof workflow. Reads NODE_PROOF_1_APP_ROOT, NODE_PROOF_1_WORK,
# NODE_PROOF_RYEOS, NODE_PROOF_BIN_DIR and NODE_PROOF_LOGS. Writes its
# transcript to $NODE_PROOF_LOGS/thread-input-origin.txt and keeps the stub's
# request record beside it.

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
transcript="$logs/thread-input-origin.txt"
record="$logs/thread-input-origin-stub-requests.jsonl"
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

note "thread input origin: the opening input is launch, a later one is input"
note "commit: $(git -C "$repo" rev-parse HEAD); run: ${GITHUB_RUN_ID:-local}/${GITHUB_RUN_ATTEMPT:-1}"
note "ryeos: $("$ryeos" --version 2>&1 | head -n 1)"

later_text="The colour is teal."

# The stub: the first reply is held 20 s before its first byte, so the
# thread is running when the later input is sent; the second reply is "done".
cat >"$tmp/script.yaml" <<'EOF'
steps:
  - delay_ms: 20000
    text: "Which colour?"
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

# The project: the general tier routed to local-openai, and one directive,
# both signed by the node's operator below.
project="$work/thread-input-origin-project"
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
cat >"$project/.ryeos/directives/proof/origin.md" <<'EOF'
---
name: origin
category: "proof"
description: "thread input origin proof"
model:
  tier: general
---
Answer the operator.
EOF
# A project item is trusted when the node's operator signed it.
printf 'name: thread-input-origin-proof\nversion: "0.1.0"\n' >"$project/.ryeos/manifest.source.yaml"
rc=0
(cd "$project" && RYEOS_APP_ROOT="$app_root" timeout 180 "$ryeos" sign \
    config:ryeos-runtime/model_routing directive:proof/origin --project "$project" \
    >"$tmp/sign.out" 2>"$tmp/sign.err" </dev/null) || rc=$?
note "ryeos sign (operator key): exit $rc: $(tr -d '\n' <"$tmp/sign.out" | cut -c1-300) $(tail -c 300 "$tmp/sign.err")"
((rc == 0)) || { note "FAIL the operator could not sign the project's items"; exit 1; }

# 1. Open the thread.
open_input="$(python3 -I -c 'import json,sys; print(json.dumps({"input": "Begin.", "target": {"kind": "fresh", "item_ref": "directive:proof/origin", "project_path": sys.argv[1], "ref_bindings": {}}}))' "$project")"
rc="$(call threads/input "$open_input")"
note "threads/input (fresh): exit $rc: $(tr -d '\n' <"$tmp/call.out" | cut -c1-400) $(tail -c 400 "$tmp/call.err")"
thread_id="$(field thread_id)"
delivery="$(field delivery)"
if [[ "$rc" == 0 && "$delivery" == launched && -n "$thread_id" ]]; then
    pass "1. the opening input launched thread $thread_id"
else
    fail_check "1. the opening input did not launch a thread (delivery '$delivery')"
    note "thread input origin proof FAILED"
    exit 1
fi

status() {
    call threads/get "$(python3 -I -c 'import json,sys; print(json.dumps({"thread_id": sys.argv[1]}))' "$thread_id")" >/dev/null
    field thread.status
}

# 2. Wait until it runs, then send the later input.
deadline=$((SECONDS + 15))
state="$(status)"
while [[ "$state" != running ]] && ((SECONDS < deadline)); do
    sleep 0.5
    state="$(status)"
done
note "thread status before the later input: $state"
later_input="$(python3 -I -c 'import json,sys; print(json.dumps({"input": sys.argv[2], "target": {"kind": "thread", "thread_id": sys.argv[1]}}))' "$thread_id" "$later_text")"
rc="$(call threads/input "$later_input")"
note "threads/input (thread): exit $rc: $(tr -d '\n' <"$tmp/call.out" | cut -c1-400) $(tail -c 400 "$tmp/call.err")"
if [[ "$rc" == 0 && "$(field delivery)" == submitted && "$(field thread_id)" == "$thread_id" ]]; then
    pass "2. the later input was submitted to the running thread"
else
    fail_check "2. the later input was not submitted to the running thread"
fi

# 3. Wait for the thread to finish.
deadline=$((SECONDS + 180))
state="$(status)"
while [[ "$state" == running || "$state" == created || "$state" == pending || "$state" == queued ]] && ((SECONDS < deadline)); do
    sleep 1
    state="$(status)"
done
if [[ "$state" == completed ]]; then
    pass "3. the thread completed"
else
    fail_check "3. the thread ended '$state', not completed: $(tr -d '\n' <"$tmp/call.out" | cut -c1-600)"
fi

# 4. Its stored input events, in order.
rc="$(call events/replay "$(python3 -I -c 'import json,sys; print(json.dumps({"thread_id": sys.argv[1], "limit": 500}))' "$thread_id")")"
cp "$tmp/call.out" "$tmp/replay.json"
inputs="$(python3 -I - "$tmp/call.out" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1]))
body = doc if "events" in doc else doc.get("result", {})
rows = []
for event in sorted(body.get("events", []), key=lambda e: e.get("chain_seq", 0)):
    if event.get("event_type") != "cognition_in":
        continue
    payload = event.get("payload") or {}
    # Inputs carry an origin; other cognition_in records (the model's own
    # turn context) carry none and are not inputs.
    if "origin" not in payload:
        continue
    parts = payload.get("parts") or [{}]
    rows.append({"origin": payload.get("origin"), "text": parts[0].get("text")})
print(json.dumps(rows))
PY
)" || inputs="[]"
note "events/replay exit $rc; cognition_in in order: $inputs"
if python3 -I - "$inputs" "$later_text" <<'PY'
import json, sys
rows, later = json.loads(sys.argv[1]), sys.argv[2]
sys.exit(0 if [r["origin"] for r in rows] == ["launch", "input"] and "Begin." in (rows[0]["text"] or "") and rows[1]["text"] == later else 1)
PY
then
    pass "4. the stored inputs are launch (the directive's prompt with \"Begin.\") then input (\"$later_text\")"
else
    fail_check "4. the stored inputs are not launch then input with their texts"
fi
# No input is stored a second time, or only, without its origin: across every
# stored cognition_in, the later text is in exactly one, and that one is
# origin input; "Begin." is only ever under origin launch.
if python3 -I - "$tmp/replay.json" "$later_text" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1]))
later = sys.argv[2]
body = doc if "events" in doc else doc.get("result", {})
records = []
for event in body.get("events", []):
    if event.get("event_type") != "cognition_in":
        continue
    payload = event.get("payload") or {}
    text = " ".join(str(part.get("text") or "") for part in payload.get("parts") or [])
    records.append((payload.get("origin"), text))
with_later = [origin for origin, text in records if later in text]
with_begin = [origin for origin, text in records if "Begin." in text]
print("cognition_in holding the later text, by origin:", with_later, "; holding \"Begin.\":", with_begin)
sys.exit(0 if with_later == ["input"] and with_begin and set(with_begin) == {"launch"} else 1)
PY
then
    pass "4b. the later text is stored once, as origin input; \"Begin.\" only as origin launch"
else
    fail_check "4b. an input is stored without its origin, or more than once"
fi

# 5. The stub's second request carries the later input.
requests="$(wc -l <"$record")"
second="$(sed -n 2p "$record")"
note "stub requests recorded: $requests"
if [[ "$requests" -ge 2 ]] && printf '%s' "$second" | grep -qF "$later_text"; then
    pass "5. the stub's second request carries \"$later_text\""
else
    fail_check "5. the stub's second request does not carry the later input: ${second:0:600}"
fi

if ((failed)); then
    note "thread input origin proof FAILED"
    exit 1
fi
note "thread input origin proof passed"
