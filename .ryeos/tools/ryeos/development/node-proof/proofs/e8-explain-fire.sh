#!/usr/bin/env bash
# ryeos:signed:2026-12-18T16:24:19Z:58b3a0a02912016420a00a0947b5ddd704032f94d7091df9fa8d09f93e4e91a8:ed25519.w3ekhO2E1jJ6C8sUMGBUNnE3Ahzr6+XSfx0v0gAvYOZq0jAwEcxSngsVKZAil7LhvK3n5ne5BMxwqB8IaGY7BQ==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no ryeos authority.
#
# `scheduler explain-fire` on a real node. An interval schedule runs the node
# doctor tool; the proof reads a dispatched fire, stops the node for longer
# than the interval, starts it again so the node records a misfire, and runs
# `ryeos scheduler explain-fire` on both fires, quoting the output.
#
# Runs against node 1 of the node-proof workflow (profile core-scheduling).
# Reads NODE_PROOF_1_APP_ROOT, NODE_PROOF_1_WORK, NODE_PROOF_RYEOS and
# NODE_PROOF_LOGS. Writes its transcript to $NODE_PROOF_LOGS/e8-explain-fire.txt.

set -euo pipefail
export LC_ALL=C

app_root="${NODE_PROOF_1_APP_ROOT:?NODE_PROOF_1_APP_ROOT is not set}"
work="${NODE_PROOF_1_WORK:?NODE_PROOF_1_WORK is not set}"
ryeos="${NODE_PROOF_RYEOS:?NODE_PROOF_RYEOS is not set}"
logs="${NODE_PROOF_LOGS:?NODE_PROOF_LOGS is not set}"
[[ -x "$ryeos" ]] || { printf 'no ryeos binary at %s\n' "$ryeos" >&2; exit 2; }
here="$(cd "$(dirname "$0")" && pwd)"
transcript="$logs/e8-explain-fire.txt"
: >"$transcript"

note() { printf '%s\n' "$*" | tee -a "$transcript"; }
op() { RYEOS_APP_ROOT="$app_root" timeout 300 "$ryeos" "$@" </dev/null; }

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

note "E-8 explain-fire proof"
note "ryeos: $("$ryeos" --version 2>&1 | head -n 1)"

mkdir -p "$work/proof-project"
cat >"$tmp/spec.json" <<JSON
{
  "schedule_id": "proof-fire",
  "project_root": "$work/proof-project",
  "item_ref": "tool:ryeos/core/node/doctor",
  "ref_bindings": {},
  "schedule_type": "interval",
  "expression": "10",
  "params": {},
  "timezone": "UTC",
  "misfire_policy": "skip",
  "overlap_policy": "skip",
  "lateness_grace_secs": 1,
  "enabled": true,
  "capabilities": ["ryeos.execute.tool.ryeos/core/node/doctor", "ryeos.read.project.live"],
  "execution_policy": {
    "schema_version": 2,
    "ownership": "daemon_owned",
    "recovery": "restart_recoverable",
    "response": "accepted",
    "target": {"kind": "here"},
    "environment": {"kind": "none"},
    "project": {"kind": "live_direct", "access": "read_only", "child_policy": {"kind": "inherit"}}
  }
}
JSON
op scheduler register --input "$tmp/spec.json" >"$tmp/register.out"
note "registered: $(tr -d '\n' <"$tmp/register.out" | cut -c1-300)"

# Print the fire ids of proof-fire, one per line, with their trigger reason.
fires() {
  op scheduler show fires proof-fire >"$tmp/fires.out"
  python3 -I - "$tmp/fires.out" <<'PY'
import json, sys

def find(node):
    if isinstance(node, dict):
        if isinstance(node.get("fires"), list):
            return node["fires"]
        for value in node.values():
            found = find(value)
            if found is not None:
                return found
    return None

fires = find(json.load(open(sys.argv[1]))) or []
for fire in fires:
    print(fire["fire_id"], fire.get("trigger_reason", "-"))
PY
}

wait_for() {
  local pattern="$1" deadline=$((SECONDS + 120))
  while ((SECONDS < deadline)); do
    if fires >"$tmp/list.txt" && grep -E -q "$pattern" "$tmp/list.txt"; then return 0; fi
    sleep 3
  done
  note "no fire matching $pattern within 120 s"
  cat "$tmp/list.txt" | tee -a "$transcript"
  return 1
}

wait_for ' normal$|dispatch'
dispatched="$(grep -E ' normal$|dispatch' "$tmp/list.txt" | head -n 1 | awk '{print $1}')"
note "dispatched fire: $dispatched"
op scheduler explain-fire "$dispatched" >"$tmp/explain-dispatched.out"
note "explain-fire (dispatched):"
tee -a "$transcript" <"$tmp/explain-dispatched.out"

note "stopping the node for longer than the interval"
"$here/../lib/node-stop.sh" --work "$work"
sleep 25
"$here/../lib/node-start.sh" --work "$work"
note "node started again"

wait_for 'misfire'
misfire="$(grep 'misfire' "$tmp/list.txt" | head -n 1 | awk '{print $1}')"
note "misfire fire: $misfire"
op scheduler explain-fire "$misfire" >"$tmp/explain-misfire.out"
note "explain-fire (misfire):"
tee -a "$transcript" <"$tmp/explain-misfire.out"

python3 -I - "$tmp/explain-dispatched.out" "$tmp/explain-misfire.out" <<'PY' | tee -a "$transcript"
import json, sys

def find(node, key):
    if isinstance(node, dict):
        if key in node:
            return node[key]
        for value in node.values():
            found = find(value, key)
            if found is not None:
                return found
    return None

dispatched = json.load(open(sys.argv[1]))
misfire = json.load(open(sys.argv[2]))
assert find(dispatched, "path_class") == "normal_dispatch", find(dispatched, "path_class")
assert str(find(misfire, "path_class")).startswith("misfire_skip"), find(misfire, "path_class")
assert find(misfire, "thread_id") == "not_recorded", find(misfire, "thread_id")
print("check: dispatched fire is normal_dispatch; misfire fire is a recorded skip with no thread")
PY
note "proof passed"
