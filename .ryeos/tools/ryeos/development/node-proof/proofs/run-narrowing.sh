#!/usr/bin/env bash
# ryeos:signed:2026-12-31T15:58:03Z:4ea2da1665c0ec127ca9ac533058cb31172e495bac1a011992e418bed1f0ef4f:ed25519.Ju7N4G7TaD3gNAddMnIkKxOk4Q8uq2UJhDntimFnL8QoGsRQ1PfPkXVfDM3Av9mziuEh+e9zjhsz+sVRzVCeBg==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# A run whose owner's grant narrows while it runs, on a real node, under each
# setting of `authority_change.run_on_grant_narrowing`. `owner` holds a
# three-step graph's launch capabilities through role `member`; step 1 is a
# tool that waits for a release file, so the grant can be narrowed while step
# 1 runs. A running node narrows a grant by an act, and the proof uses two:
# under at_once the operator's `identity/end-grant` ends `owner`'s grant now
# (role `member` names no leaver role, so it then holds nothing; an ended
# grant is never changed again); under next_step key `b` holds the same
# capabilities directly in a grant that expires a minute after it is made,
# and the operator's `identity/renew-key` act restores it. Key `c`, with an
# unchanging grant, runs the at_once cancel.
#   1. at_once (the shipped setting): the run stops now, step 1 still
#      unreleased, and is cancelled; its chain records `run_stopped` with
#      reason owner_grant_narrowed and when now; step 2 never starts.
#   2. under at_once, a key without the cancel capability is refused naming
#      it, and the operator's cancel stops a held run at once.
#   3. `ryeos node policy-apply authority_change` sets next_step.
#   4. next_step: narrowed while step 1 runs, step 1 finishes and the run
#      stops before step 2 (`run_stopped` when before_step, naming step 2's
#      tool); its segment settles continued, not failed; step 2 does not start
#      while b's grant has expired. Once it is renewed the run resumes
#      at step 2 (`run_resumed` once) and completes, each step run once.
#   5. under next_step, the same cancel answers as in 2.
#
# Reads NODE_PROOF_1_APP_ROOT, NODE_PROOF_RYEOS and NODE_PROOF_LOGS. Writes its
# transcript to $NODE_PROOF_LOGS/run-narrowing.txt.

set -euo pipefail
export LC_ALL=C

app_root="${NODE_PROOF_1_APP_ROOT:?NODE_PROOF_1_APP_ROOT is not set}"
ryeos="${NODE_PROOF_RYEOS:?NODE_PROOF_RYEOS is not set}"
logs="${NODE_PROOF_LOGS:?NODE_PROOF_LOGS is not set}"
[[ -x "$ryeos" ]] || { printf 'no ryeos binary at %s\n' "$ryeos" >&2; exit 2; }
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(git -C "$here" rev-parse --show-toplevel)"
transcript="$logs/run-narrowing.txt"
: >"$transcript"

note() { printf '%s\n' "$*" | tee -a "$transcript"; }
failed=0
pass() { note "PASS $*"; }
fail_check() { note "FAIL $*"; failed=1; }
op() { RYEOS_APP_ROOT="$app_root" timeout 300 "$ryeos" "$@" </dev/null; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
# shellcheck source=../lib/member.sh
. "$here/../lib/member.sh"

json_of() { python3 -I -c 'import json,sys; print(json.dumps(dict(zip(sys.argv[1::2], sys.argv[2::2]))))' "$@"; }

note "run narrowing: a run whose owner's grant narrows, under at_once and next_step"
note "commit: $(git -C "$repo" rev-parse HEAD); run: ${GITHUB_RUN_ID:-local}/${GITHUB_RUN_ATTEMPT:-1}"
note "node: $app_root"

# The release file lies outside the project: step 1 runs on the project, and
# a launch's parameters may not name a path inside it.
gate="$work/gate"
release="$gate/release"
install -d "$gate"

project="$work/project"
install -d "$project/.ryeos/tools/runstop" "$project/.ryeos/graphs"
cat >"$project/.ryeos/tools/runstop/hold.yaml" <<YAML
category: runstop
executor_id: "@subprocess"
execution_protocol: "protocol:ryeos/core/opaque"
effects: live
config:
  command: /bin/sh
  args: ['-c', ': >"$gate/started"; i=0; while [ ! -f "$release" ] && [ \$i -lt 1500 ]; do sleep 0.2; i=\$((i+1)); done; echo run-narrowing-one']
YAML
for step in two three; do
    cat >"$project/.ryeos/tools/runstop/$step.yaml" <<YAML
category: runstop
executor_id: "@subprocess"
execution_protocol: "protocol:ryeos/core/opaque"
effects: live
config:
  command: /bin/sh
  args: ['-c', 'echo run-narrowing-$step']
YAML
done
step_one="ryeos.execute.tool.runstop/hold"
step_two="ryeos.execute.tool.runstop/two"
step_three="ryeos.execute.tool.runstop/three"
cat >"$project/.ryeos/graphs/runstop_flow.yaml" <<YAML
category: runstop
version: "1.0.0"
requires:
  capabilities:
    declared:
      - $step_one
      - $step_two
      - $step_three
config:
  start: hold
  nodes:
    hold:
      action:
        item_id: "tool:runstop/hold"
        ref_bindings: {}
        params: {}
      next:
        type: unconditional
        to: two
    two:
      action:
        item_id: "tool:runstop/two"
        ref_bindings: {}
        params: {}
      next:
        type: unconditional
        to: three
    three:
      action:
        item_id: "tool:runstop/three"
        ref_bindings: {}
        params: {}
      next:
        type: unconditional
        to: done
    done:
      node_type: return
YAML
# Each key runs its own registered copy of the project, under its own name.
cp -a "$project" "$work/project-b"
cp -a "$project" "$work/project-c"
for dir in "$project" "$work/project-b" "$work/project-c"; do
    case "$dir" in
        "$project") name=run-narrowing-owner ;;
        *) name="run-narrowing-${dir##*-}" ;;
    esac
    printf 'name: %s\nversion: "0.1.0"\n' "$name" >"$dir/.ryeos/manifest.source.yaml"
    rc=0
    (cd "$dir" && RYEOS_APP_ROOT="$app_root" timeout 180 "$ryeos" sign \
        tool:runstop/hold tool:runstop/two tool:runstop/three graph:runstop_flow --project "$dir" \
        >"$work/sign.out" 2>"$work/sign.err" </dev/null) || rc=$?
    note "ryeos sign (operator key) in $name: exit $rc: $(tr -d '\n' <"$work/sign.out" | cut -c1-200) $(tail -c 300 "$work/sign.err")"
    ((rc == 0)) || { note "FAIL the operator could not sign the project's items"; exit 1; }
    [[ -f "$dir/.ryeos/manifest.yaml" ]] || printf 'name: %s\n' "$name" >"$dir/.ryeos/manifest.yaml"
done

services="ryeos.execute.service.threads/get,ryeos.execute.service.threads/list,ryeos.execute.service.events/replay"
launches="ryeos.execute.graph.runstop_flow,$step_one,$step_two,$step_three,ryeos.read.project.live,ryeos.write.project.live,ryeos.use.vault.operator"
# Only the services go in the token's scopes: what the role gives is what the
# proof narrows.
make_key owner
make_key stranger
make_key b
make_key c
MEMBER_ROLE_NO_HOST_LIMITS=1 member_role "$launches,$services"
# A role a token is minted for must be in the node's authority log.
stopped true || { note "FAIL logging role member"; exit 1; }
admit_member owner "$services"
owner_fp="$(python3 -I -c 'import json,sys; print(json.load(sys.stdin).get("fingerprint",""))' <"$work/owner.claim.json")"
op authorize-client --custody file --public-key "$(public_key_b64 stranger)" \
    --scopes "ryeos.execute.service.threads/list" --label run-narrowing-stranger \
    >"$work/stranger.grant.json" 2>"$work/stranger.grant.err" \
    || { note "FAIL grant for stranger: $(tail -c 400 "$work/stranger.grant.err")"; exit 1; }
fp_of_key() { openssl pkey -in "$work/$1.pem" -pubout -outform DER 2>/dev/null | tail -c 32 | sha256sum | cut -c1-64; }
pid_of() {
    python3 -I - "$1" <<'PY'
import hashlib, json, sys
fp = sys.argv[1].removeprefix("fp:")
solo = json.dumps({"key_fingerprint": fp, "kind": "key", "schema": "ryeos/principal-inception/v1"}, separators=(",", ":"))
print("pid:v1:" + hashlib.sha256(solo.encode()).hexdigest())
PY
}
b_fp="$(fp_of_key b)"
c_fp="$(fp_of_key c)"
register_project() {
    local who dir
    for who in owner b c; do
        case "$who" in
            owner) dir="$project" fp="$owner_fp" ;;
            *) dir="$work/project-$who" fp="$(fp_of_key "$who")" ;;
        esac
        RYEOS_APP_ROOT="$app_root" timeout 120 "$ryeos" project register "$dir" \
            --owner "$(pid_of "$fp")" --app-root "$app_root" --json \
            >>"$work/register.out" 2>>"$work/register.err" </dev/null || return 1
    done
}
# grant_direct NAME LIFETIME_SECS: the operator grants NAME the launch
# capabilities and services directly, for LIFETIME_SECS.
grant_direct() {
    as_key operator identity/authorize-key "$(python3 -I -c '
import json, sys
print(json.dumps({"public_key": "ed25519:" + sys.argv[1], "label": "run-narrowing-" + sys.argv[2],
                  "scopes": sys.argv[3].split(","), "custody": "file", "lifetime_secs": int(sys.argv[4])}))
' "$(public_key_b64 "$1")" "$1" "$launches,$services" "$2")"
}
if stopped register_project; then
    note "projects registered to owner, b and c"
else
    note "FAIL registering the project: $(tail -c 400 "$work/register.err")"
    exit 1
fi

note "c granted: $(grant_direct c 3600 | cut -c1-200)"
end_owner_grant() {
    note "owner's grant ended now: $(as_key operator identity/end-grant "$(json_of fingerprint "${owner_fp#fp:}" ends_at "$(date -u +%Y-%m-%dT%H:%M:%SZ)")" | cut -c1-300)"
}
renew_b() {
    note "b's grant renewed: $(as_key operator identity/renew-key "$(python3 -I -c 'import json,sys; print(json.dumps({"fingerprint": sys.argv[1], "lifetime_secs": 3600}))' "$b_fp")" | cut -c1-300)"
}

thread_id_in() { # FILE: the first thread_id in a JSON answer
    python3 -I - "$1" <<'PY'
import json, sys
def find(value):
    if isinstance(value, dict):
        if isinstance(value.get("thread_id"), str):
            return value["thread_id"]
        value = list(value.values())
    if isinstance(value, list):
        for inner in value:
            found = find(inner)
            if found:
                return found
    return None
try:
    print(find(json.load(open(sys.argv[1]))) or "")
except Exception:
    print("")
PY
}

status_of() { # THREAD: its status as the operator reads it
    python3 -I -c 'import json,sys; s,_,b=sys.argv[1].partition(" "); d=json.loads(b) if s=="200" else {}; t=d.get("thread", d); print(t.get("status",""))' \
        "$(as_key operator threads/get "$(json_of thread_id "$1")")" 2>/dev/null || true
}

# chain ROOT: the events of the chain rooted at ROOT (every segment of the
# run), one per line: "<thread> <type> <json payload>".
chain() {
    as_key operator events/chain_replay "$(python3 -I -c 'import json,sys; print(json.dumps({"chain_root_id": sys.argv[1], "limit": 500}))' "$1")" \
        | python3 -I -c '
import json, sys
status, _, body = sys.stdin.read().partition(" ")
try:
    events = json.loads(body).get("events", []) if status == "200" else []
except Exception:
    events = []
for event in events:
    print(event.get("thread_id", ""), event.get("event_type", ""), json.dumps(event.get("payload", {}), sort_keys=True))
'
}

# spawned RUN TOOL: how many step threads for TOOL the run's chain spawned.
spawned() {
    chain "$1" | awk '$2 == "child_thread_spawned"' | grep -c "runstop/$2" || true
}
# show RUN: the run's status and its chain's last events, for a failure.
show() {
    note "  run $1 status $(status_of "$1"); chain tail: $(chain "$1" | cut -c1-220 | tail -n 10 | tr '\n' '|')"
}

wait_for() { # SECONDS LABEL COMMAND...: poll COMMAND until it succeeds
    local deadline=$((SECONDS + $1)) label="$2"
    shift 2
    while ((SECONDS < deadline)); do
        "$@" && return 0
        sleep 2
    done
    note "timed out after waiting for: $label"
    return 1
}

holding() { [[ "$(spawned "$1" hold)" -ge 1 ]]; }
status_is() { [[ "$(status_of "$1")" == "$2" ]]; }
chain_has() { chain "$1" | grep -q " $2 "; }

launch() { # OUT KEY PROJECT: launch the graph as KEY, in the background; prints its thread id
    rm -f "$release"
    RYEOS_APP_ROOT="$app_root" RYEOS_CLIENT_KEY="$work/$2.pem" timeout 300 "$ryeos" \
        execute graph:runstop_flow --project "$3" --async --no-stream \
        >"$work/$1.out" 2>"$work/$1.err" </dev/null || true
    thread_id_in "$work/$1.out"
}

# cancel_at_once LABEL KEY PROJECT: KEY's held run, a stranger's refused cancel, the
# operator's cancel stopping it at once.
cancel_at_once() { # LABEL KEY PROJECT
    local label="$1" run answer
    run="$(launch "cancel-$label" "$2" "$3")"
    [[ -n "$run" ]] || { fail_check "$label: the launch gave no thread id: $(tail -c 300 "$work/cancel-$label.err")"; return; }
    wait_for 90 "$label: step 1 held" holding "$run" || { fail_check "$label: step 1 never started"; show "$run"; return; }
    answer="$(as_key stranger threads/cancel "$(json_of thread_id "$run")")"
    if [[ "${answer%% *}" == 403 && "$answer" == *threads/cancel* ]]; then
        pass "$label: a key without the cancel capability is refused naming it: ${answer:0:240}"
    else
        fail_check "$label: the stranger's cancel answered ${answer:0:300}"
    fi
    answer="$(as_key operator threads/cancel "$(json_of thread_id "$run")")"
    note "$label: operator cancel: ${answer:0:240}"
    if wait_for 60 "$label: cancelled" status_is "$run" cancelled && [[ ! -f "$release" ]]; then
        pass "$label: the operator's cancel stopped run $run at once, step 1 still unreleased"
    else
        fail_check "$label: run $run status $(status_of "$run") after the operator's cancel"
    fi
}

# 1. at_once, the shipped setting.
policy="$app_root/.ryeos/node/policies/authority_change.yaml"
setting="$(grep -v '^# ryeos:signed:' "$policy" | python3 -I -c 'import sys, yaml; print(yaml.safe_load(sys.stdin).get("run_on_grant_narrowing"))')"
note "shipped run_on_grant_narrowing: $setting"
[[ "$setting" == at_once ]] || fail_check "the shipped setting is $setting, not at_once"
run="$(launch at-once owner "$project")"
note "at_once launch: $run $(tail -c 200 "$work/at-once.err" | tr -d '\n')"
if [[ -n "$run" ]] && wait_for 90 "at_once: step 1 held" holding "$run"; then
    end_owner_grant
    # The end-grant act wakes a recovery pass, which judges every running run.
    if wait_for 200 "at_once: cancelled" status_is "$run" cancelled && [[ ! -f "$release" ]]; then
        stop="$(chain "$run" | awk '$2 == "run_stopped"' | head -1)"
        if [[ "$stop" == *'"reason": "owner_grant_narrowed"'* && "$stop" == *'"when": "now"'* ]]; then
            pass "1. at_once: run $run stopped now and was cancelled, step 1 unreleased: ${stop:0:300}"
        else
            fail_check "1. at_once: run $run cancelled but its run_stopped is: ${stop:-none}"
        fi
    else
        fail_check "1. at_once: run $run was not cancelled at once"
        show "$run"
    fi
    [[ "$(spawned "$run" two)" == 0 ]] && pass "1. at_once: step 2 never started" \
        || fail_check "1. at_once: step 2 started"
else
    fail_check "1. at_once: the run never held at step 1: $(tail -c 300 "$work/at-once.err")"
    [[ -z "$run" ]] || show "$run"
fi

# 2. cancel under at_once.
cancel_at_once "2. at_once cancel" c "$work/project-c"

# 3. next_step, applied the way an operator applies a policy section.
grep -v '^# ryeos:signed:' "$policy" | python3 -I -c '
import json, sys, yaml
body = yaml.safe_load(sys.stdin)
body["run_on_grant_narrowing"] = "next_step"
print(json.dumps(body))
' >"$work/authority_change.json"
apply_next_step() {
    timeout 120 "$ryeos" node policy-apply authority_change "$work/authority_change.json" \
        --app-root "$app_root" --json >"$work/apply.json" 2>"$work/apply.err" </dev/null
}
if stopped apply_next_step; then
    note "3. policy-apply authority_change (next_step): $(tr -d '\n' <"$work/apply.json" | cut -c1-300)"
else
    note "FAIL 3. policy-apply authority_change: $(tail -c 600 "$work/apply.err")"
    exit 1
fi

# 4. next_step.
note "b granted for 60 s: $(grant_direct b 60 | cut -c1-200)"
granted_at=$SECONDS
rm -f "$gate/started"
run="$(launch next-step b "$work/project-b")"
note "next_step launch: $run $(tail -c 200 "$work/next-step.err" | tr -d '\n')"
if [[ -n "$run" ]] && wait_for 90 "next_step: step 1 held" holding "$run"; then
    # b's grant expires while step 1 runs; then step 1 is released.
    while ((SECONDS < granted_at + 65)); do sleep 1; done
    note "b's grant has expired"
    : >"$release"
    if wait_for 90 "next_step: run_stopped" chain_has "$run" run_stopped; then
        stop="$(chain "$run" | awk '$2 == "run_stopped"' | head -1)"
        if [[ "$stop" == *'"reason": "owner_grant_narrowed"'* && "$stop" == *'"when": "before_step"'* && "$stop" == *"$step_two"* ]]; then
            pass "4. next_step: step 1 finished and the run stopped before step 2: ${stop:0:300}"
        else
            fail_check "4. next_step: run_stopped is ${stop:0:400}"
        fi
        sleep 10
        segment="$(status_of "$run")"
        [[ "$segment" == continued ]] && pass "4. next_step: the stopped segment settled continued" \
            || fail_check "4. next_step: the stopped segment is $segment, not continued"
        [[ "$(spawned "$run" two)" == 0 ]] && pass "4. next_step: step 2 does not start while b's grant has expired" \
            || fail_check "4. next_step: step 2 started while b's grant had expired"
        renew_b
        # The renewal wakes a recovery pass, whose resume sweep resumes it.
        if wait_for 300 "next_step: completed" chain_has "$run" graph_completed; then
            events="$(chain "$run")"
            resumed="$(printf '%s\n' "$events" | awk '$2 == "run_resumed"' | wc -l)"
            steps="$(printf '%s\n' "$events" | awk '$2 == "graph_step_started"' | grep -o '"node": "[a-z]*"' | sort | uniq -c | tr -s ' ' | tr '\n' ';')"
            note "4. next_step: run_resumed x$resumed; steps started: $steps"
            if ((resumed == 1)) && [[ "$steps" == *'1 "node": "hold"'* && "$steps" == *'1 "node": "two"'* && "$steps" == *'1 "node": "three"'* ]]; then
                pass "4. next_step: the run resumed at step 2 and completed, each step run once"
            else
                fail_check "4. next_step: resume or step counts are wrong"
            fi
        else
            fail_check "4. next_step: the run did not complete after b's grant was renewed: $(chain "$run" | cut -c1-200 | tail -n 12 | tr '\n' '|')"
        fi
    else
        fail_check "4. next_step: no run_stopped: $(chain "$run" | cut -c1-200 | tail -n 12 | tr '\n' '|')"
        show "$run"
        child="$(chain "$run" | awk '$2 == "child_thread_spawned"' | grep -o '"child_thread_id": "[^"]*"' | head -1 | cut -d'"' -f4)"
        [[ -f "$gate/started" ]] && note "  step 1 saw the gate folder (started marker present)" || note "  step 1 never wrote the gate folder's started marker: the release is not visible to it"
        note "  step 1 thread $child status $(status_of "$child"): $(as_key operator threads/get "$(json_of thread_id "$child")" | cut -c1-600)"
        note "  node log on the run: $(grep -E "${run#T-}|${child#T-}|refus|denied|grant_expired|parked|resume" "$work/node.log" | cut -c1-300 | tail -n 25 | tr '\n' '|')"
        renew_b
    fi
else
    fail_check "4. next_step: the run never held at step 1: $(tail -c 300 "$work/next-step.err")"
    [[ -z "$run" ]] || show "$run"
fi

# 5. cancel under next_step.
cancel_at_once "5. next_step cancel" b "$work/project-b"

if ((failed)); then
    note "run narrowing proof FAILED"
    exit 1
fi
note "run narrowing proof passed"
