#!/usr/bin/env bash
# ryeos:signed:2026-12-24T08:19:57Z:8f839e5394776781dac8ef5d4200499dd196c268cd11766f4cf0a5601202c23b:ed25519.KxJuFYP86rJgd9UikfgGA3dK8gGOOhmtWcS7vdU//6mvBFVHIq0eUaQ4kiAPHcr8+UCVrtD+C6EXFkJUApNZBQ==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# Launches under a grant on a node whose policy has no membership section.
# `launcher` is admitted by token under role `member`, so every capability it
# launches with is held through a role; `bare` is authorized only to read.
# Each launch path runs once by launcher, on node 1:
#   request       launcher runs a tool to completion; bare is refused
#                 capability_missing by the one check of its live grant;
#   callback      launcher opens a directive thread whose model (the chat
#                 stub) calls a project tool, which the directive runtime
#                 starts as a callback child; the thread completes;
#   continuation  launcher sends input to that settled thread; a successor
#                 thread is launched and completes;
#   schedule      launcher registers an interval schedule for a tool; a fire
#                 dispatches it and the fire's thread completes;
#   recovery      launcher starts a restart-recoverable directive launch
#                 whose model calls a sleeping tool; the node is stopped and
#                 started under it; the node recovers the thread under
#                 launcher's grant and it completes, and a new launch by
#                 launcher still runs;
#   route         an `auth: none` launch route (route principal, no grant) of
#                 an installed bundle launches a directive with no model block
#                 whose `model` is bound to a second directive; with the bound directive outside
#                 the route's sealed capability list the launch is refused
#                 ref_binding_unauthorized naming the binding, and a route
#                 whose list carries it launches to completion.
# Last, launcher's own thread list shows each of those threads recorded as
# requested by launcher's key.
#
# Dispatch with extra_packages=ryeos-chat-stub. Reads NODE_PROOF_1_BIND,
# NODE_PROOF_1_APP_ROOT, NODE_PROOF_RYEOS, NODE_PROOF_BIN_DIR and
# NODE_PROOF_LOGS. Writes its transcript to $NODE_PROOF_LOGS/launch-paths.txt
# and keeps the stub's request record beside it.

set -euo pipefail
export LC_ALL=C

bind="${NODE_PROOF_1_BIND:?NODE_PROOF_1_BIND is not set}"
app_root="${NODE_PROOF_1_APP_ROOT:?NODE_PROOF_1_APP_ROOT is not set}"
ryeos="${NODE_PROOF_RYEOS:?NODE_PROOF_RYEOS is not set}"
logs="${NODE_PROOF_LOGS:?NODE_PROOF_LOGS is not set}"
bin_dir="${NODE_PROOF_BIN_DIR:?NODE_PROOF_BIN_DIR is not set: dispatch with extra_packages=ryeos-chat-stub}"
[[ -x "$ryeos" ]] || { printf 'no ryeos binary at %s\n' "$ryeos" >&2; exit 2; }
stub="$bin_dir/ryeos-chat-stub"
[[ -x "$stub" ]] || { printf 'no ryeos-chat-stub at %s: dispatch with extra_packages=ryeos-chat-stub\n' "$stub" >&2; exit 2; }
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(git -C "$here" rev-parse --show-toplevel)"
sign_dev="$repo/.ryeos/tools/ryeos/development/maintainer/lib/sign-dev.sh"
[[ -x "$sign_dev" ]] || { printf 'no signing helper at %s\n' "$sign_dev" >&2; exit 2; }
transcript="$logs/launch-paths.txt"
record="$logs/launch-paths-stub-requests.jsonl"
: >"$transcript"
: >"$record"

note() { printf '%s\n' "$*" | tee -a "$transcript"; }
failed=0
pass() { note "PASS $*"; }
fail_check() { note "FAIL $*"; failed=1; }
op() { RYEOS_APP_ROOT="$app_root" timeout 300 "$ryeos" "$@" </dev/null; }

work="$(mktemp -d)"
stub_pid=
cleanup() {
    [[ -z "$stub_pid" ]] || kill "$stub_pid" 2>/dev/null || true
    rm -rf "$work"
}
trap cleanup EXIT
# shellcheck source=../lib/member.sh
. "$here/../lib/member.sh"

json_of() { python3 -I -c 'import json,sys; print(json.dumps(dict(zip(sys.argv[1::2], sys.argv[2::2]))))' "$@"; }

note "launch paths: launches run under a grant on a node with no membership section"
note "commit: $(git -C "$repo" rev-parse HEAD); run: ${GITHUB_RUN_ID:-local}/${GITHUB_RUN_ATTEMPT:-1}"
note "node: $bind ($app_root)"

# The node's policy carries no membership section, and the node is up.
policy_hits="$(grep -rlE '^membership:' "$app_root/.ryeos/node" 2>/dev/null || true)"
[[ -z "$policy_hits" ]] \
    && pass "no file under the node's policy carries a membership section" \
    || fail_check "membership section found in: $policy_hits"
op node status --json --app-root "$app_root" >"$work/status.json" 2>"$work/status.err" \
    && pass "the node is up: $(tr -d '\n' <"$work/status.json" | cut -c1-200)" \
    || fail_check "node status: $(tail -c 400 "$work/status.err")"

# The project and its sleeping tool, signed by the operator.
project="$work/project"
install -d "$project/.ryeos/tools/launchpaths"
cat >"$project/.ryeos/tools/launchpaths/sleep.yaml" <<'YAML'
category: launchpaths
executor_id: "@subprocess"
execution_protocol: "protocol:ryeos/core/opaque"
effects: live
config:
  command: /bin/sh
  args: ['-c', 'sleep 120; echo launch-paths-slept']
YAML
cat >"$project/.ryeos/tools/launchpaths/echo.yaml" <<'YAML'
category: launchpaths
executor_id: "@subprocess"
execution_protocol: "protocol:ryeos/core/opaque"
effects: live
config:
  command: /bin/sh
  args: ['-c', 'echo launch-paths-callback']
YAML
install -d "$project/.ryeos/config/ryeos-runtime" "$project/.ryeos/directives/launchpaths"
cat >"$project/.ryeos/config/ryeos-runtime/model_routing.yaml" <<'YAML'
category: "ryeos-runtime"
tiers:
  general:
    provider: local-openai
    model: stub-model
    context_window: 32000
YAML
cat >"$project/.ryeos/directives/launchpaths/run.md" <<'MD'
---
name: run
category: "launchpaths"
description: "launch paths proof directive"
model:
  tier: general
requires:
  capabilities:
    declared:
      - "ryeos.execute.tool.launchpaths/echo"
---
Call the tool the model names, then report completion.
MD
cat >"$project/.ryeos/directives/launchpaths/model.md" <<'MD'
---
name: model
category: "launchpaths"
description: "launch paths proof model binding"
model:
  tier: general
---
Answer briefly.
MD
cat >"$project/.ryeos/directives/launchpaths/behave.md" <<'MD'
---
name: behave
category: "launchpaths"
description: "launch paths proof behaviour, modelled by its binding"
---
Behave for the route.
MD
cat >"$project/.ryeos/directives/launchpaths/recover.md" <<'MD'
---
name: recover
category: "launchpaths"
description: "launch paths proof recovery directive"
model:
  tier: general
requires:
  capabilities:
    declared:
      - "ryeos.execute.tool.launchpaths/sleep"
---
Call the tool the model names, then report completion.
MD
printf 'name: launch-paths-proof\nversion: "0.1.0"\n' >"$project/.ryeos/manifest.source.yaml"
rc=0
(cd "$project" && RYEOS_APP_ROOT="$app_root" timeout 180 "$ryeos" sign \
    tool:launchpaths/sleep tool:launchpaths/echo config:ryeos-runtime/model_routing \
    directive:launchpaths/run directive:launchpaths/model directive:launchpaths/behave directive:launchpaths/recover --project "$project" >"$work/sign.out" 2>"$work/sign.err" </dev/null) || rc=$?
note "ryeos sign (operator key): exit $rc: $(tr -d '\n' <"$work/sign.out" | cut -c1-300) $(tail -c 300 "$work/sign.err")"
((rc == 0)) || { note "FAIL the operator could not sign the project's items"; exit 1; }
[[ -f "$project/.ryeos/manifest.yaml" ]] || printf 'name: launch-paths-proof\n' >"$project/.ryeos/manifest.yaml"

# The model: the first reply calls the project's echo tool, the second
# closes the directive thread, the third answers its continuation, the rest
# call the sleeping tool for the recovery launch, answer its resumed turn, and
# answer the route's launch.
cat >"$work/script.yaml" <<'YAML'
steps:
  - tool_calls:
      - { id: "call_echo", name: launchpaths_echo, arguments: {} }
  - text: "done"
  - text: "continued"
  - tool_calls:
      - { id: "call_sleep", name: launchpaths_sleep, arguments: {} }
  - text: "recovered"
  - repeat: 8
    text: "route done"
YAML
"$stub" "$work/script.yaml" --port 8000 --record "$record" >"$work/stub.log" 2>&1 &
stub_pid=$!
for _ in $(seq 1 50); do
    python3 -I -c 'import socket,sys; s=socket.socket(); s.settimeout(0.2); sys.exit(0 if s.connect_ex(("127.0.0.1", 8000)) == 0 else 1)' && break
    sleep 0.1
done
kill -0 "$stub_pid" 2>/dev/null || { note "FAIL the stub did not stay up: $(tail -n 3 "$work/stub.log")"; exit 1; }
note "stub listening on 127.0.0.1:8000 (pid $stub_pid)"

tool="ryeos/core/identity/public_key"
reads="ryeos.execute.service.threads/get,ryeos.execute.service.threads/list"
services="$reads,ryeos.execute.service.events/replay,ryeos.execute.service.threads/input,ryeos.act.thread.followup,ryeos.execute.service.scheduler/register,ryeos.execute.service.scheduler/show_fires,ryeos.execute.service.scheduler/deregister"
launches="ryeos.execute.tool.$tool,ryeos.execute.tool.launchpaths/sleep,ryeos.execute.tool.launchpaths/echo,ryeos.execute.directive.launchpaths/run,ryeos.execute.directive.launchpaths/model,ryeos.execute.directive.launchpaths/recover,ryeos.read.project.live,ryeos.write.project.live,ryeos.use.vault.operator"
make_key launcher
make_key bare
member_role "$launches,$services"
admit_member launcher "$launches,$services"
launcher_fp="$(python3 -I -c 'import json,sys; print(json.load(sys.stdin).get("fingerprint",""))' <"$work/launcher.claim.json")"
note "launcher holds its launch capabilities through role member: $(tr -d '\n' <"$work/launcher.claim.json" | cut -c1-300)"
op authorize-client --custody file --public-key "$(public_key_b64 bare)" \
    --scopes "$reads" --label launch-paths-bare >"$work/bare.grant.json" 2>"$work/bare.grant.err" \
    || { note "FAIL grant for bare: $(tail -c 400 "$work/bare.grant.err")"; exit 1; }
note "bare granted: $(tr -d '\n' <"$work/bare.grant.json" | cut -c1-300)"
# The project is a checkout registered to launcher's own identity, so the
# key may run it live (the node registers it while stopped).
launcher_pid="$(python3 -I - "$launcher_fp" <<'PY'
import hashlib, json, sys
fp = sys.argv[1].removeprefix("fp:")
solo = json.dumps({"key_fingerprint": fp, "kind": "key", "schema": "ryeos/principal-inception/v1"}, separators=(",", ":"))
print("pid:v1:" + hashlib.sha256(solo.encode()).hexdigest())
PY
)"
register_project() {
    RYEOS_APP_ROOT="$app_root" timeout 120 "$ryeos" project register "$project" --owner "$launcher_pid" \
        --app-root "$app_root" --json >"$work/register-project.out" 2>"$work/register-project.err" </dev/null
}
if stopped register_project; then
    note "project registered to launcher's identity $launcher_pid: $(tr -d '\n' <"$work/register-project.out" | cut -c1-200)"
else
    note "FAIL registering the project to launcher: $(tail -c 400 "$work/register-project.err")"
    exit 1
fi
launched=()

as_cli() { # NAME ARGS...: the CLI as NAME's key
    local name="$1"
    shift
    RYEOS_APP_ROOT="$app_root" RYEOS_CLIENT_KEY="$work/$name.pem" timeout 300 "$ryeos" "$@" </dev/null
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

status_of() { # NAME THREAD: the thread's status as NAME reads it
    python3 -I -c 'import json,sys; s,_,b=sys.argv[1].partition(" "); d=json.loads(b) if s=="200" else {}; t=d.get("thread", d); print(t.get("status",""))' \
        "$(as_key "$1" threads/get "$(json_of thread_id "$2")")" 2>/dev/null || true
}

wait_terminal() { # NAME THREAD SECONDS: the terminal status, or the last seen
    local deadline=$((SECONDS + $3)) status=""
    while ((SECONDS < deadline)); do
        status="$(status_of "$1" "$2")"
        case "$status" in completed | failed | killed | cancelled | canceled) break ;; esac
        sleep 2
    done
    printf '%s' "${status:-unknown}"
}

# 1. request
rc=0
as_cli launcher execute "tool:$tool" --no-project --async --no-stream >"$work/req.out" 2>"$work/req.err" || rc=$?
note "launcher request: exit $rc; $(head -c 300 "$work/req.out" | tr -d '\n') $(tail -c 300 "$work/req.err" | tr -d '\n')"
req_thread="$(thread_id_in "$work/req.out")"
if ((rc == 0)) && [[ -n "$req_thread" ]]; then
    status="$(wait_terminal launcher "$req_thread" 120)"
    [[ "$status" == completed ]] \
        && pass "request: launcher ($launcher_fp) ran tool:$tool under its grant, thread $req_thread completed" \
        || fail_check "request: thread $req_thread status $status"
else
    fail_check "request: launcher refused: $(tail -c 400 "$work/req.err")"
fi
[[ -z "$req_thread" ]] || launched+=("request:$req_thread")

# 2. callback child, 3. continuation
input_call() { # JSON: launcher calls threads/input; the answer in $work/input.out
    local rc=0
    as_cli launcher execute service:threads/input --no-project --no-stream --input "$1" \
        >"$work/input.out" 2>"$work/input.err" || rc=$?
    note "threads/input: exit $rc: $(tr -d '\n' <"$work/input.out" | cut -c1-300) $(tail -c 300 "$work/input.err")"
}
open_input="$(python3 -I -c 'import json,sys; print(json.dumps({"input": "Begin.", "target": {"kind": "fresh", "item_ref": "directive:launchpaths/run", "project_path": sys.argv[1], "ref_bindings": {}}}))' "$project")"
input_call "$open_input"
directive_thread="$(thread_id_in "$work/input.out")"
if [[ -n "$directive_thread" ]]; then
    status="$(wait_terminal launcher "$directive_thread" 240)"
    calls="$(grep -c 'launch-paths-callback\|call_echo' "$record" || true)"
    if [[ "$status" == completed ]] && grep -q 'launch-paths-callback' "$record"; then
        pass "callback: directive thread $directive_thread completed, and the echo tool's output reached the model (callback child ran)"
    else
        fail_check "callback: directive thread $directive_thread status $status; tool output in the model's requests: $calls"
    fi
    launched+=("callback-parent:$directive_thread")
    more_input="$(python3 -I -c 'import json,sys; print(json.dumps({"input": "Once more.", "target": {"kind": "thread", "thread_id": sys.argv[1]}}))' "$directive_thread")"
    input_call "$more_input"
    successor="$(thread_id_in "$work/input.out")"
    if [[ -n "$successor" && "$successor" != "$directive_thread" ]]; then
        status="$(wait_terminal launcher "$successor" 240)"
        [[ "$status" == completed ]] \
            && pass "continuation: successor $successor of $directive_thread completed" \
            || fail_check "continuation: successor $successor status $status"
        launched+=("continuation:$successor")
    else
        fail_check "continuation: no successor thread launched (answer names ${successor:-none})"
    fi
else
    fail_check "callback: the directive launch gave no thread id"
fi
rc=0
as_cli bare execute "tool:$tool" --no-project --no-stream >"$work/bare.out" 2>"$work/bare.err" || rc=$?
if ((rc != 0)) && grep -qE 'capability_missing|missing_required_capability' "$work/bare.out" "$work/bare.err"; then
    pass "request: bare refused naming the capability ($(tail -c 240 "$work/bare.err" | tr -d '\n'))"
else
    fail_check "request: bare exit $rc, want capability_missing: $(tail -c 400 "$work/bare.err")"
fi

# 4. schedule fire
cat >"$work/spec.json" <<JSON
{
  "schedule_id": "launch-paths-fire",
  "project_root": "$project",
  "item_ref": "tool:$tool",
  "ref_bindings": {},
  "schedule_type": "interval",
  "expression": "10",
  "params": {},
  "timezone": "UTC",
  "misfire_policy": "skip",
  "overlap_policy": "skip",
  "lateness_grace_secs": 5,
  "enabled": true,
  "capabilities": ["ryeos.execute.tool.$tool", "ryeos.read.project.live"],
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
if as_cli launcher scheduler register --input "$work/spec.json" >"$work/register.out" 2>"$work/register.err"; then
    note "launcher registered: $(tr -d '\n' <"$work/register.out" | cut -c1-300)"
    fire_thread=""
    deadline=$((SECONDS + 120))
    while ((SECONDS < deadline)); do
        as_cli launcher scheduler show fires launch-paths-fire >"$work/fires.out" 2>/dev/null || true
        fire_thread="$(thread_id_in "$work/fires.out")"
        [[ -n "$fire_thread" ]] && break
        sleep 3
    done
    note "fires: $(tr -d '\n' <"$work/fires.out" | cut -c1-400)"
    if [[ -n "$fire_thread" ]]; then
        status="$(wait_terminal launcher "$fire_thread" 120)"
        [[ "$status" == completed ]] \
            && pass "schedule: a fire dispatched under launcher's grant and thread $fire_thread completed" \
            || fail_check "schedule: fire thread $fire_thread status $status"
        launched+=("schedule:$fire_thread")
    else
        fail_check "schedule: no fire dispatched a thread within 120 s"
    fi
    as_cli launcher scheduler deregister launch-paths-fire >>"$transcript" 2>&1 || true
else
    fail_check "schedule: register refused: $(tail -c 400 "$work/register.err")"
fi

# 5. recovery: a restart-recoverable launch by launcher of a directive (a
# directive thread resumes natively; a plain subprocess tool is settled
# interrupted_by_restart instead). The model calls the sleeping tool, so the
# directive is waiting on it when the node is stopped; after the start the
# node recovers the directive under launcher's grant and it completes.
requests_before="$(wc -l <"$record")"
rc=0
as_cli launcher execute directive:launchpaths/recover --project "$project" --async --no-stream \
    >"$work/recover.out" 2>"$work/recover.err" || rc=$?
sleep_thread="$(thread_id_in "$work/recover.out")"
note "launcher directive launch (restart_recoverable, the CLI's default): exit $rc; $(head -c 300 "$work/recover.out" | tr -d '\n') $(tail -c 200 "$work/recover.err" | tr -d '\n')"
if [[ -n "$sleep_thread" ]]; then
    deadline=$((SECONDS + 30))
    while ((SECONDS < deadline)) && [[ "$(status_of launcher "$sleep_thread")" != running ]]; do sleep 1; done
    # The model's first answer (the tool call) has been served once the stub
    # records the launch's first request; the tool then sleeps 120 s, far longer than the CLI calls between its start and the stop, so the node is stopped with it still running.
    deadline=$((SECONDS + 30))
    while ((SECONDS < deadline)) && (($(wc -l <"$record") <= requests_before)); do sleep 1; done
    sleep 3
    before="$(status_of launcher "$sleep_thread")"
    note "before restart: thread $sleep_thread status $before (stub requests $(wc -l <"$record"), $requests_before before the launch)"
    [[ "$before" == running ]] || fail_check "recovery: thread $sleep_thread was $before, not running, when the node was stopped"
    stopped sleep 2 || fail_check "recovery: the node did not stop and start"
    note "after restart: thread $sleep_thread status $(status_of launcher "$sleep_thread")"
    status="$(wait_terminal launcher "$sleep_thread" 240)"
    if [[ "$status" == completed && "$before" == running ]]; then
        pass "recovery: restart-recoverable thread $sleep_thread was recovered under launcher's grant and completed"
        launched+=("recovery:$sleep_thread")
    else
        fail_check "recovery: thread $sleep_thread status $status after the restart: $(as_key launcher threads/get "$(json_of thread_id "$sleep_thread")" | cut -c1-600)"
        as_key launcher events/replay "$(python3 -I -c 'import json,sys; print(json.dumps({"thread_id": sys.argv[1], "limit": 500}))' "$sleep_thread")" \
            | python3 -I -c '
import json, sys
status, _, body = sys.stdin.read().partition(" ")
try:
    doc = json.loads(body)
except Exception:
    print("events: " + status + " " + body[:400]); sys.exit()
events = doc.get("events") or doc.get("result", {}).get("events", [])
for event in events[-20:]:
    print("event", event.get("event_type") or event.get("kind"), json.dumps(event.get("payload"))[:300])
' | tee -a "$transcript"
    fi
    rc=0
    as_cli launcher execute "tool:$tool" --no-project --no-stream >"$work/after.out" 2>"$work/after.err" || rc=$?
    ((rc == 0)) && pass "recovery: launcher still launches under its grant after the restart" \
        || fail_check "recovery: launcher refused after the restart: $(tail -c 400 "$work/after.err")"
else
    fail_check "recovery: the directive launch gave no thread id"
fi

# 6. route
routes_bundle="launchpaths-routes"
bundle_dir="$work/bundles/$routes_bundle"
mkdir -p "$bundle_dir/.ryeos/node/routes"
cat >"$bundle_dir/.ryeos/manifest.yaml" <<YAML
name: $routes_bundle
version: 1.0.0
description: launch paths proof routes
provides_kinds: []
requires_kinds:
  - handler
  - parser
  - runtime
uses_kinds: []
runtime_authority:
  operator_vault: true
  route_capabilities:
    - ryeos.read.project.live
    - ryeos.write.project.live
    - ryeos.execute.directive.*
    - ryeos.execute.tool.*
YAML
route_file() { # NAME CAPABILITY...: an auth none launch route lending CAPABILITY...
    local name="$1"
    shift
    {
        printf 'id: %s/%s\npath: /%s/%s\nmethods:\n  - POST\nauth: none\n' "$routes_bundle" "$name" "$routes_bundle" "$name"
        printf 'request:\n  body: json\nlimits:\n  body_bytes_max: 4096\n  timeout_ms: 30000\n  concurrent_max: 4\n'
        printf 'response:\n  mode: launch\n  source_config:\n    item_ref: directive:launchpaths/behave\n'
        printf '    ref_bindings:\n      model: directive:launchpaths/model\n    project_path: %s\n' "$project"
        printf 'authority:\n  capabilities:\n'
        printf '    - "%s"\n' "$@"
    } >"$bundle_dir/.ryeos/node/routes/$name.yaml"
}
route_profile=(ryeos.read.project.live ryeos.write.project.live ryeos.use.vault.operator ryeos.execute.directive.launchpaths/behave)
route_file narrow "${route_profile[@]}"
route_file covered "${route_profile[@]}" ryeos.execute.directive.launchpaths/model
chmod 0644 "$bundle_dir/.ryeos/manifest.yaml" "$bundle_dir/.ryeos/node/routes/"*.yaml
for name in narrow covered; do
    note "route $routes_bundle/$name lends: $(sed -n '/^authority:/,$p' "$bundle_dir/.ryeos/node/routes/$name.yaml" | grep -- '- ' | tr -d ' ' | tr '\n' ' ')"
done
(cd "$repo" && "$sign_dev" "$bundle_dir/.ryeos/manifest.yaml" "$bundle_dir/.ryeos/node/routes/"*.yaml) >>"$transcript" 2>&1 \
    || { note "FAIL signing the route bundle"; exit 1; }
install_routes() {
    RYEOS_APP_ROOT="$app_root" timeout 300 "$ryeos" bundle install "$routes_bundle" "$bundle_dir" \
        >"$work/install.out" 2>"$work/install.err" </dev/null
}
if stopped install_routes; then
    note "route bundle installed: $(tr -d '\n' <"$work/install.out" | cut -c1-200)"
    post_route() { # NAME: POST {} to the route; prints "<status> <body>"
        local code
        code="$(timeout 60 curl -sS -o "$work/route.out" -w '%{http_code}' -X POST \
            -H 'content-type: application/json' --data '{}' "http://$bind/$routes_bundle/$1" 2>"$work/route.err" || true)"
        printf '%s %s' "${code:-000}" "$(tr -d '\n' <"$work/route.out" 2>/dev/null | cut -c1-600)"
    }
    route_thread_text() { # THREAD: the operator's read of the thread, as text
        as_key operator threads/get "$(json_of thread_id "$1")"
    }
    # narrow: refused, either at the route or by the launched thread's end.
    got="$(post_route narrow)"
    note "route narrow (principal route:$routes_bundle/narrow): $got"
    refused_text="$got"
    if [[ "$got" == 202\ * ]]; then
        printf '%s' "${got#* }" >"$work/narrow.json"
        thread="$(thread_id_in "$work/narrow.json")"
        if [[ -n "$thread" ]]; then
            wait_terminal operator "$thread" 120 >/dev/null || true
            refused_text="$(route_thread_text "$thread")"
            note "route narrow thread $thread: ${refused_text:0:600}"
        fi
    fi
    if [[ "$refused_text" == *ref_binding_unauthorized* && "$refused_text" == *model* ]]; then
        pass "route: the binding outside route:$routes_bundle/narrow's sealed list is refused ref_binding_unauthorized naming model"
    else
        fail_check "route: narrow launch not refused ref_binding_unauthorized: ${refused_text:0:600}"
    fi
    # covered: accepted, and the launched directive reaches its bound model
    # (the stub records the request carrying the primary's text). The route's
    # thread belongs to the route, so no key here reads it.
    got="$(post_route covered)"
    note "route covered (principal route:$routes_bundle/covered): $got"
    printf '%s' "${got#* }" >"$work/covered.json"
    thread="$(thread_id_in "$work/covered.json")"
    if [[ "$got" == 202\ * && -n "$thread" ]]; then
        reached=0
        for _ in $(seq 1 60); do
            grep -q 'Behave for the route' "$record" && { reached=1; break; }
            sleep 2
        done
        ((reached)) \
            && pass "route: route:$routes_bundle/covered, whose sealed list carries the binding, launched thread $thread and it ran on its bound model (the model was asked)" \
            || fail_check "route: covered thread $thread never reached its model in 120 s"
    else
        fail_check "route: covered launch not accepted: $got"
    fi
else
    fail_check "route: installing the route bundle: $(tail -c 400 "$work/install.err")"
fi

# Each path's thread, as launcher's own list records it: requested by
# launcher's key.
as_key launcher threads/list '{"limit": 200}' >"$work/list.out"
# The callback child: the echo tool's thread, started by the directive runtime.
child="$(python3 -I - "$work/list.out" <<'PY'
import json, sys
status, _, body = open(sys.argv[1]).read().partition(" ")
def rows(value):
    if isinstance(value, dict):
        if isinstance(value.get("thread_id"), str) and "launchpaths/echo" in json.dumps(value):
            yield value["thread_id"]
        for inner in value.values():
            yield from rows(inner)
    elif isinstance(value, list):
        for inner in value:
            yield from rows(inner)
try:
    print(next(rows(json.loads(body)), ""))
except Exception:
    print("")
PY
)"
if [[ -n "$child" ]]; then
    launched+=("callback-child:$child")
else
    fail_check "callback: no tool:launchpaths/echo thread in launcher's list: $(head -c 600 "$work/list.out")"
fi
for entry in "${launched[@]}"; do
    path="${entry%%:*}" thread="${entry#*:}"
    row="$(python3 -I - "$work/list.out" "$thread" <<'PY'
import json, sys
status, _, body = open(sys.argv[1]).read().partition(" ")
want = sys.argv[2]
def rows(value):
    if isinstance(value, dict):
        if value.get("thread_id") == want:
            yield value
        for inner in value.values():
            yield from rows(inner)
    elif isinstance(value, list):
        for inner in value:
            yield from rows(inner)
def field(value, key):
    if isinstance(value, dict):
        if key in value and not isinstance(value[key], (dict, list)):
            return value[key]
        for inner in value.values():
            found = field(inner, key)
            if found is not None:
                return found
    return None
try:
    found = next(rows(json.loads(body)), None)
except Exception:
    found = None
if found is None:
    print("missing")
else:
    print(field(found, "requested_by"), field(found, "item_ref"), field(found, "status"))
PY
)"
    by="${row%% *}"
    if [[ -n "$launcher_fp" && "$by" == *"${launcher_fp#fp:}"* ]]; then
        pass "$path: thread $thread recorded as requested by launcher: $row"
    else
        fail_check "$path: thread $thread in launcher's list: $row (launcher $launcher_fp)"
    fi
done

if ((failed)); then
    note "launch paths proof FAILED"
    exit 1
fi
note "launch paths proof passed"
