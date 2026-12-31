#!/usr/bin/env bash
# ryeos:signed:2026-12-31T03:10:58Z:25cfabaeb6f3dc5164a7c63401a6e8c40a20175bd18ba173ef54e9509259e504:ed25519.biM+pcU0CGJ5zghhbO7fwgFSzgKIjCad+ETm4RhctyaJUIDC1mPTxdC84mZX+xJn8GJ5xTO8NcIjCFlq30N/BQ==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# X-25 acceptance 7: online garbage collection parks a live persistent session
# and names it. A real-binary node runs one live session on a test-only worker
# the proof installs on that node alone; nothing under bundles/ or crates/ names
# it. Every step uses the shipped CLI.
#
#   0. The worker bundle is signed with a publisher key the proof creates in
#      its own work directory (`ryeos bundle resign` for the items and the
#      binary's manifest, the signing helper for manifest.yaml), pinned on the
#      stopped node alone (`ryeos trust pin`) and installed (`ryeos bundle
#      install`). The node's signed isolation policy
#      admits trusted process-group sessions and its maintenance policy waits a
#      few hundred milliseconds for a parked session, both signed by the node.
#   1. A credential profile goes through the ordinary ceremony: `credential-profile
#      create`, a login on the worker's own login route (a fixed fake account),
#      `credential-profile confirm`.
#   2. A persistent session starts on that profile and one turn is held.
#   3. `ryeos maintenance gc` while the turn is held is refused with the
#      session-not-parked code. After the turn is released, the parked list of
#      the next `maintenance gc` names the session and a turn after GC answers.
#   4. The red twin runs first: the same parked-list check on a GC pass with no
#      live session (empty parked list) fails, so the check can fail; this also
#      shows the empty-parked-list case of acceptance 4.
#
# Reads NODE_PROOF_1_APP_ROOT, NODE_PROOF_RYEOS, NODE_PROOF_BIN_DIR (with
# ryeos-live-session-worker, built beside the node) and NODE_PROOF_LOGS. Writes
# its transcript to $NODE_PROOF_LOGS/live-session-gc.txt.

set -euo pipefail
export LC_ALL=C

ryeos="${NODE_PROOF_RYEOS:?NODE_PROOF_RYEOS is not set}"
logs="${NODE_PROOF_LOGS:?NODE_PROOF_LOGS is not set}"
root="${NODE_PROOF_1_APP_ROOT:?NODE_PROOF_1_APP_ROOT is not set}"
bin_dir="${NODE_PROOF_BIN_DIR:?NODE_PROOF_BIN_DIR is not set}"
worker_bin="$bin_dir/ryeos-live-session-worker"
[[ -x "$ryeos" ]] || { printf 'no ryeos binary at %s\n' "$ryeos" >&2; exit 2; }
[[ -x "$worker_bin" ]] || { printf 'no stand-in worker at %s\n' "$worker_bin" >&2; exit 2; }
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(git -C "$here" rev-parse --show-toplevel)"
transcript="$logs/live-session-gc.txt"
: >"$transcript"

note() { printf '%s\n' "$*" | tee -a "$transcript"; }
failed=0
pass() { note "PASS $*"; }
fail_check() { note "FAIL $*"; failed=1; }
die() { note "FAIL setup: $*"; exit 1; }

work="$(mktemp -d)"
chmod 0755 "$work"
trap 'rc=$?; rm -rf "$work"; ((rc == 0)) || printf "FAIL the proof stopped with exit %s\n" "$rc" | tee -a "$transcript" >&2' EXIT

rc=0
on() { # ARGS...: the CLI as the node's operator; the output is kept in $work/out and $work/err
    rc=0
    RYEOS_APP_ROOT="$root" timeout 300 "$ryeos" "$@" >"$work/out" 2>"$work/err" </dev/null || rc=$?
}
on_ok() {
    on "$@"
    note "\$ ryeos $*"
    head -c 1500 "$work/out" | tee -a "$transcript"
    ((rc == 0)) || die "ryeos $* exited $rc: $(tail -c 1500 "$work/err")"
}
wait_ready() {
    local deadline=$((SECONDS + 240)) state
    while :; do
        state="$(timeout 30 "$ryeos" node status --json --app-root "$root" 2>/dev/null | python3 -I -c '
import json, sys
try:
    doc = json.loads(sys.stdin.read())
except Exception:
    sys.exit(0)
if isinstance(doc, dict) and len(doc) == 1:
    variant, body = next(iter(doc.items()))
    if variant == "Running" and isinstance(body, dict) and body.get("ready_at"):
        print("ready")
' || true)"
        [[ "$state" == ready ]] && return 0
        ((SECONDS < deadline)) || die "the node did not become ready in 240s"
        sleep 2
    done
}

note "live session gc: online GC parks a live persistent session and names it"
note "commit: $(git -C "$repo" rev-parse HEAD); run: ${GITHUB_RUN_ID:-local}/${GITHUB_RUN_ATTEMPT:-1}"
note "sha256 $(sha256sum -- "$worker_bin" | awk '{print $1}') $(basename "$worker_bin")"

bundle=live-session-fixture
src="$work/src/$bundle"
gates="$work/gates"
mkdir -p "$src/.ryeos" "$gates"
chmod 0777 "$gates"

# ---------------------------------------------------------------------------
# 0. The test-only worker bundle, written under the proof's work directory.
# ---------------------------------------------------------------------------
triple="$(rustc -vV | sed -n 's/^host: //p')"
[[ -n "$triple" ]] || die "no host triple from rustc -vV"
install -d "$src/.ryeos/bin/$triple"
install -m 0755 "$worker_bin" "$src/.ryeos/bin/$triple/live-session-worker"
python3 -I - "$src" "$gates" "$repo" <<'PY'
import hashlib, json, os, sys

src, gates, repo = sys.argv[1], sys.argv[2], sys.argv[3]
# The schema version the node admits is read from the shipped codex profile, the
# file whose routes and notifications the engine compiles at every build.
shipped_path = os.path.join(repo, "bundles/codex/.ryeos/workers/codex/lib/hosted/structured-session.profile.json")
with open(shipped_path) as shipped_file:
    shipped = json.load(shipped_file)
profile_version = shipped["schema_version"]
bundle = "live-session-fixture"
ai = os.path.join(src, ".ryeos")
source_root = os.path.join(ai, "workers", bundle, "lib", "portable")
os.makedirs(source_root + "/schema", exist_ok=True)


def route(rid, effect, request, retention, binding=None, ceremony=None, observations=None, audience=None, response="schema/response.json"):
    value = {
        "id": rid,
        "method": "fixture/" + rid.replace(".", "/"),
        "effect_class": effect,
        "request_schema": request,
        "response_schema": response,
        "fixed_params": {},
        "workspace_fields": [],
        "forbidden_non_null_fields": [],
        "response_predicates": [],
        "observations": observations or [],
        "result_retention": retention,
        "ceremony": ceremony,
    }
    if binding:
        value["session_binding"] = binding
    if audience:
        value["audience"] = audience
    return value


def literal(v):
    return {"op": "literal", "value": v}


required = {"action": "require", "request_field": "session_id", "response_pointer": None}
login_start = route(
    "credential.login.start", "credential_write", "schema/request.json", "ephemeral",
    ceremony="start", response="schema/login-response.json",
    observations=[{
        "when": [{"pointer": "/response/result/type", "equals": "fixtureLogin"}],
        "value": {"op": "object", "fields": {
            "kind": literal("credential_enrollment_started"),
            "login_id": {"op": "pointer", "pointer": "/response/result/loginId"},
            "ttl_seconds": literal(900),
        }},
    }],
)
login_cancel = route(
    "credential.login.cancel", "credential_write", "schema/request.json", "ephemeral",
    ceremony="clear", response="schema/login-response.json",
    observations=[{
        "when": [],
        "value": {"op": "object", "fields": {
            "kind": literal("credential_enrollment_cancelled"),
            "login_id": {"op": "pointer", "pointer": "/params/loginId"},
        }},
    }],
)
account_read = route(
    "credential.account.read", "credential_read", "schema/request.json", "ephemeral",
    ceremony="clear", response="schema/login-response.json",
    observations=[{
        "when": [{"pointer": "/response/result/account/type", "equals": "fixture"}],
        "value": {"op": "object", "fields": {
            "kind": literal("credential_enrollment_observed"),
            "account": {"op": "object", "fields": {
                "type": literal("fixture"),
                "email": {"op": "pointer", "pointer": "/response/result/account/email", "optional": True, "max_string_bytes": 4096},
            }},
        }},
    }],
)
start = route("session.start", "session_mutation", "schema/request.json", "durable",
              {"action": "bind_new", "request_field": None, "response_pointer": "/result/session_id"})
inspect = route("session.inspect", "pure_read", "schema/session-request.json", "ephemeral", required, audience="runtime")
resume = route("session.resume", "session_mutation", "schema/session-request.json", "ephemeral",
               {"action": "bind_expected", "request_field": "session_id", "response_pointer": "/result/session_id"},
               audience="runtime")
turn = route("session.turn", "session_mutation", "schema/session-request.json", "ephemeral", required)

profile = {
    "schema_version": profile_version,
    "transport": "stdio_jsonrpc",
    "http_sse": None,
    "configuration_authority": "immutable_argv",
    "workload_realization_id": bundle,
    "workload_executable": "fixture-worker",
    "workload_args": [],
    "workload_home_env": "RYEOS_WORKLOAD_HOME",
    "required_process_environment": [],
    "workload_client": None,
    "baseline_config": "baseline.conf",
    "baseline_destination": "fixture.conf",
    "auxiliary_configs": [],
    "runtime_configs": [],
    "configuration_absence": {"absolute_paths": [], "startup_ancestor_paths": [], "route_ancestor_paths": []},
    "external_candidate": None,
    "portable_state": {
        "schema": 1,
        "restore_contract": "ryeos.worker_session.restore.v1",
        "max_depth": 8, "max_entries": 8, "max_file_bytes": 65536, "max_total_bytes": 65536,
        "selectors": [
            {"pattern": "fixture.conf", "class": "forbidden_or_unknown", "max_matches": 1},
            {"pattern": "sessions/**", "class": "forbidden_or_unknown", "max_matches": 8},
            {"pattern": "sessions/{session_id}.json", "class": "portable_session_state", "max_matches": 1},
        ],
    },
    "credential_subject": {"schema": 1, "contract": "live-session-fixture.account.v1", "json_pointers": ["/email", "/type"]},
    "initialization": [{"method": "initialize", "effect_class": "pure_read", "params": {},
                        "response_schema": "schema/init.json", "notification": None}],
    "recovery": {"resume_route": "session.resume", "inspect_route": "session.inspect", "route_sets": ["session"]},
    "route_sets": {
        "enrollment": ["credential.account.read", "credential.login.cancel", "credential.login.start"],
        "session": ["session.inspect", "session.resume", "session.start", "session.turn"],
    },
    "routes": [login_start, login_cancel, account_read, start, inspect, resume, turn],
    "notifications": [], "ignored_notifications": [], "server_requests": [],
}
files = {
    "baseline.conf": b"fixture=true\n",
    "profile.json": json.dumps(profile, indent=1).encode(),
    "schema/init.json": b'{"type":"object"}',
    "schema/request.json": b'{"type":"object","additionalProperties":false}',
    "schema/session-request.json": b'{"type":"object","required":["session_id"],"properties":{"session_id":{"type":"string"}},"additionalProperties":false}',
    "schema/response.json": b'{"type":"object","required":["session_id"],"properties":{"session_id":{"type":"string"}},"additionalProperties":false}',
    "schema/login-response.json": b'{"type":"object"}',
}
for path, data in files.items():
    with open(os.path.join(source_root, path), "wb") as out:
        out.write(data)
manifest = {
    "schema": 1,
    "kind": "ryeos.source_closure_manifest",
    "roots": [{"id": "source"}],
    "entries": [
        {"root": "source", "path": p, "blob_hash": hashlib.sha256(d).hexdigest(), "size": len(d), "mode": "read_only"}
        for p, d in sorted(files.items())
    ],
    "totals": {"file_count": len(files), "total_bytes": sum(len(d) for d in files.values())},
}
digest = hashlib.sha256(json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
protocol = "protocol:ryeos/core/trusted_structured_session"
worker = f'''category: "{bundle}"
version: "1.0.0"
workload_profile: "worker:local-inference/persistent"
executor_id: "@subprocess"
description: "A persistent session that holds a turn until the proof releases it."
execution_protocol: {protocol}
recording_depths:
  - {{ protocol: "{protocol}", depth: structured }}
external_product_slots: []
supported_target:
  os: linux
  arch: x86_64
source:
  root: "lib/portable"
  entry: "profile.json"
  digest: "{digest}"
external_content: []
config:
  command: "bin:{bundle}/live-session-worker"
  args: ["${{source.entry}}", "{gates}"]
  env:
    PATH: ""
    LANG: "C"
    LC_ALL: "C"
  timeout_secs: 0
'''
os.makedirs(os.path.join(ai, "workers", bundle), exist_ok=True)
with open(os.path.join(ai, "workers", bundle, "session.yaml"), "w") as out:
    out.write(worker)


def execution(route_set, acts, effects, pinned):
    acts_text = "\n".join(f"    {k}: {v}" for k, v in acts.items())
    effects_text = ", ".join(effects)
    return f'''version: "1.0.0"
category: {bundle}
description: A test-only worker execution for the garbage-collection proof.
config:
  worker_ref: worker:{bundle}/session
  environment_binding: null
  required_credential_state: {"any" if route_set == "enrollment" else "active"}
  route_set: {route_set}
  route_acts:
{acts_text}
  allowed_effect_classes: [{effects_text}]
  credential_home_env: RYEOS_WORKLOAD_HOME
  workspace_env: RYEOS_WORKSPACE
  require_pinned_cow: {pinned}
  required_terminal_publication: {"any" if route_set == "enrollment" else "retain_result"}
  max_lifetime_seconds: 3600
  recover_upstream_session: {"false" if route_set == "enrollment" else "true"}
  mode:
    kind: session
  candidate_disposition: owner_decision
  workload_client_delegation_caps: []
  thread_acts:
    interrupt:
      mode: none
    followup:
      mode: none
    decline:
      reason: none
limits:
  duration_seconds: 3660
  spend_usd: "1"
requires:
  capabilities:
    declared:
      - ryeos.runtime.dedicated_session.start
      - ryeos.runtime.dedicated_session.command
      - ryeos.runtime.dedicated_session.terminate
'''


os.makedirs(os.path.join(ai, "worker-executions", bundle), exist_ok=True)
with open(os.path.join(ai, "worker-executions", bundle, "login.yaml"), "w") as out:
    out.write(execution(
        "enrollment",
        {"credential.account.read": "none", "credential.login.cancel": "none", "credential.login.start": "none"},
        ["credential_read", "credential_write", "pure_read"], "false"))
with open(os.path.join(ai, "worker-executions", bundle, "session.yaml"), "w") as out:
    out.write(execution(
        "session",
        {"session.inspect": "none", "session.resume": "none", "session.start": "none", "session.turn": "followup"},
        ["pure_read", "session_mutation"], "true"))
with open(os.path.join(ai, "manifest.source.yaml"), "w") as out:
    out.write(f'name: {bundle}\nversion: "1.0.0"\ndescription: "A test-only worker for the garbage-collection node proof"\nrequires_kinds:\n  - worker\n  - worker_execution\nuses_kinds: []\n')
# The generated manifest the node's install reads, as a hand-written bundle
# carries it (bundle-stage-owner.sh does the same); seal signs it with the rest.
with open(os.path.join(ai, "manifest.yaml"), "w") as out:
    out.write(f'name: {bundle}\nversion: 1.0.0\ndescription: A test-only worker for the garbage-collection node proof\nprovides_kinds: []\nrequires_kinds:\n- worker\n- worker_execution\nuses_kinds: []\n')
PY
note "bundle source written: $(find "$src" -type f | wc -l) files, outside bundles/ and crates/"

# The publisher key the proof creates, in its own work directory and nowhere
# else: no repo or dev key that ships. Its fingerprint is the sha256 of the raw
# public key, as `ryeos trust` and the signing helper compute it.
key="$work/publisher.pem"
(umask 077 && openssl genpkey -algorithm ed25519 -out "$key") || die "openssl made no key"
chmod 0600 "$key"
fingerprint="$(openssl pkey -in "$key" -pubout -outform DER | tail -c 32 | sha256sum | cut -d' ' -f1)"
public_b64="$(openssl pkey -in "$key" -pubout -outform DER | tail -c 32 | base64 -w0)"
[[ "$fingerprint" =~ ^[0-9a-f]{64}$ ]] || die "the publisher fingerprint is '$fingerprint'"
note "publisher key made in the proof's work directory; fingerprint $fingerprint"
printf 'public_key = "ed25519:%s"\nfingerprint = "%s"\nowner = "live-session-proof"\n' "$public_b64" "$fingerprint" >"$work/PUBLISHER_TRUST.toml"

# The core bundle in this checkout is dev-signed: its publisher is the one the
# checkout's own trust document names.
core_publisher="$(sed -n 's/^fingerprint *= *"\([0-9a-f]\{64\}\)".*/\1/p' "$repo/bundles/.ryeos/PUBLISHER_TRUST.toml" | head -n 1)"
[[ -n "$core_publisher" ]] || die "no publisher fingerprint in bundles/.ryeos/PUBLISHER_TRUST.toml"
# The items and the binary's manifest are signed by the shipped `bundle resign`
# under that key; the bundle's manifest.yaml by the signing helper under the
# same key (RYEOS_DEV_KEY names the key; it is the proof's own).
on_ok bundle resign --source "$src" --signing-key "$key" --fingerprint "$fingerprint" \
    --registry-root "$repo/bundles/core" --registry-publisher "fp:$core_publisher"
(cd "$repo" && RYEOS_DEV_KEY="$key" .ryeos/tools/ryeos/development/maintainer/lib/sign-dev.sh "$src/.ryeos/manifest.yaml") \
    >"$work/sign.out" 2>"$work/sign.err" || die "signing manifest.yaml failed: $(tail -c 800 "$work/sign.err")"
note "signed manifest.yaml: $(head -c 120 "$src/.ryeos/manifest.yaml" | head -n 1)"
note "signed source tree:"
(cd "$src" && find . -type f | sort | tee -a "$transcript")

# The node is stopped for the trust pin, the install and the signed policy edits.
# `stop` and `start` are command items of the installed package, which the binary
# finds beside its own directory: the installed copy runs them.
ryeos="${NODE_PROOF_RYEOS_BIN:-$ryeos}" on_ok stop
on_ok trust pin --from "$work/PUBLISHER_TRUST.toml" --role publisher
on_ok bundle install "$bundle" "$src"

policies="$root/.ryeos/node/policies"
edit_policy() { # FILE SED-EXPR: strip the signature line, edit, sign as the node
    local file="$policies/$1"
    sed '1{/^# ryeos:signed/d}' "$file" >"$work/policy.body"
    sed -i -E "$2" "$work/policy.body"
    cmp -s "$work/policy.body" <(sed '1{/^# ryeos:signed/d}' "$file") && die "the $1 edit changed nothing"
    note "$1 before and after (diff of the body):"
    diff <(sed '1{/^# ryeos:signed/d}' "$file") "$work/policy.body" | tee -a "$transcript" || true
    cp "$work/policy.body" "$file"
    on_ok node sign-edit "$file"
}
# Only the host class this node runs under (local_unconfined: isolation
# disabled, no sandbox) opts in; the other classes stay as they were.
edit_policy_py() { # FILE: strip the signature line, run the python edit on stdin's script, sign as the node
    local file="$policies/$1"
    sed '1{/^# ryeos:signed/d}' "$file" >"$work/policy.body"
    cp "$work/policy.body" "$work/policy.before"
    python3 -I - "$work/policy.body" <<'PY'
import re, sys
path = sys.argv[1]
lines = open(path).read().split("\n")
inside = False
done = False
for i, line in enumerate(lines):
    if re.match(r"^\s*local_unconfined:\s*$", line):
        inside = True
    elif inside and re.match(r"^\s*trusted_process_group_sessions:\s*false\s*$", line):
        lines[i] = line.replace("false", "true")
        done = True
        break
if not done:
    sys.exit("no trusted_process_group_sessions: false under local_unconfined")
open(path, "w").write("\n".join(lines))
PY
    cmp -s "$work/policy.body" "$work/policy.before" && die "the $1 edit changed nothing"
    note "$1 before and after (diff of the body, so the transcript shows exactly what the edit opened):"
    diff "$work/policy.before" "$work/policy.body" | tee -a "$transcript" || true
    cp "$work/policy.body" "$file"
    on_ok node sign-edit "$file"
}
edit_policy_py isolation.yaml
# A policy-apply request is judged at the next start and a second edit is refused
# until the first is logged, so each edit takes its own start: isolation first.
ryeos="${NODE_PROOF_RYEOS_BIN:-$ryeos}" on_ok start
wait_ready
note "isolation policy applied: the node admits trusted process-group sessions on its host class"
ryeos="${NODE_PROOF_RYEOS_BIN:-$ryeos}" on_ok stop
edit_policy maintenance.yaml 's/(gc_park_wait_millis:) [0-9]+/\1 300/; s/(gc_park_retries:) [0-9]+/\1 2/'
ryeos="${NODE_PROOF_RYEOS_BIN:-$ryeos}" on_ok start
wait_ready
note "maintenance policy applied: GC parks within 300 ms x 2"
note "node ready"

# ---------------------------------------------------------------------------
# A helper that reads one field out of the JSON a command printed, by key, at
# any depth; the first match wins.
# ---------------------------------------------------------------------------
jfield() { # KEY...: the first of these keys found in $work/out, printed as a string
    python3 -I - "$work/out" "$@" <<'PY'
import json, sys
path, keys = sys.argv[1], sys.argv[2:]
text = open(path).read()
start = text.find("{")
try:
    doc, _ = json.JSONDecoder().raw_decode(text[start:])
except Exception:
    sys.exit(0)
def find(value, key):
    if isinstance(value, dict):
        if key in value and value[key] not in (None, ""):
            return value[key]
        for child in value.values():
            found = find(child, key)
            if found not in (None, ""):
                return found
    elif isinstance(value, list):
        for child in value:
            found = find(child, key)
            if found not in (None, ""):
                return found
    return None
for key in keys:
    found = find(doc, key)
    if found is not None:
        print(found if isinstance(found, str) else json.dumps(found))
        break
PY
}
# command CHAIN KEY ROUTE [INPUT]: one idempotent worker-session command, retried
# while the worker is still coming up.
session_command() {
    local chain="$1" key="$2" route="$3" input="${4:-{\}}" attempt first_out first_err
    for attempt in $(seq 1 60); do
        on worker session command "$chain" "$key" "$route" --input "{\"payload\":$input}"
        ((rc == 0)) && return 0
        # The first refusal is the one that names the cause; a command the node
        # says it will not resend is not asked again, and the first answer is
        # kept for the caller to print.
        if ((attempt == 1)); then
            first_out="$(head -c 1500 "$work/out")"
            first_err="$(tail -c 1500 "$work/err")"
            note "$route (key $key), first answer: exit $rc: $first_out $first_err"
        fi
        if grep -q "will not be resent" "$work/err" "$work/out" 2>/dev/null; then
            note "$route (key $key) was contacted once and will not be resent; attempt $attempt"
            return 1
        fi
        sleep 2
    done
    return 1
}
session_id=live-session-stub-session
project="$work/project"
mkdir -p "$project/.ryeos"
printf 'live session proof\n' >"$project/fixture.txt"

# A GC pass's parked list must name the session; this is the check, kept as one
# function so the red twin below runs the very same one.
parked_names_session() { # FILE: true only when result.parked_sessions lists the session
    python3 -I - "$1" "$session_id" "$chain" <<'PY'
import json, sys
path, wanted = sys.argv[1], sys.argv[2:]
text = open(path).read()
try:
    doc, _ = json.JSONDecoder().raw_decode(text[text.find("{"):])
except Exception:
    sys.exit(1)
parked = (doc.get("result", doc) or {}).get("parked_sessions")
if not isinstance(parked, list):
    sys.exit(1)
sys.exit(0 if any(any(w and w in json.dumps(p) for w in wanted) for p in parked) else 1)
PY
}

# ---------------------------------------------------------------------------
# 4 (first, so the check is shown red before it is shown green). The red twin:
# with no live session, a GC pass answers an empty parked list, and the same
# check says so, so it can fail.
# ---------------------------------------------------------------------------
chain=none
on_ok maintenance gc
if parked_names_session "$work/out"; then
    fail_check "4. red twin: the parked-list check passed with no live session, so it cannot fail"
else
    pass "4. red twin: with no live session the parked-list check fails (parked list empty), as it must"
fi

# ---------------------------------------------------------------------------
# 1. The credential ceremony: create, login on the worker's own login route,
# confirm. The account is a fixed fake one.
# ---------------------------------------------------------------------------
profile_id=live-session-profile
on_ok credential-profile create "$profile_id" --activation '{"kind":"ceremony"}'
note "login launch: projectless (--no-project), as the shipped login opens; the dedicated session needs the daemon-made workspace a projectless launch gets"
on_ok execute "worker_execution:$bundle/login" --no-project --async --no-stream --credential-profile-id "$profile_id"
login_chain="$(jfield thread_id chain_root_id)"
[[ -n "$login_chain" ]] || die "the login launch named no thread: $(head -c 800 "$work/out")"
note "login session thread: $login_chain"
# What the login thread is, written to the transcript when its route does not
# answer, so one run shows why: its status, result and events.
thread_state() { # THREAD: the thread's detail as the node reports it
    note "thread $1 as the node reports it:"
    on execute service:threads/get --no-project --no-stream --input "{\"thread_id\":\"$1\",\"include\":[\"inspect\"],\"event_limit\":40}"
    # The result and error come first: the thread's long event list follows
    # and must not cut them off.
    python3 -I - "$work/out" <<'PY' | head -c 6000 | tee -a "$transcript"
import json, sys
try:
    doc = json.load(open(sys.argv[1]))
except Exception as error:
    print("unreadable:", error)
    sys.exit(0)
thread = doc.get("thread", doc) if isinstance(doc, dict) else {}
for key in ("status", "result", "error", "error_message", "failure", "outcome"):
    if isinstance(thread, dict) and key in thread:
        print(key, "=", json.dumps(thread[key])[:1500])
for key, value in (doc.items() if isinstance(doc, dict) else []):
    if key != "thread" and key != "events":
        print(key, "=", json.dumps(value)[:1500])
events = (thread.get("events") if isinstance(thread, dict) else None) or doc.get("events") or []
for event in events[-12:]:
    print("event", event.get("event_id"), event.get("event_type"), json.dumps(event.get("payload"))[:600])
PY
    tail -c 800 "$work/err" | tee -a "$transcript"
    # The worker's own error is in the thread's final text above; a worker that
    # never started leaves its reason as a warning in the node's own log.
    note "node log lines naming the thread, and the node's warnings:"
    for log in "$logs"/node-*/service.log "$root"/.ryeos/state/logs/*.log; do
        [[ -f "$log" ]] || continue
        sed 's/\x1b\[[0-9;]*m//g' "$log" | { grep -F -e "$1" -e ' WARN ' -e ' ERROR ' || true; } | grep -v 'StateStore contention' | tail -n 40 | cut -c1-700 | tee -a "$transcript"
    done
}
# The service finds a route's permission through the session's placement, so a
# command is sent only once the login thread is running; a thread that ended
# first is the failure, named with its detail.
thread_status() { # THREAD: its status word, or nothing
    on execute service:threads/get --no-project --no-stream --input "{\"thread_id\":\"$1\"}"
    python3 -I -c 'import json,sys
try:
    doc = json.load(open(sys.argv[1]))
except Exception:
    sys.exit(0)
print((doc.get("thread", doc) or {}).get("status", ""))' "$work/out"
}
for attempt in $(seq 1 60); do
    status="$(thread_status "$login_chain")"
    [[ "$status" == running ]] && break
    case "$status" in completed|failed|cancelled|killed|timed_out) thread_state "$login_chain"; die "the login thread ended '$status' before its route was used";; esac
    sleep 2
done
note "login thread $login_chain status: ${status:-unknown}"
session_command "$login_chain" login-start credential.login.start || { refused="$(tail -c 1000 "$work/err") $(head -c 600 "$work/out")"; thread_state "$login_chain"; die "the login route never answered: $refused"; }
note "login start: $(head -c 400 "$work/out")"
session_command "$login_chain" login-account credential.account.read || die "the account read never answered: $(tail -c 1000 "$work/err")"
note "account read: $(head -c 400 "$work/out")"
# The shipped order: the login execution ends before its account is confirmed,
# since a login still attached holds the profile. The shipped device login ends it
# `cancelled`; `completed` needs a completed-command fence a login never has.
on_ok worker session terminate "$login_chain" cancelled
for attempt in $(seq 1 60); do
    status="$(thread_status "$login_chain")"
    case "$status" in completed|failed|cancelled|killed|timed_out) break;; esac
    sleep 2
done
note "login thread $login_chain ended: ${status:-unknown}"
case "$status" in completed|cancelled) ;; *) thread_state "$login_chain"; die "the login thread did not settle after terminate: '${status:-unknown}'";; esac
on_ok credential-profile get "$profile_id"
epoch="$(jfield login_epoch)"
digest="$(jfield sanitized_account_digest)"
[[ -n "$epoch" && -n "$digest" ]] || die "the profile shows no login epoch or account digest to confirm"
on_ok credential-profile confirm "$profile_id" "$epoch" "$digest"
on_ok credential-profile get "$profile_id"
[[ "$(jfield state)" == active ]] && pass "1. the credential profile is active after create, login and confirm" \
    || fail_check "1. the credential profile is not active: $(head -c 400 "$work/out")"

# ---------------------------------------------------------------------------
# 2. The persistent session, with one turn held.
# ---------------------------------------------------------------------------
note "session launch: --pin-project; the session item requires a pinned copy-on-write workspace"
on_ok execute "worker_execution:$bundle/session" --project "$project" --pin-project --async --no-stream --credential-profile-id "$profile_id"
chain="$(jfield thread_id chain_root_id)"
[[ -n "$chain" ]] || die "the session launch named no thread: $(head -c 800 "$work/out")"
note "session thread: $chain"
session_command "$chain" start session.start || die "the session never accepted its start command: $(tail -c 1000 "$work/err")"
pass "2. the live session is up on the test-only worker (session.start answered)"
turn_input="{\"session_id\":\"$session_id\"}"
(
    RYEOS_APP_ROOT="$root" timeout 280 "$ryeos" worker session command "$chain" turn-1 session.turn --input "{\"payload\":$turn_input}" \
        >"$work/turn1.out" 2>"$work/turn1.err" </dev/null
    echo $? >"$work/turn1.rc"
) &
turn1_pid=$!
for _ in $(seq 1 120); do [[ -e "$gates/turn-1.started" ]] && break; sleep 1; done
[[ -e "$gates/turn-1.started" ]] || { : >"$gates/turn-1.release"; die "turn 1 never reached the worker"; }
pass "2. turn 1 is held in the worker (turn-1.started)"

# ---------------------------------------------------------------------------
# 3. GC while the turn is held is refused, typed, naming the session; after the
# release, GC parks the session and names it; a turn after GC completes.
# ---------------------------------------------------------------------------
on maintenance gc
((rc != 0)) || fail_check "3. GC ran over a turn in flight: $(head -c 400 "$work/out")"
refusal="$(cat "$work/out" "$work/err")"
note "gc over a held turn (exit $rc): $(printf '%s' "$refusal" | head -c 600)"
grep -q 'gc_session_not_parked' <<<"$refusal" && pass "3. GC over a held turn is refused with gc_session_not_parked" \
    || fail_check "3. the refusal is not typed gc_session_not_parked"
if grep -q -e "$session_id" -e "$chain" <<<"$refusal"; then
    pass "3. the refusal names the session ($session_id or its thread $chain)"
else
    fail_check "3. the refusal does not name the session"
fi
: >"$gates/turn-1.release"
wait "$turn1_pid" || true
[[ "$(cat "$work/turn1.rc" 2>/dev/null)" == 0 ]] && pass "3. the held turn completed once released" \
    || fail_check "3. the held turn did not complete: $(tail -c 500 "$work/turn1.err")"
on_ok maintenance gc
parked_names_session "$work/out" && pass "3. the parked list of the next GC names the live session" \
    || fail_check "3. the parked list does not name the session: $(head -c 600 "$work/out")"
: >"$gates/turn-2.release"
session_command "$chain" turn-2 session.turn "$turn_input" && pass "3. a turn after GC completes" \
    || fail_check "3. a turn after GC did not complete: $(tail -c 500 "$work/err")"
: >"$gates/turn-3.release"

((failed == 0)) || { note "FAIL live session gc"; exit 1; }
note "PASS live session gc: GC parked and named the live session, refused over a held turn, and a turn after it completed"
