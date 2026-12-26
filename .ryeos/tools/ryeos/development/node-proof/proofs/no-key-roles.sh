#!/usr/bin/env bash
# ryeos:signed:2026-12-25T13:05:56Z:cacff416cb0c260eb5eed08dced3f74045cec5b8915e9b1b5fb666c21e1cb80c:ed25519.Z20DhyANDf8yj7l7xTZ7Vvc+h3Asp3/JtTjFITAcHFCWd4HhEYoasTHNkasllmGA5uBvUt1Sn1NwIQdjpPPmBw==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# A caller with no key acts under the role the node's caller_roles policy
# names, on a real node initialised with the standard profile, which ships
# the wide role (`no-key-ui`):
#   1. the policy is narrowed to `no-key` by the node's own signed act
#      (`ryeos node policy-apply` on the stopped node, then a start); keyless
#      requests to /health and /public-key answer 200 with exactly the fields
#      their items disclose, and the UI routes are refused for the role: the
#      static routes with the code naming the capability they require, and
#      ui/launch by asking the keyless caller to authenticate;
#   2. the policy is widened back to `no-key-ui` the same way; the health and
#      public-key answers are unchanged and the UI routes are served;
#   3. under each role, a keyless request to system/routes, threads/list and
#      the grant-writing identity/authorize-key, through the signed routes a
#      client uses, is refused before any handler runs: the authority log and
#      the authorized keys are unchanged;
#   4. `ryeos node policy-apply` of a caller_roles section with no `no_key`
#      is refused with caller_roles_field_missing, and nothing is written.
#
# Reads NODE_PROOF_1_BIND, NODE_PROOF_1_APP_ROOT, NODE_PROOF_1_WORK,
# NODE_PROOF_RYEOS, NODE_PROOF_RYEOS_BIN and NODE_PROOF_LOGS. Writes its transcript to
# $NODE_PROOF_LOGS/no-key-roles.txt.

set -euo pipefail
export LC_ALL=C

bind="${NODE_PROOF_1_BIND:?NODE_PROOF_1_BIND is not set}"
app_root="${NODE_PROOF_1_APP_ROOT:?NODE_PROOF_1_APP_ROOT is not set}"
node_work="${NODE_PROOF_1_WORK:-$(cd "$app_root/.." && pwd)}"
ryeos="${NODE_PROOF_RYEOS:?NODE_PROOF_RYEOS is not set}"
# policy-apply is an item of the installed package, so it runs from the
# installed binary, whose package sits beside it.
ryeos_bin="${NODE_PROOF_RYEOS_BIN:-$ryeos}"
logs="${NODE_PROOF_LOGS:?NODE_PROOF_LOGS is not set}"
[[ -x "$ryeos" ]] || { printf 'no ryeos binary at %s\n' "$ryeos" >&2; exit 2; }
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(git -C "$here" rev-parse --show-toplevel)"
transcript="$logs/no-key-roles.txt"
: >"$transcript"

note() { printf '%s\n' "$*" | tee -a "$transcript"; }
failed=0
pass() { note "PASS $*"; }
fail_check() { note "FAIL $*"; failed=1; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

policy="$app_root/.ryeos/node/policies/caller_roles.yaml"

note "no-key roles: a keyless caller acts under the role node policy names, on a real node"
note "commit: $(git -C "$repo" rev-parse HEAD); run: ${GITHUB_RUN_ID:-local}/${GITHUB_RUN_ATTEMPT:-1}"
note "node: $bind ($app_root), profile ${NODE_PROOF_PROFILE:-unknown}"

# The caller_roles body the node runs, without its signature line.
section_body() {
    grep -v '^# ryeos:signed:' "$policy"
}
note "shipped caller_roles: $(section_body | tr '\n' ' ' | cut -c1-400)"
if section_body | grep -q '^no_key: no-key-ui$'; then
    pass "0. the standard profile ships the wide no-key role, no-key-ui"
else
    fail_check "0. the shipped caller_roles does not name no-key-ui"
fi

# The section as JSON with no_key set to ROLE (or removed, for "-").
section_with() {
    section_body | python3 -I -c '
import json, sys, yaml
body = yaml.safe_load(sys.stdin)
role = sys.argv[1]
if role == "-":
    body.pop("no_key", None)
else:
    body["no_key"] = role
print(json.dumps(body))
' "$1"
}

apply_role() {
    section_with "$1" >"$work/caller_roles-$1.json"
    "$here/../lib/policy-restart.sh" --ryeos "$ryeos_bin" --app-root "$app_root" \
        --section caller_roles --source "$work/caller_roles-$1.json" --work "$node_work" \
        >"$work/apply-$1.json"
    note "policy-apply caller_roles (no_key: $1): $(tr -d '\n' <"$work/apply-$1.json" | cut -c1-300)"
}

# request METHOD PATH [BODY]: a keyless request; prints the status line, then
# the body, and records both.
request() {
    local method="$1" path="$2" body="${3:-}" out="$work/response"
    local args=(-sS --max-time 30 -o "$out" -w '%{http_code}' -X "$method")
    [[ -n "$body" ]] && args+=(-H 'content-type: application/json' --data "$body")
    local status
    status="$(curl "${args[@]}" "http://$bind$path" || printf '000')"
    # The record goes to the transcript and stderr; stdout carries only the
    # status line and the body, which the caller reads.
    printf '  %s %s -> %s %s\n' "$method" "$path" "$status" "$(head -c 300 "$out" | tr '\n' ' ')" \
        | tee -a "$transcript" >&2
    printf '%s\n' "$status"
    cat "$out"
}

# keys_of: the sorted top-level keys of the JSON on stdin, comma-separated.
keys_of() {
    python3 -I -c '
import json, sys
try:
    print(",".join(sorted(json.loads(sys.stdin.read()))))
except Exception:
    print("not-json")
'
}

# public_answers ROLE: the health and public-key answers with their fields.
public_answers() {
    local role="$1" out status
    out="$(request GET /health)"
    status="$(head -1 <<<"$out")"
    if [[ "$status" == 200 && "$(tail -n +2 <<<"$out" | keys_of)" == liveness ]]; then
        pass "$role: GET /health answers 200 with liveness alone"
    else
        fail_check "$role: GET /health did not answer 200 with liveness alone"
    fi
    out="$(request GET /public-key)"
    status="$(head -1 <<<"$out")"
    local expected="fingerprint,principal_id,signing_key,site_id,vault_fingerprint"
    local got
    got="$(tail -n +2 <<<"$out" | keys_of)"
    if [[ "$status" == 200 && "$got" == "$expected" ]]; then
        pass "$role: GET /public-key answers 200 with exactly $expected"
    else
        fail_check "$role: GET /public-key answered $status with $got, not 200 with $expected"
    fi
}

# ui_answers ROLE served|refused: the UI index, an asset and a launch token.
ui_answers() {
    local role="$1" want="$2" path capability expect out status body
    # Each route with the refusal the narrow role gets there: a static route
    # answers 403 naming the capability it requires; a service a keyless
    # caller's role does not cover asks it to authenticate, a bare 401.
    for entry in "/ui ryeos.serve.route.ui/index 403" \
        "$asset ryeos.serve.route.ui/assets 403" \
        "/ui/launch/proof-token ryeos.execute.service.ui/launch 401"; do
        read -r path capability expect <<<"$entry"
        out="$(request GET "$path")"
        status="$(head -1 <<<"$out")"
        body="$(tail -n +2 <<<"$out")"
        if [[ "$want" == refused ]]; then
            if [[ "$expect" == 403 && "$status" == 403 ]] && grep -qF "$capability" <<<"$body"; then
                pass "$role: GET $path is refused 403 naming $capability"
            elif [[ "$expect" == 401 && "$status" == 401 ]]; then
                pass "$role: GET $path is refused 401: the role lacks $capability"
            else
                fail_check "$role: GET $path answered $status, not $expect for $capability"
            fi
        else
            if [[ "$status" == "$expect" ]] || grep -qF "$capability" <<<"$body"; then
                fail_check "$role: GET $path is still refused for the role ($status)"
            elif [[ "$path" != /ui/launch/* && "$status" != 200 ]]; then
                fail_check "$role: GET $path answered $status, not 200"
            else
                pass "$role: GET $path is not refused for the role ($status)"
            fi
        fi
    done
}

# The authority log and the authorized keys, as one digest per file.
store_digest() {
    (cd "$app_root/.ryeos/node" && find authority-log auth/authorized_keys -type f -print0 2>/dev/null \
        | sort -z | xargs -0 -r sha256sum) | sha256sum | cut -c1-64
}
thread_count() {
    find "$app_root/.ryeos" -path '*/threads/*' -type f 2>/dev/null | wc -l | tr -d ' '
}

# signed_only ROLE: three services reached only by signed routes refuse a
# keyless caller before any handler runs.
signed_only() {
    local role="$1" before threads out status
    before="$(store_digest)"
    threads="$(thread_count)"
    local fingerprint
    fingerprint="$(printf 'proof-no-key-%s' "$role" | sha256sum | cut -c1-64)"
    for call in "GET /threads" \
        "POST /execute {\"item_ref\":\"service:system/routes\",\"parameters\":{}}" \
        "POST /execute {\"item_ref\":\"service:identity/authorize-key\",\"parameters\":{\"fingerprint\":\"$fingerprint\",\"scopes\":[\"ryeos.execute.service.trust/list\"]}}"; do
        read -r method path body <<<"$call"
        out="$(request "$method" "$path" "${body:-}")"
        status="$(head -1 <<<"$out")"
        if [[ "$status" == 401 ]]; then
            pass "$role: keyless $method $path ${body:+($(cut -c1-60 <<<"$body"))} is refused 401 at the signed route"
        else
            fail_check "$role: keyless $method $path answered $status, not 401"
        fi
    done
    if [[ "$(store_digest)" == "$before" ]]; then
        pass "$role: the authority log and authorized keys are unchanged"
    else
        fail_check "$role: the authority log or authorized keys changed"
    fi
    if [[ "$(thread_count)" == "$threads" ]]; then
        pass "$role: no thread was written"
    else
        fail_check "$role: a thread was written"
    fi
}

# An asset the build serves: the first /ui/assets/ path the shipped page names,
# read while the shipped wide role serves the page.
asset="$(curl -sS --max-time 30 "http://$bind/ui" | grep -o '/ui/assets/[A-Za-z0-9._/-]*' | head -n 1 || true)"
if [[ -n "$asset" ]]; then
    note "the page names the asset $asset"
else
    note "FAIL the shipped page names no /ui/assets/ path"
    failed=1
    asset=/ui/assets/missing
fi

note "1. narrow: no_key: no-key"
apply_role no-key
public_answers narrow
ui_answers narrow refused
signed_only narrow

note "2. wide: no_key: no-key-ui"
apply_role no-key-ui
public_answers wide
ui_answers wide served
signed_only wide

note "4. a caller_roles source with no no_key"
section_with - >"$work/caller_roles-absent.json"
before="$(sha256sum "$policy" | cut -c1-64)"
"$here/../lib/node-stop.sh" --work "$node_work" >&2 || { note "FAIL the node did not stop"; exit 1; }
set +e
RYEOS_APP_ROOT="$app_root" timeout 120 "$ryeos_bin" node policy-apply caller_roles "$work/caller_roles-absent.json" \
    --app-root "$app_root" --json >"$work/apply-absent.out" 2>&1
code=$?
set -e
note "  policy-apply caller_roles (no no_key) -> exit $code $(tr -d '\n' <"$work/apply-absent.out" | cut -c1-400)"
if [[ "$code" != 0 ]] && grep -q 'caller_roles_field_missing' "$work/apply-absent.out"; then
    pass "4. policy-apply refuses a caller_roles source with no no_key, with caller_roles_field_missing"
else
    fail_check "4. policy-apply did not refuse the absent no_key with caller_roles_field_missing"
fi
if [[ "$(sha256sum "$policy" | cut -c1-64)" == "$before" ]]; then
    pass "4. the caller_roles policy file is unchanged"
else
    fail_check "4. the caller_roles policy file changed"
fi
"$here/../lib/node-start.sh" --work "$node_work" >&2 || { note "FAIL the node did not start again"; exit 1; }

if ((failed)); then
    note "RESULT: FAIL"
    exit 1
fi
note "RESULT: PASS"
