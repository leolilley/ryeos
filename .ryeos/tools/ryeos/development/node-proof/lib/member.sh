#!/usr/bin/env bash
# ryeos:signed:2026-12-03T22:28:33Z:94b2638a5f9b384e1bbbc47e609733cdfcc05025d537c519d3eb17c2be0da1b8:w7cZ0a9iDgV55XQZBtqW9tjuXHmbTpSJitNw6I9gjYvVsu3KrGwj8MtTQ28IMrkDfOpPXC7WIZncesRrHJNSAA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof helper in the development bundle; lib/ beside
# proofs/ is sourced by proofs, not an admitted Tool. It grants no RyeOS
# authority.
#
# Shared steps for proofs that act as people on a member node, sourced by a
# proof after it sets: ryeos (the CLI), app_root (node 1's app root), work
# (a private scratch directory), here (the proofs directory) and the note
# function. Every step uses the shipped CLI only.

# member_policy SCOPES_CSV > FILE: a membership policy with one class,
# `member`, whose ceiling is exactly SCOPES_CSV.
member_policy() {
    python3 -I - "$1" <<'PY'
import json, sys
scopes = sys.argv[1].split(",")
print(json.dumps({"schema": 2, "classes": {"member": {
    "admitted_through": ["admission_token"],
    "scope_ceiling": scopes,
    "surfaces": ["surface:ryeos/ui/member-home"],
    "execute_allowlist": [],
    "runtime_cap_bundles_reviewed": [],
    "interpreter_products": [],
    "quotas": {"sessions": 2, "requests_per_minute": 120, "max_request_bytes": 1048576,
               "max_response_bytes": 1048576, "enrolled_keys": 3, "storage_bytes": None,
               "live_threads": 0, "schedules": 0, "provider_contacts_per_day": 0},
    "lifetime": {"session_sliding_days": 7, "retention_days_after_last_renewal": 90,
                 "purge_after_retention": True},
    "directory_listed_by_default": False,
    "self_enrolment": {"enabled": False},
    "owner_head_statements": "not_required",
    "record_self_extension": "not_allowed",
}}}, sort_keys=True))
PY
}

# make_key NAME: an Ed25519 PKCS#8 key at $work/NAME.pem, mode 0600.
make_key() {
    openssl genpkey -algorithm ed25519 -out "$work/$1.pem" 2>/dev/null
    chmod 600 "$work/$1.pem"
}

# public_key_b64 NAME: the raw 32-byte public key of $work/NAME.pem, base64.
public_key_b64() {
    openssl pkey -in "$work/$1.pem" -pubout -outform DER 2>/dev/null | tail -c 32 | base64 -w0
}

# admit_member NAME SCOPES_CSV: the operator mints a one-time token into
# class `member` and NAME's own key claims it with the real claim verb.
# Leaves the claim answer at $work/NAME.claim.json.
admit_member() {
    local name="$1" scopes="$2"
    RYEOS_APP_ROOT="$app_root" timeout 120 "$ryeos" admission-token --class local_client \
        --membership-class member --scopes "$scopes" --label "proof-$name" --ttl-secs 600 \
        >"$work/$name.token.json" </dev/null
    RYEOS_APP_ROOT="$app_root" RYEOS_CLIENT_KEY="$work/$name.pem" timeout 120 \
        "$ryeos" admission claim --token-file "$work/$name.token.json" \
        >"$work/$name.claim.json" </dev/null
    note "$name admitted: $(python3 -I -c 'import json,sys; d=json.load(sys.stdin); print(d.get("fingerprint"), "class", d.get("principal_class"), "admitted", d.get("admitted"))' <"$work/$name.claim.json")"
}

# as_key NAME SERVICE JSON: call service SERVICE with input JSON as NAME's key
# (NAME "operator" is the node's operator). Prints one line:
# "<status> <body>", the status 200 on success, the body as the node sent it
# (from the CLI's "daemon returned HTTP <status>: <body>" on a refusal).
as_key() {
    local name="$1" service="$2" input="$3" rc=0 out="$work/call.out" err="$work/call.err"
    if [[ "$name" == operator ]]; then
        RYEOS_APP_ROOT="$app_root" timeout 120 "$ryeos" execute "service:$service" \
            --no-project --no-stream --input "$input" >"$out" 2>"$err" </dev/null || rc=$?
    else
        RYEOS_APP_ROOT="$app_root" RYEOS_CLIENT_KEY="$work/$name.pem" timeout 120 \
            "$ryeos" execute "service:$service" --no-project --no-stream --input "$input" \
            >"$out" 2>"$err" </dev/null || rc=$?
    fi
    python3 -I - "$rc" "$out" "$err" <<'PY'
import json, re, sys
rc, out, err = int(sys.argv[1]), open(sys.argv[2]).read(), open(sys.argv[3]).read()
if rc == 0:
    print("200", json.dumps(json.loads(out), sort_keys=True, separators=(",", ":")) if out.strip() else "")
else:
    match = re.search(r"HTTP (\d{3}): (.*)", err)
    print(match.group(1), match.group(2).strip()) if match else print("exit%d" % rc, err.strip().splitlines()[-1:] or "")
PY
}

# stopped NODE-STEP...: run the given commands with node 1 stopped, then
# start it again and wait for ready.
stopped() {
    local node_work
    node_work="${NODE_PROOF_1_WORK:-$(cd "$app_root/.." && pwd)}"
    "$here/../lib/node-stop.sh" --work "$node_work" >&2 || { note "FAIL the node did not stop"; return 1; }
    "$@"
    local rc=$?
    "$here/../lib/node-start.sh" --work "$node_work" >&2 || { note "FAIL the node did not start again"; return 1; }
    return "$rc"
}
