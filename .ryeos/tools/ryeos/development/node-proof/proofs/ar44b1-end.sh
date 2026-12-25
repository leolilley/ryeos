#!/usr/bin/env bash
# ryeos:signed:2026-12-25T06:55:07Z:6af11b301642c439e678531953d1a360e7dc46623411155643614dce88b121c4:ed25519.oFJmKKOvZ8fsa93ZJ8BBLkZcs/4FbSr778BtpSLFedlE9+0jMkZcLTHM9qFZpO5Qt4Kht4qcDXSFhQM/ZaTYCw==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# A person's grant is ended on a real node and the person tries each
# capability:
#   1. before the end, a holder whose grant names role `proof-member` (and
#      names `threads/list` and `authority-log/read` directly) is admitted
#      for both;
#   2. the node's own key records an end a few seconds ahead with
#      `identity/end-grant`; the end is read back, and until it passes the
#      holder is still admitted for both;
#   3. after the end the holder is admitted for `authority-log/read`, which
#      the leaver role `proof-leaver` gives, and refused `threads/list`,
#      whose direct grant ends with the grant; no restart;
#   4. a second holder is revoked with `identity/revoke-key`: the next
#      request is answered 401 unauthorized at once for both services, leaver role or not.
#
# Reads NODE_PROOF_1_BIND, NODE_PROOF_1_APP_ROOT, NODE_PROOF_RYEOS and
# NODE_PROOF_LOGS. Writes its transcript to $NODE_PROOF_LOGS/ar44b1-end.txt.

set -euo pipefail
export LC_ALL=C

bind="${NODE_PROOF_1_BIND:?NODE_PROOF_1_BIND is not set}"
app_root="${NODE_PROOF_1_APP_ROOT:?NODE_PROOF_1_APP_ROOT is not set}"
ryeos="${NODE_PROOF_RYEOS:?NODE_PROOF_RYEOS is not set}"
logs="${NODE_PROOF_LOGS:?NODE_PROOF_LOGS is not set}"
[[ -x "$ryeos" ]] || { printf 'no ryeos binary at %s\n' "$ryeos" >&2; exit 2; }
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(git -C "$here" rev-parse --show-toplevel)"
transcript="$logs/ar44b1-end.txt"
: >"$transcript"

note() { printf '%s\n' "$*" | tee -a "$transcript"; }
failed=0

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
# shellcheck source=../lib/member.sh
. "$here/../lib/member.sh"
# shellcheck source=../lib/node-sign.sh
. "$here/../lib/node-sign.sh"

role="proof-member"
leaver="proof-leaver"
kept="authority-log/read"
cleared="threads/list"
auth_dir="$app_root/.ryeos/node/auth/authorized_keys"
role_dir="$app_root/.ryeos/node/roles"
node_pem="$app_root/.ryeos/node/identity/private_key.pem"

note "ar44b1 end: a person's grant ended on a real node, each capability tried"
note "commit: $(git -C "$repo" rev-parse HEAD); run: ${GITHUB_RUN_ID:-local}/${GITHUB_RUN_ATTEMPT:-1}"
note "node: $bind ($app_root)"
[[ -f "$node_pem" ]] || { note "FAIL no node key at $node_pem"; exit 1; }

op() { RYEOS_APP_ROOT="$app_root" timeout 120 "$ryeos" "$@" </dev/null; }
fingerprint_of() {
    openssl pkey -in "$work/$1.pem" -pubout -outform DER 2>/dev/null | tail -c 32 | sha256sum | cut -c1-64
}

# The daemon's pid and start time, from `ryeos node status`.
daemon_pid() {
    op node status --json --app-root "$app_root" >"$work/status.json" 2>/dev/null || true
    python3 -I - "$work/status.json" <<'PY'
import json, sys
try:
    d = json.load(open(sys.argv[1]))
except Exception:
    print("unknown")
    raise SystemExit
def find(v, key):
    if isinstance(v, dict):
        if key in v and isinstance(v[key], (int, str)):
            return v[key]
        v = list(v.values())
    if isinstance(v, list):
        for inner in v:
            found = find(inner, key)
            if found is not None:
                return found
    return None
pid, started = find(d, "pid"), find(d, "started_at")
print(f"{pid}@{started}" if pid is not None else "unknown")
PY
}

# node_sign role PATH BODY-FILE: write BODY-FILE to PATH signed as the node
# signs an item (lib/node-sign.sh).
node_sign() {
    node_sign_body "$node_pem" "$work" "$2" "$3" 2>"$work/sign.err"
}

# write_role NAME BODY: the role NAME in the node's own space.
write_role() {
    mkdir -p "$role_dir"
    printf '%s' "$2" >"$work/role.yaml"
    node_sign role "$role_dir/$1.yaml" "$work/role.yaml" \
        || { note "FAIL signing role $1: $(tail -c 600 "$work/sign.err")"; exit 1; }
}

# expect STEP KEY SERVICE WANT [TEXT]: one call; WANT admit or refuse.
expect() {
    local step="$1" key="$2" service="$3" want="$4" text="${5:-}" got got_word
    got="$(as_key "$key" "$service" '{}')"
    case "${got%% *}" in
        200) got_word=admit ;;
        401 | 403) got_word=refuse ;;
        *) got_word=stopped ;;
    esac
    if [[ "$got_word" == "$want" && ( -z "$text" || "$got" == *"$text"* ) ]]; then
        note "PASS $step: $key $service $want (${got:0:200})"
    else
        note "FAIL $step: $key $service wanted $want${text:+ with $text}, got ${got:0:400}"
        failed=1
    fi
}

write_role "$leaver" "capabilities:
  - name: ryeos.execute.service.$kept
    scope: any
    conditions:
      - fact: custody
        accepted: [file, hardware_store, node_volume_file]
    pass_on: false
expiry_required: false
notice_before_end_days: 0
data_period_days: 1
allow_short_notice_end: false
leaver_role: none
"
write_role "$role" "capabilities:
  - name: ryeos.execute.service.$cleared
    scope: any
    conditions:
      - fact: custody
        accepted: [file, hardware_store, node_volume_file]
    pass_on: false
  - name: ryeos.execute.service.$kept
    scope: any
    conditions:
      - fact: custody
        accepted: [file, hardware_store, node_volume_file]
    pass_on: false
expiry_required: false
notice_before_end_days: 0
data_period_days: 1
allow_short_notice_end: true
leaver_role: $leaver
"

# Each key is admitted by a one-time token for the role, which the key claims
# with its own key: a grant that names a role is issued naming it, never
# rewritten to name one afterwards (a passed-on grant names no role). The node
# reads the roles written above at each check, so the node is not restarted.
for name in ended revoked; do
    make_key "$name"
    op admission-token --class local_client --role "$role" \
        --scopes "ryeos.execute.service.$cleared,ryeos.execute.service.$kept" \
        --label "ar44b1-end-$name" --ttl-secs 600 \
        >"$work/$name.token.json" 2>"$work/$name.token.err" \
        || { note "FAIL minting the token for $name: $(tail -c 400 "$work/$name.token.err")"; exit 1; }
    RYEOS_APP_ROOT="$app_root" RYEOS_CLIENT_KEY="$work/$name.pem" timeout 120 \
        "$ryeos" admission claim --token-file "$work/$name.token.json" --custody file \
        >"$work/$name.claim.json" 2>"$work/$name.claim.err" </dev/null \
        || { note "FAIL $name claiming its token: $(tail -c 400 "$work/$name.claim.err")"; exit 1; }
    [[ -f "$auth_dir/$(fingerprint_of "$name").toml" ]] || { note "FAIL no grant file for $name"; exit 1; }
    grep -q "$role" "$auth_dir/$(fingerprint_of "$name").toml" \
        || { note "FAIL the grant of $name names no role $role"; exit 1; }
    note "$name admitted with role $role"
done

expect "before the end" ended "$cleared" admit
expect "before the end" ended "$kept" admit

pid_before="$(daemon_pid)"
ends_at="$(date -u -d '+6 seconds' +%Y-%m-%dT%H:%M:%SZ)"
# The harness names the node's own key by its first argument; the proof calls it by what it is.
as_node_key() { as_key operator "$@"; }

got="$(as_node_key identity/end-grant "{\"fingerprint\":\"$(fingerprint_of ended)\",\"ends_at\":\"$ends_at\"}")"
if [[ "${got%% *}" == 200 && "$got" == *"$ends_at"* ]]; then
    note "PASS the node's own key records the end: ${got:0:240}"
else
    note "FAIL recording the end: ${got:0:400}"
    exit 1
fi
expect "recorded, not yet passed" ended "$cleared" admit

sleep 8
expect "after the end the leaver role gives" ended "$kept" admit
expect "after the end the direct capability is gone" ended "$cleared" refuse missing_required_capability

got="$(as_node_key identity/revoke-key "{\"fingerprint\":\"$(fingerprint_of revoked)\",\"reason\":\"ar44b1 end proof\"}")"
if [[ "${got%% *}" == 200 ]]; then
    note "PASS the node's own key revokes the second key: ${got:0:200}"
else
    note "FAIL revoking: ${got:0:400}"
    exit 1
fi
expect "revoked, at once" revoked "$kept" refuse unauthorized
expect "revoked, at once" revoked "$cleared" refuse unauthorized

got="$(as_node_key identity/grants/list '{}')"
if [[ "${got%% *}" == 200 && "$got" == *"\"ends_at\":\"$ends_at\""* && "$got" == *'"data_kept_until"'* ]]; then
    note "PASS grants/list states the recorded end and the date the data is kept until"
else
    note "FAIL grants/list: ${got:0:600}"
    failed=1
fi

pid_after="$(daemon_pid)"
if [[ "$pid_before" != unknown && "$pid_before" == "$pid_after" ]]; then
    note "PASS no restart: daemon pid and start $pid_before from the end to the revocation"
else
    note "FAIL daemon pid before $pid_before, after $pid_after"
    failed=1
fi

if ((failed)); then
    note "ar44b1 end proof FAILED"
    exit 1
fi
note "ar44b1 end proof PASSED"
