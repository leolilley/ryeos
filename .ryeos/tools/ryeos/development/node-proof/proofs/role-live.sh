#!/usr/bin/env bash
# ryeos:signed:2026-12-25T06:16:36Z:c69b9891e008b7d3556cf2484d8ee1f51d1a3cc498c1f0d68d076beea4b582f9:ed25519.V4RbxJCxSQ0NDyahSpaJ1LLQRn2EECN5jbFvzEPZ78dbbRc7Z0C+N2mu9lYndvTINgvxByWHFiN4iDxGgGV2Bg==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# A grant's named role is read live on a real node:
#   1. a key whose grant names role `proof-reader` (and gives
#      `node/locality` directly) is admitted for service trust/list because
#      the role, signed with the node key under `node/roles/`, gives it;
#   2. the role item is signed again without trust/list while the node runs;
#      the holder's next trust/list request is refused, with no restart (the
#      daemon's pid and start time are unchanged);
#   3. the role item is removed; the holder's next request is refused with
#      `role_unknown`, naming the role;
#   4. timing: requests by the holder (one role read per request) and by a
#      key whose grant names no role, alternating, each timed end to end
#      through the CLI; the medians are reported, not judged.
#
# Reads NODE_PROOF_1_BIND, NODE_PROOF_1_APP_ROOT, NODE_PROOF_RYEOS and
# NODE_PROOF_LOGS. Writes its transcript to $NODE_PROOF_LOGS/role-live.txt.

set -euo pipefail
export LC_ALL=C

bind="${NODE_PROOF_1_BIND:?NODE_PROOF_1_BIND is not set}"
app_root="${NODE_PROOF_1_APP_ROOT:?NODE_PROOF_1_APP_ROOT is not set}"
ryeos="${NODE_PROOF_RYEOS:?NODE_PROOF_RYEOS is not set}"
logs="${NODE_PROOF_LOGS:?NODE_PROOF_LOGS is not set}"
[[ -x "$ryeos" ]] || { printf 'no ryeos binary at %s\n' "$ryeos" >&2; exit 2; }
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(git -C "$here" rev-parse --show-toplevel)"
transcript="$logs/role-live.txt"
: >"$transcript"

note() { printf '%s\n' "$*" | tee -a "$transcript"; }
failed=0

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
# shellcheck source=../lib/member.sh
. "$here/../lib/member.sh"
# shellcheck source=../lib/node-sign.sh
. "$here/../lib/node-sign.sh"

role="proof-reader"
covered="trust/list"
direct="node/locality"
auth_dir="$app_root/.ryeos/node/auth/authorized_keys"
role_dir="$app_root/.ryeos/node/roles"
role_file="$role_dir/$role.yaml"
node_pem="$app_root/.ryeos/node/identity/private_key.pem"
samples=10

note "role live: a grant's named role read at each request on a real node"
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

write_role() {
    mkdir -p "$role_dir"
    printf '%s' "$1" >"$work/role.yaml"
    node_sign role "$role_file" "$work/role.yaml" \
        || { note "FAIL signing the role item: $(tail -c 600 "$work/sign.err")"; exit 1; }
}

# expect STEP KEY SERVICE WANT [TEXT]: one call; WANT admit or refuse; a
# refusal must carry TEXT when given.
expect() {
    local step="$1" key="$2" service="$3" want="$4" text="${5:-}" got got_word
    got="$(as_key "$key" "$service" '{}')"
    case "${got%% *}" in
        200) got_word=admit ;;
        401 | 403) got_word=refuse ;;
        *) got_word=stopped ;;
    esac
    if [[ "$got_word" == "$want" && ( -z "$text" || "$got" == *"$text"* ) ]]; then
        note "PASS $step: $key $service $want (${got:0:240})"
    else
        note "FAIL $step: $key $service wanted $want${text:+ with $text}, got ${got:0:400}"
        failed=1
    fi
}

make_key holder
make_key plain
op authorize-client --custody file --public-key "$(public_key_b64 plain)" \
    --scopes "ryeos.execute.service.$covered" --label role-live-plain \
    >"$work/plain.grant.json" 2>"$work/plain.grant.err" \
    || { note "FAIL authorizing the plain key: $(tail -c 400 "$work/plain.grant.err")"; exit 1; }

write_role "capabilities:
  - name: ryeos.execute.service.$covered
    scope: any
    conditions:
      - fact: custody
        accepted: [file, hardware_store, node_volume_file]
    pass_on: false
expiry_required: false
notice_before_end_days: 0
data_period_days: 0
allow_short_notice_end: false
leaver_role: none
"
# The holder is admitted by a one-time token for the role and claims it with
# its own key: a grant that names a role is issued naming it, never rewritten
# to name one afterwards (a passed-on grant names no role).
holder_file="$auth_dir/$(fingerprint_of holder).toml"
op admission-token --class local_client --role "$role" \
    --scopes "ryeos.execute.service.$direct" --label role-live-holder --ttl-secs 600 \
    >"$work/holder.token.json" 2>"$work/holder.token.err" \
    || { note "FAIL minting the holder's token: $(tail -c 400 "$work/holder.token.err")"; exit 1; }
RYEOS_APP_ROOT="$app_root" RYEOS_CLIENT_KEY="$work/holder.pem" timeout 120 \
    "$ryeos" admission claim --token-file "$work/holder.token.json" --custody file \
    >"$work/holder.claim.json" 2>"$work/holder.claim.err" </dev/null \
    || { note "FAIL the holder claiming its token: $(tail -c 400 "$work/holder.claim.err")"; exit 1; }
[[ -f "$holder_file" ]] || { note "FAIL no grant file for the holder at $holder_file"; exit 1; }
note "the holder is admitted with role $role"
grep -q "$role" "$holder_file" || { note "FAIL the grant names no role"; exit 1; }

pid_before="$(daemon_pid)"
expect "the role gives trust/list" holder "$covered" admit
expect "the plain key's direct capability" plain "$covered" admit

# Timing: alternate holder and plain, each call timed end to end.
for _ in $(seq "$samples"); do
    for key in holder plain; do
        start="$(date +%s%N)"
        as_key "$key" "$covered" '{}' >/dev/null
        printf '%s %s\n' "$key" "$(( ($(date +%s%N) - start) / 1000000 ))" >>"$work/times"
    done
done
note "timing ($samples each, ms, CLI end to end): $(python3 -I - "$work/times" <<'PY'
import statistics, sys
times = {}
for line in open(sys.argv[1]):
    key, ms = line.split()
    times.setdefault(key, []).append(int(ms))
print("; ".join(f"{key} (role read: {'yes' if key == 'holder' else 'no'}) median {statistics.median(v)} min {min(v)} max {max(v)}"
                for key, v in sorted(times.items())))
PY
)"

write_role "capabilities:
  - name: ryeos.execute.service.vault/list
    scope: any
    conditions:
      - fact: custody
        accepted: [file, hardware_store, node_volume_file]
    pass_on: false
expiry_required: false
notice_before_end_days: 0
data_period_days: 0
allow_short_notice_end: false
leaver_role: none
"
note "role $role signed again without trust/list, node running"
expect "the changed role no longer gives trust/list" holder "$covered" refuse
expect "the grant's direct capability is untouched" holder "$direct" admit

rm -f "$role_file"
note "role $role removed, node running"
expect "a missing role refuses with its code" holder "$covered" refuse role_unknown

pid_after="$(daemon_pid)"
if [[ "$pid_before" != unknown && "$pid_before" == "$pid_after" ]]; then
    note "PASS no restart: daemon pid and start $pid_before throughout"
else
    note "FAIL daemon pid before $pid_before, after $pid_after"
    failed=1
fi

if ((failed)); then
    note "role live proof FAILED"
    exit 1
fi
note "role live proof PASSED"
