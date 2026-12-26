#!/usr/bin/env bash
# ryeos:signed:2026-12-26T09:08:46Z:b66b75bfd44a4ef8b5af6a0adcd6a3f65fd800f12e7453f5532b6e9b9d1b1051:ed25519.95YHY7qIdvJnIY7oFkY9luB4KGnWKIpKYU4YYQhXunQaDRIjGkHxZNjulgW/elyM1+ZQbSzE5lfQx/AM31qWDw==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# Two nodes: identity X, node 1's operator, acts on node 2 under a signed
# delegation and is refused outside what the delegation lends. Every step uses
# the shipped CLI only.
#
#   setup    as remote-push: node 1 pins node 2, node 2's tokens admit node 1's
#            key as a remote node and the operator as a remote principal.
#   claim 1  node 1's operator signs a delegation lending only the object
#            writes (not the HEAD write) and pushes: node 2 refuses the HEAD
#            write for a capability the delegation does not lend, though the
#            operator's grant on node 2 holds it.
#   claim 2  the operator signs a delegation lending all three writes and the
#            same push succeeds.
#   claim 3  a delegation longer than the role's named limit is refused
#            `delegation_lifetime_exceeds_limit` before anything is signed.
#
# Reads NODE_PROOF_NODES (at least 2), NODE_PROOF_<n>_BIND,
# NODE_PROOF_<n>_APP_ROOT, NODE_PROOF_RYEOS and NODE_PROOF_LOGS. Writes its
# transcript to $NODE_PROOF_LOGS/remote-delegation.txt.

set -euo pipefail
export LC_ALL=C

nodes="${NODE_PROOF_NODES:?NODE_PROOF_NODES is not set}"
ryeos="${NODE_PROOF_RYEOS:?NODE_PROOF_RYEOS is not set}"
logs="${NODE_PROOF_LOGS:?NODE_PROOF_LOGS is not set}"
[[ "$nodes" =~ ^[1-9][0-9]*$ ]] || { printf 'NODE_PROOF_NODES must be a whole number\n' >&2; exit 2; }
((nodes >= 2)) || { printf 'this proof needs two nodes; NODE_PROOF_NODES is %s\n' "$nodes" >&2; exit 2; }
[[ -x "$ryeos" ]] || { printf 'no ryeos binary at %s\n' "$ryeos" >&2; exit 2; }
bind1="${NODE_PROOF_1_BIND:?NODE_PROOF_1_BIND is not set}"
bind2="${NODE_PROOF_2_BIND:?NODE_PROOF_2_BIND is not set}"
root1="${NODE_PROOF_1_APP_ROOT:?NODE_PROOF_1_APP_ROOT is not set}"
root2="${NODE_PROOF_2_APP_ROOT:?NODE_PROOF_2_APP_ROOT is not set}"
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(git -C "$here" rev-parse --show-toplevel)"
transcript="$logs/remote-delegation.txt"
: >"$transcript"

note() { printf '%s\n' "$*" | tee -a "$transcript"; }
failed=0
pass() { note "PASS $*"; }
fail_check() { note "FAIL $*"; failed=1; }
die() { note "FAIL setup: $*"; exit 1; }

work="$(mktemp -d)"
chmod 0755 "$work"
trap 'rm -rf "$work"' EXIT
# member.sh acts on $app_root, node 1 unless a step says otherwise.
app_root="$root1"
# shellcheck source=../lib/member.sh
. "$here/../lib/member.sh"

remote=proof-hosted
cap() { printf 'ryeos.execute.service.%s' "$1"; }
push_cap="$(cap remote/push)"
# The writes node 2 admits from node 1 for the operator: what a push sends.
hosted_writes="$(cap objects/has),$(cap objects/put),$(cap system/push-head)"
attest="ryeos.attest.request.forwarded-operator"

# on NODE-ROOT ARGS...: the CLI as NODE-ROOT's operator; stdout to $work/out,
# stderr to $work/err, the exit status in $rc.
rc=0
on() {
    local root="$1"
    shift
    rc=0
    RYEOS_APP_ROOT="$root" timeout 300 "$ryeos" "$@" >"$work/out" 2>"$work/err" </dev/null || rc=$?
}
on_ok() {
    on "$@"
    ((rc == 0)) || die "ryeos ${*:2} on ${1##*/} exited $rc: $(tail -c 1500 "$work/err")"
}
field() { python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); d=d.get("result", d) if isinstance(d, dict) else d; v=d.get(sys.argv[2], "") if isinstance(d, dict) else ""; print(v if isinstance(v, str) else json.dumps(v))' "$work/out" "$1"; }
public_field() { curl -fsS "http://$1/public-key" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)[sys.argv[1]])' "$2"; }

note "Remote delegation node proof: a push under a delegation is refused outside what the delegation lends"
note "commit: $(git -C "$repo" rev-parse HEAD); run: ${GITHUB_RUN_ID:-local}/${GITHUB_RUN_ATTEMPT:-1}"
for bin in "${NODE_PROOF_RYEOS_BIN:-$ryeos}" "${NODE_PROOF_RYEOSD_BIN:-$(dirname "$ryeos")/ryeosd}"; do
    [[ -x "$bin" ]] && note "sha256 $(sha256sum -- "$bin" | awk '{print $1}') $(basename "$bin")"
done
note "node 1: $bind1; node 2: $bind2"

# ---------------------------------------------------------------------------
# Setup.
# ---------------------------------------------------------------------------
site1="$(public_field "$bind1" site_id)" || die "node 1 serves no /public-key"
fp2="$(public_field "$bind2" fingerprint)" || die "node 2 serves no /public-key"
note "node 1 site $site1; node 2 key fp $fp2"

on_ok "$root2" execute service:remote/descriptor --no-project --no-stream \
    --input "$(python3 -I -c 'import json,sys; print(json.dumps({"name": sys.argv[1], "url": "http://" + sys.argv[2]}))' "$remote" "$bind2")"
# The descriptor's bytes are signed: write them exactly as answered.
python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); d=d.get("result", d); sys.stdout.write(d["yaml"])' "$work/out" >"$work/descriptor.yaml" \
    || die "node 2's descriptor answer carries no yaml"
[[ -s "$work/descriptor.yaml" ]] || die "node 2's descriptor answer carries no yaml"
chmod 0644 "$work/descriptor.yaml"
on_ok "$root1" remote configure "$remote" --url "http://$bind2" --descriptor "$work/descriptor.yaml" \
    --expect-fingerprint "$fp2"
note "node 1 pinned node 2 as $remote from its signed descriptor"

# Node 2 needs a role to name in a token; the token's direct scopes carry
# what each claim is for.
# The role file is written on node 2 stopped and put in its authority log by
# the operator's edit line, as a start of that node takes it.
work2="${NODE_PROOF_2_WORK:-$(cd "$root2/.." && pwd)}"
"$here/../lib/node-stop.sh" --work "$work2" >&2 || die "node 2 did not stop"
app_root="$root2"
member_role "$(cap publication/list)"
log_member_role || die "node 2's member role could not be logged"
app_root="$root1"
"$here/../lib/node-start.sh" --work "$work2" >&2 || die "node 2 did not start again"
on_ok "$root2" admission-token --class remote_node --role member --scopes "$attest" \
    --label proof-origin-node --ttl-secs 600
cp "$work/out" "$work/node-token.json"
node_token="$(python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); d=d.get("result", d); print(d["token"])' "$work/node-token.json")" \
    || die "the remote_node token answer carries no token"
on_ok "$root1" remote admit --remote "$remote" --token "$node_token" --scopes "$attest"
note "node 2 admitted node 1's key as a remote node: $(head -c 300 "$work/out")"

on_ok "$root2" admission-token --class remote_principal --origin-site-id "$site1" --role member \
    --scopes "$hosted_writes" --label proof-origin-operator --ttl-secs 600
principal_token="$(python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); d=d.get("result", d); print(d["token"])' "$work/out")" \
    || die "the remote_principal token answer carries no token"
on_ok "$root1" remote admit --as-principal --remote "$remote" --token "$principal_token" \
    --scopes "$hosted_writes" --custody file
note "node 2 admitted node 1's operator as a remote principal: $(head -c 300 "$work/out")"

project="$work/project"
mkdir -p "$project/.ryeos/knowledge"
printf 'name: remote-delegation-proof\n' >"$project/.ryeos/manifest.yaml"
printf 'pushed by the remote delegation node proof\n' >"$project/.ryeos/knowledge/note.md"
chmod -R a+rX "$project"

# ---------------------------------------------------------------------------
# Claim 1: a delegation that does not lend the HEAD write refuses it.
# ---------------------------------------------------------------------------
object_writes="$(cap objects/has),$(cap objects/put)"
on_ok "$root1" remote delegate --remote "$remote" --scopes "$object_writes" --lifetime-secs 3600
note "node 1's operator signed a delegation lending only $object_writes"
on "$root1" --project "$project" remote push "$remote"
if ((rc != 0)) && grep -q "$(cap system/push-head)" "$work/err" "$work/out"; then
    pass "claim 1: the push is refused outside the delegation, naming $(cap system/push-head): $(tail -c 400 "$work/err")"
else
    fail_check "claim 1: the push exited $rc, want a refusal naming $(cap system/push-head): $(tail -c 800 "$work/err") $(head -c 400 "$work/out")"
fi

# ---------------------------------------------------------------------------
# Claim 2: a delegation that lends all three writes lets the push through.
# ---------------------------------------------------------------------------
on_ok "$root1" remote delegate --remote "$remote" --scopes "$hosted_writes" --lifetime-secs 3600
note "node 1's operator signed a delegation lending $hosted_writes"
on "$root1" --project "$project" remote push "$remote"
if ((rc == 0)); then
    snapshot="$(field snapshot_hash)"
    [[ "$snapshot" =~ ^[0-9a-f]{64}$ ]] \
        && pass "claim 2: the push under the wider delegation succeeded (snapshot $snapshot)" \
        || fail_check "claim 2: the push answered without a snapshot hash: $(head -c 600 "$work/out")"
else
    fail_check "claim 2: the push under the wider delegation exited $rc: $(tail -c 1500 "$work/err")"
fi

# ---------------------------------------------------------------------------
# Claim 3: a delegation longer than the role's named limit is refused.
# ---------------------------------------------------------------------------
on "$root1" remote delegate --remote "$remote" --scopes "$hosted_writes" --lifetime-secs 99999999
if ((rc != 0)) && grep -q "delegation_lifetime_exceeds_limit" "$work/err" "$work/out"; then
    pass "claim 3: a delegation past the role's limit is refused: $(tail -c 300 "$work/err")"
else
    fail_check "claim 3: the long delegation exited $rc, want delegation_lifetime_exceeds_limit: $(tail -c 800 "$work/err") $(head -c 400 "$work/out")"
fi

if ((failed)); then
    note "RESULT: FAIL"
    exit 1
fi
note "RESULT: PASS"
