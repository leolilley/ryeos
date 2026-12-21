#!/usr/bin/env bash
# ryeos:signed:2026-12-21T09:16:37Z:84da9053d8052623a2d0b907269a8b593bdccdcab87ab9830f1c8f57b913346f:ed25519.EoR2rdrgETJ2s2F+3MUa1cN6fiha1AIilfI0MY4LWGMS1/gLcsnV03Xddv3pz2D9RsXBnre+2wixSPGgCQImBQ==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# Two nodes: an identity holding remote/push pushes a project from node 1 to
# node 2, and an identity without it is refused. Every step uses the shipped
# CLI only.
#
#   setup    node 2 exports its signed descriptor; node 1 pins it with
#            `remote configure`. Node 2's operator mints two one-time tokens:
#            a remote_node token admitting node 1's key to attest forwarded
#            requests, and a remote_principal token bound to node 1's site
#            for the object and HEAD writes a push makes. Node 1's operator
#            claims both with `remote admit` (the second `--as-principal`,
#            stating `--custody file`; the first states the node key's own)
#            and signs a delegation for those writes with `remote delegate`.
#   claim 1  node 1's operator, whose full grant holds remote/push at scope
#            any, pushes a project to node 2, which records its HEAD.
#   claim 2  member M on node 1, admitted by token for a role without
#            remote/push, is refused `missing_required_capability` by the
#            service gate, before any path is read.
#   claim 3  the same operator choosing `outbound_principal: node` is past the
#            node-signature check (its full grant holds the capability), and
#            M, holding remote/push but not the node-signature capability,
#            is refused `node_signature_not_granted`.
#
# Reads NODE_PROOF_NODES (at least 2), NODE_PROOF_<n>_BIND,
# NODE_PROOF_<n>_APP_ROOT, NODE_PROOF_RYEOS and NODE_PROOF_LOGS. Writes its
# transcript to $NODE_PROOF_LOGS/remote-push.txt.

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
transcript="$logs/remote-push.txt"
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

note "Remote push node proof: an identity with remote/push pushes to another node; one without it is refused"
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
app_root="$root2"
member_role "$(cap publication/list)"
app_root="$root1"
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

on_ok "$root1" remote delegate --remote "$remote" --scopes "$hosted_writes" --lifetime-secs 3600
note "node 1's operator signed a delegation to $remote for $hosted_writes"

project="$work/project"
mkdir -p "$project/.ryeos/knowledge"
printf 'name: remote-push-proof\n' >"$project/.ryeos/manifest.yaml"
printf 'pushed by the remote push node proof\n' >"$project/.ryeos/knowledge/note.md"
chmod -R a+rX "$project"

# Member M: admitted for a role holding remote/list only.
member_role "$(cap remote/list)"
make_key m
admit_member m "$(cap remote/list)"

# ---------------------------------------------------------------------------
# Claim 1: the operator pushes.
# ---------------------------------------------------------------------------
on "$root1" --project "$project" remote push "$remote"
if ((rc == 0)); then
    snapshot="$(field snapshot_hash)"
    [[ "$snapshot" =~ ^[0-9a-f]{64}$ ]] \
        && pass "claim 1: node 1's operator pushed the project to node 2 (snapshot $snapshot, applied $(field applied))" \
        || fail_check "claim 1: the push answered without a snapshot hash: $(head -c 600 "$work/out")"
else
    fail_check "claim 1: the operator's push exited $rc: $(tail -c 1500 "$work/err")"
fi

# ---------------------------------------------------------------------------
# Claim 2: M, without remote/push, is refused by the gate.
# ---------------------------------------------------------------------------
push_input() { python3 -I -c 'import json,sys; d={"remote": sys.argv[1], "project": sys.argv[2]}; d.update({"outbound_principal": sys.argv[3]} if len(sys.argv) > 3 else {}); print(json.dumps(d))' "$@"; }
got="$(as_key m remote/push "$(push_input "$remote" "$project")")"
if [[ "$got" == "403 "* && "$got" == *missing_required_capability* && "$got" == *"$push_cap"* ]]; then
    pass "claim 2: M without remote/push is refused by the service gate: ${got:0:200}"
else
    fail_check "claim 2: M's push answered '${got:0:400}', want 403 missing_required_capability naming $push_cap"
fi

# ---------------------------------------------------------------------------
# Claim 3: choosing the node's signature needs the node-signature capability.
# ---------------------------------------------------------------------------
got="$(as_key operator remote/push "$(push_input "$remote" "$project" node)")"
if [[ "$got" != *node_signature_not_granted* ]]; then
    pass "claim 3: the operator's full grant is past the node-signature check: ${got:0:200}"
else
    fail_check "claim 3: the operator choosing the node's signature was refused: ${got:0:400}"
fi
member_role "$(cap remote/list),$push_cap"
got="$(as_key m remote/push "$(push_input "$remote" "$project" node)")"
if [[ "$got" == "403 "* && "$got" == *node_signature_not_granted* ]]; then
    pass "claim 3: M holding remote/push but not the node-signature capability is refused: ${got:0:200}"
else
    fail_check "claim 3: M choosing the node's signature answered '${got:0:400}', want 403 node_signature_not_granted"
fi

if ((failed)); then
    note "RESULT: FAIL"
    exit 1
fi
note "RESULT: PASS"
