#!/usr/bin/env bash
# ryeos:signed:2026-12-27T08:33:04Z:62db5930714a82ecfdd96d52c08a01616fcdec4e7d6880985b0a27c265ea9eb7:ed25519.1NtrP5fG/2vz1hK0W6kEwMpnS6i3AO5pKYboXBQRjMBtoHddEQZNYO5iGZgmZhVFjRImd9CIqBpXnem+XIIlCA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# Two nodes: node 1 has installed a bundle that declares a sync root node 2 has
# no bundle for. A project holding a file under that root is
# pushed two ways. Every step uses the shipped CLI only.
#
#   claim 1  a push that is not strict goes through, and its result lists the
#            root's file as left out with the reason receiver_lacks_root.
#   claim 2  a strict push is refused remote_sync_root_missing, naming the
#            root, before anything is uploaded; node 2's counts on the push
#            that follows show it held nothing from it, and a second strict
#            push is refused again.
#
# Reads NODE_PROOF_NODES (at least 2), NODE_PROOF_<n>_BIND,
# NODE_PROOF_<n>_APP_ROOT, NODE_PROOF_RYEOS and NODE_PROOF_LOGS. Writes its
# transcript to $NODE_PROOF_LOGS/remote-push-sync-table.txt.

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
transcript="$logs/remote-push-sync-table.txt"
: >"$transcript"

note() { printf '%s\n' "$*" | tee -a "$transcript"; }
failed=0
pass() { note "PASS $*"; }
fail_check() { note "FAIL $*"; failed=1; }
die() { note "FAIL setup: $*"; exit 1; }

repo_root="$repo"
sign_dev="$repo_root/.ryeos/tools/ryeos/development/maintainer/lib/sign-dev.sh"
[[ -x "$sign_dev" ]] || { printf 'no signing helper at %s\n' "$sign_dev" >&2; exit 2; }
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
hosted_writes="$(cap objects/has),$(cap objects/put),$(cap system/push-head),$(cap system/sync-table),$(cap objects/get),$(cap objects/closure/get)"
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

note "Sync table node proof: a push leaves out the roots the receiving node lacks"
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

on_ok "$root1" remote delegate --remote "$remote" --scopes "$hosted_writes" --lifetime-secs 3600
note "node 1's operator signed a delegation to $remote for $hosted_writes"

# ---------------------------------------------------------------------------
# Setup 2: node 1 installs a bundle declaring a sync root node 2 lacks.
# ---------------------------------------------------------------------------
root_dir=".ryeos/origin-demo"
bundle=origin-demo-bundle
bdir="$work/bundles/$bundle"
mkdir -p "$bdir/.ryeos"
printf 'name: %s\nversion: 1.0.0\nprovides_kinds: []\nrequires_kinds: []\nsync_include:\n  - root: %s\n    shape: directory\n' "$bundle" "$root_dir" >"$bdir/.ryeos/manifest.yaml"
chmod 0644 "$bdir/.ryeos/manifest.yaml"
(cd "$repo_root" && "$sign_dev" "$bdir/.ryeos/manifest.yaml") >"$work/sign.out" 2>"$work/sign.err" \
    || die "signing the manifest of $bundle failed: $(tail -c 800 "$work/sign.err")"

wait_ready() {
    local root="$1" deadline=$((SECONDS + 240)) state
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
        ((SECONDS < deadline)) || die "the node at $root did not become ready in 240s"
        sleep 2
    done
}

# pull_read OBJECTS BLOBS: ask node 2, as node 1's operator, for objects and
# blobs under the project's head by name. Node 2 serves only what its own head
# reaches, so a pulled hash is node 2's own word that its head holds it, and a
# refusal is its word that it does not (or that it has no head). The answer
# is left in $work/out and $work/err, the exit status in $rc.
pulled=0
# Whether the last pull was refused by node 2 as `pull_hashes_not_found`
# naming HASH: its own word that its head does not reach it. Any other
# failure (a lapsed grant, a network error) is not that answer.
refused_not_found() {
    ((rc != 0)) && grep -q pull_hashes_not_found "$work/out" "$work/err" && grep -q "$1" "$work/out" "$work/err"
}
pull_read() {
    local input
    pulled=$((pulled + 1))
    input="$(python3 -I -c '
import json, sys
print(json.dumps({
    "remote": sys.argv[1],
    "root": {"kind": "project_head", "project": {"kind": "named", "name": sys.argv[2]}},
    "object_hashes": [h for h in sys.argv[3].split(",") if h],
    "blob_hashes": [h for h in sys.argv[4].split(",") if h],
    "output_dir": sys.argv[5],
}))' "$remote" "$project_name" "$1" "$2" "$work/pulled-$pulled")"
    on "$root1" execute service:remote/pull --no-project --no-stream --input "$input"
}

# `stop` and `start` are command items of the installed package, which the
# binary finds beside its own directory: node 1's installed copy (the one
# node-up laid out) runs them, not the bare build binary.
ryeos="${NODE_PROOF_RYEOS_BIN:-$ryeos}" on_ok "$root1" stop
# A refusal of the development-signed bundle ends the proof as a failure: the
# root cannot be declared without it, so nothing below would mean anything.
on "$root1" bundle install "$bundle" "$bdir"
((rc == 0)) || die "node 1 refused to install $bundle (exit $rc), so the root is not declared: $(tail -c 1500 "$work/err")"
ryeos="${NODE_PROOF_RYEOS_BIN:-$ryeos}" on_ok "$root1" start
wait_ready "$root1"
note "node 1 installed $bundle, whose sync table root is $root_dir"

project_name=sync-table-proof
project="$work/project"
mkdir -p "$project/.ryeos/knowledge" "$project/$root_dir"
printf 'name: %s\n' "$project_name" >"$project/.ryeos/manifest.yaml"
printf 'every node takes this\n' >"$project/.ryeos/knowledge/note.md"
printf 'only node 1 takes this\n' >"$project/$root_dir/note.md"
chmod -R a+rX "$project"
kept_blob="$(sha256sum "$project/.ryeos/knowledge/note.md" | awk '{print $1}')"
left_blob="$(sha256sum "$project/$root_dir/note.md" | awk '{print $1}')"

# ---------------------------------------------------------------------------
# Claim 2 first: a strict push is refused before anything is uploaded.
# ---------------------------------------------------------------------------
on "$root1" --project "$project" remote push "$remote" --strict true
if ((rc != 0)) && grep -q remote_sync_root_missing "$work/out" "$work/err" && grep -q "$root_dir" "$work/out" "$work/err"; then
    pass "claim 2: a strict push is refused remote_sync_root_missing, naming $root_dir"
else
    fail_check "claim 2: the strict push exited $rc: $(head -c 600 "$work/out") $(tail -c 600 "$work/err")"
fi
pull_read "" "$kept_blob"
if refused_not_found "$kept_blob"; then
    pass "claim 2: after the strict push node 2 serves nothing under the project's head: it has none"
else
    fail_check "claim 2: after only a strict push node 2 did not answer pull_hashes_not_found for the kept blob (exit $rc): $(head -c 400 "$work/out") $(tail -c 400 "$work/err")"
fi

# ---------------------------------------------------------------------------
# Claim 1: a push that is not strict goes through, reports the root, and sends
# nothing under it. Node 2 is asked about each object before it is uploaded,
# so its answers are the measure of its copy: the tree is the two files (the
# manifest and the note), its blobs and objects went up, none were already there (so the strict
# push above left nothing on node 2, and no head), and the root's file is not
# among them.
# ---------------------------------------------------------------------------
on "$root1" --project "$project" remote push "$remote"
if ((rc == 0)); then
    left_out="$(field left_out)"
    if [[ "$left_out" == *receiver_lacks_root* && "$left_out" == *"$root_dir"* ]]; then
        pass "claim 1: the push went through and reported $root_dir left out as receiver_lacks_root"
    else
        fail_check "claim 1: the push's left_out does not report the root: ${left_out:0:600}"
    fi
    entries="$(field tree_entries)"
    uploaded="$(field blobs_uploaded)"
    skipped="$(field blobs_skipped)"
    objects_up="$(field objects_uploaded)"
    objects_skipped="$(field objects_skipped)"
    if [[ "$entries" == 2 && "$uploaded" == 2 && "$skipped" == 0 && "$objects_skipped" == 0 && "$objects_up" =~ ^[0-9]+$ && "$objects_up" -ge 1 ]]; then
        pass "claim 1: node 2 received a tree of $entries files: $uploaded blobs and $objects_up objects uploaded, $skipped blobs and $objects_skipped objects already held: the strict push left nothing behind"
    else
        fail_check "claim 1: tree_entries=$entries blobs_uploaded=$uploaded blobs_skipped=$skipped objects_uploaded=$objects_up objects_skipped=$objects_skipped, want 2 files, exactly 2 blobs uploaded, at least 1 object uploaded and nothing already held"
    fi
    snapshot="$(field snapshot_hash)"
    tree="$(field tree_hash)"
    pull_read "$snapshot,$tree" "$kept_blob"
    if ((rc == 0)); then
        pass "claim 1: node 2's own head serves the pushed snapshot $snapshot, its tree $tree and the kept file's blob"
    else
        fail_check "claim 1: node 2 did not serve the pushed snapshot, tree and kept blob: $(head -c 400 "$work/out") $(tail -c 600 "$work/err")"
    fi
    pull_read "" "$left_blob"
    if refused_not_found "$left_blob"; then
        pass "claim 1: node 2's head does not hold the blob of the file under $root_dir: ${left_blob:0:16}"
    else
        fail_check "claim 1: node 2 did not answer pull_hashes_not_found for the blob of the file under $root_dir (exit $rc): $(head -c 400 "$work/out") $(tail -c 400 "$work/err")"
    fi
else
    fail_check "claim 1: the push exited $rc: $(tail -c 1500 "$work/err")"
fi

# A second strict push is refused by node 1 from the table, before any call
# that could move node 2's head; node 2 is then asked again, and still serves
# the snapshot the non-strict push made.
on "$root1" --project "$project" remote push "$remote" --strict true
if ((rc != 0)) && grep -q remote_sync_root_missing "$work/out" "$work/err"; then
    pass "claim 2: a second strict push is refused remote_sync_root_missing"
else
    fail_check "claim 2: the second strict push exited $rc: $(head -c 400 "$work/out") $(tail -c 400 "$work/err")"
fi
if [[ -n "${snapshot:-}" ]]; then
    pull_read "$snapshot,$tree" ""
    if ((rc == 0)); then
        pass "claim 2: after the second strict push node 2's head still serves $snapshot"
    else
        fail_check "claim 2: node 2 no longer serves $snapshot after the second strict push: $(head -c 400 "$work/out") $(tail -c 600 "$work/err")"
    fi
fi

if ((failed)); then
    note "RESULT: FAIL"
    exit 1
fi
note "RESULT: PASS"
