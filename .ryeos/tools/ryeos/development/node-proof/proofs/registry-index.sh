#!/usr/bin/env bash
# ryeos:signed:2026-12-24T19:43:35Z:489e7e4cf03d4df7d48d15c733cdd9992d613f266578f69449caf62728f47319:ed25519.9UOc1CFguZrfjZaqiGWMY7t0sbT1BxaSuhqcbyVX13KRVSPvEAkrV5yI8qG+z0DgdzzzCCY/VfxCE0IJFRi7CA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# Two nodes: node 1 publishes and is the registry, node 2 pins it and reads
# what its signed index lists with service:bundle/registry-index. Four claims,
# in order, one `PASS` line each:
#
#   1. Before anything is pulled the read names the published record (its
#      hash equal to the one `ryeos publish` printed), holds none of it, and
#      says a pull would fetch it. It writes nothing: node 2's staging area
#      and its highest-index-seen record are byte-identical before and after.
#   2. After a pull, one signed apply-plan and a restart installed it, the
#      read says it is held at this record and a pull is already current.
#   3. Node 1 publishes a successor version. The read names it, says node 2
#      holds another version (the first), and that a pull would update from
#      the first to the successor, and the first entry still reads already
#      current; again nothing is written.
#   4. A pull of the successor with replace, one apply-plan naming the
#      replace and a restart installed it, and the read answers already
#      current for the successor.
#
# The workflow has already brought both nodes up and trusts the development
# publisher key. This script does not bring nodes up or down and uses no sudo.
# Reads NODE_PROOF_NODES (at least 2), NODE_PROOF_<n>_BIND,
# NODE_PROOF_<n>_APP_ROOT and NODE_PROOF_RYEOS, which the workflow sets. It
# must run from the repository root, as the workflow does.

set -euo pipefail
export LC_ALL=C

nodes="${NODE_PROOF_NODES:?NODE_PROOF_NODES is not set}"
# The binary the nodes were brought up with, which knows every command the
# nodes' bundles declare.
ryeos="${NODE_PROOF_RYEOS_BIN:-${NODE_PROOF_RYEOS:?NODE_PROOF_RYEOS is not set}}"
[[ "$nodes" =~ ^[1-9][0-9]*$ ]] || { printf 'NODE_PROOF_NODES must be a whole number\n' >&2; exit 2; }
((nodes >= 2)) || { printf 'this proof needs two nodes; NODE_PROOF_NODES is %s\n' "$nodes" >&2; exit 2; }
[[ -x "$ryeos" ]] || { printf 'no ryeos binary at %s\n' "$ryeos" >&2; exit 2; }
bind1="${NODE_PROOF_1_BIND:?NODE_PROOF_1_BIND is not set}"
bind2="${NODE_PROOF_2_BIND:?NODE_PROOF_2_BIND is not set}"
root1="${NODE_PROOF_1_APP_ROOT:?NODE_PROOF_1_APP_ROOT is not set}"
root2="${NODE_PROOF_2_APP_ROOT:?NODE_PROOF_2_APP_ROOT is not set}"

repo_root="$(cd "$(dirname "$0")/../../../../../.." && pwd)"
sign_dev="$repo_root/.ryeos/tools/ryeos/development/maintainer/lib/sign-dev.sh"
[[ -x "$sign_dev" ]] || { printf 'no signing helper at %s\n' "$sign_dev" >&2; exit 2; }

# A name no shipped bundle uses, published at two versions.
bundle=ri-notes
v1=1.0.0
v2=1.1.0
registry=ri-registry

work="$(mktemp -d "${TMPDIR:-/tmp}/registry-index.XXXXXX")"
trap 'rm -rf -- "$work"' EXIT
out="$work/out"
err="$work/err"
rc=0

fail() {
    local claim="$1" what="$2"
    printf 'FAIL %s: %s\n' "$claim" "$what" >&2
    if [[ -s "$out" ]]; then printf -- '--- stdout\n' >&2; head -c 6000 "$out" >&2; fi
    if [[ -s "$err" ]]; then printf -- '--- stderr\n' >&2; head -c 6000 "$err" >&2; fi
    exit 1
}

# Run the ryeos CLI against node <n>, keeping stdout and stderr apart in
# $out and $err and the exit status in $rc. A command that fails does not
# stop the script: the caller decides what the status means.
node_cli() {
    local app_root="$1"
    shift
    : >"$out"
    : >"$err"
    rc=0
    RYEOS_APP_ROOT="$app_root" timeout 300 "$ryeos" "$@" >"$out" 2>"$err" </dev/null || rc=$?
}

# Like node_cli, but a non-zero exit is the claim's failure.
node_cli_ok() {
    local claim="$1" app_root="$2"
    shift 2
    node_cli "$app_root" "$@"
    ((rc == 0)) || fail "$claim" "ryeos $* exited $rc"
}

# One top-level field of the JSON answer in $out, from the answer itself or
# from its `result` object, printed as JSON text. Empty output when absent.
answer_field() {
    python3 -I -c '
import json, sys
try:
    doc = json.load(open(sys.argv[1]))
except Exception:
    sys.exit(0)
if not isinstance(doc, dict):
    sys.exit(0)
name = sys.argv[2]
if name in doc:
    value = doc[name]
elif isinstance(doc.get("result"), dict) and name in doc["result"]:
    value = doc["result"][name]
else:
    sys.exit(0)
print(value if isinstance(value, str) else json.dumps(value))
' "$out" "$1"
}

require_field() {
    local claim="$1" name="$2" value
    value="$(answer_field "$name")"
    [[ -n "$value" ]] || fail "$claim" "the answer carries no \`$name\`"
    printf '%s' "$value"
}

# Wait until node <app root> reports Running and ready.
wait_ready() {
    local claim="$1" app_root="$2" deadline=$((SECONDS + 240)) state
    while :; do
        state="$(timeout 30 "$ryeos" node status --json --app-root "$app_root" 2>/dev/null | python3 -I -c '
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
        ((SECONDS < deadline)) || fail "$claim" "the node at $app_root did not become ready in 240s"
        sleep 2
    done
}

# Stop a node and start it again: the runit host service, applying whatever
# signed requests were queued while it ran.
restart_node() {
    local claim="$1" app_root="$2"
    node_cli_ok "$claim" "$app_root" stop
    node_cli_ok "$claim" "$app_root" start
    wait_ready "$claim" "$app_root"
}

# The entries of a node's staging directory, one name per line.
staging_listing() {
    local dir="$1/.ryeos/state/bundle-staging"
    if [[ -d "$dir" ]]; then
        find "$dir" -mindepth 1 -maxdepth 1 -printf '%f\n' | sort
    fi
}


# The read, as node 2's own key: the whole service answer in $out.
read_index() {
    local claim="$1"
    node_cli_ok "$claim" "$root2" execute service:bundle/registry-index \
        --no-project --no-stream --input '{}'
}

# What the read must leave alone on node 2: the highest index seen and the
# staging area, as one digest.
held_digest() {
    {
        if [[ -d "$root2/.ryeos/state/registry-index" ]]; then
            (cd "$root2/.ryeos/state/registry-index" && find . -type f -print0 | sort -z | xargs -0 -r sha256sum)
        fi
        staging_listing "$root2"
    } | sha256sum | cut -d' ' -f1
}

# One entry of the read's answer for <version>, as JSON, or fail.
entry_of() {
    local claim="$1" version="$2"
    python3 -I -c '
import json, sys
doc = json.load(open(sys.argv[1]))
body = doc.get("result", doc)
for entry in body["entries"]:
    if entry["name"] == sys.argv[2] and entry["version"] == sys.argv[3]:
        print(json.dumps({"entry": entry, "newer": body["newer_than_seen"], "sequence": body["index_sequence"]}))
        sys.exit(0)
sys.exit("the read lists no %s %s" % (sys.argv[2], sys.argv[3]))
' "$out" "$bundle" "$version" 2>"$err" || fail "$claim" "the read does not list $bundle $version"
}

field_is() {
    local claim="$1" json="$2" path="$3" want="$4" got
    got="$(printf '%s' "$json" | python3 -I -c '
import json, sys
node = json.load(sys.stdin)
for part in sys.argv[1].split("."):
    node = node[part]
print(node if isinstance(node, str) else json.dumps(node))
' "$path")" || fail "$claim" "no $path in $json"
    [[ "$got" == "$want" ]] || fail "$claim" "$path is $got, expected $want"
}

make_bundle() {
    local version="$1" dir="$work/bundles/$bundle-$1"
    mkdir -p "$dir/.ryeos"
    printf 'name: %s\nversion: %s\nprovides_kinds: []\nrequires_kinds: []\n' "$bundle" "$version" >"$dir/.ryeos/manifest.yaml"
    chmod 0644 "$dir/.ryeos/manifest.yaml"
    (cd "$repo_root" && "$sign_dev" "$dir/.ryeos/manifest.yaml") >"$out" 2>"$err" \
        || fail setup "signing the manifest of $bundle $version failed"
}

publish_share() {
    local claim="$1" not_after
    not_after="$(date -u -d '+1 hour' +%Y-%m-%dT%H:%M:%SZ)"
    node_cli_ok "$claim" "$root1" publish "$bundle" --not-after "$not_after" --json
    share="$(require_field "$claim" share)"
    expect="$(printf '%s' "$share" | python3 -I -c 'import json,sys; print(json.load(sys.stdin).get("expect",""))')"
    publisher_node="$(printf '%s' "$share" | python3 -I -c 'import json,sys; print(json.load(sys.stdin).get("node",""))')"
    [[ "$expect" =~ ^[0-9a-f]{64}$ ]] || fail "$claim" "publish printed no record hash"
}

umask 022
make_bundle "$v1"
make_bundle "$v2"
node_cli_ok setup "$root1" stop
node_cli_ok setup "$root1" bundle install "$bundle" "$work/bundles/$bundle-$v1"
node_cli_ok setup "$root1" start
wait_ready setup "$root1"
publish_share setup
hash1="$expect"
node_cli_ok setup "$root2" registry add "$registry" "http://$bind1" --node "$publisher_node" --json
restart_node setup "$root2"

# Claim 1
claim1="claim 1 (the read lists the record and writes nothing)"
before="$(held_digest)"
read_index "$claim1"
found="$(entry_of "$claim1" "$v1")"
field_is "$claim1" "$found" entry.record_hash "$hash1"
field_is "$claim1" "$found" entry.held.state none
field_is "$claim1" "$found" entry.pull_would.action fetch
field_is "$claim1" "$found" newer true
[[ "$(held_digest)" == "$before" ]] || fail "$claim1" "the read changed node 2's highest index seen or its stages"
read_index "$claim1"
[[ "$(held_digest)" == "$before" ]] || fail "$claim1" "a second read changed node 2"
printf 'PASS claim 1: the read names %s %s with record hash %s, holds none, would fetch it, and node 2 is byte-identical after two reads\n' "$bundle" "$v1" "$hash1"

# Claim 2
claim2="claim 2 (installed, the read says already current)"
node_cli_ok "$claim2" "$root2" pull "$bundle@$v1" --from "$registry"
stage="$(python3 -I -c '
import json, sys
doc = json.load(open(sys.argv[1]))
body = doc if "stages" in doc else doc.get("result", {})
stage = body["stages"][0]
print("%s:%s:%s" % (stage["bundle_name"], stage["tree_digest"], stage["record_hash"]))
' "$out" 2>"$err")" || fail "$claim2" "the pull staged nothing"
[[ "${stage##*:}" == "$hash1" ]] || fail "$claim2" "the pull staged record ${stage##*:}, the read named $hash1"
node_cli_ok "$claim2" "$root2" node bundle-staging apply-plan --stage "$stage" --json
restart_node "$claim2" "$root2"
read_index "$claim2"
found="$(entry_of "$claim2" "$v1")"
field_is "$claim2" "$found" entry.held.state this_record
field_is "$claim2" "$found" entry.pull_would.action already_current
field_is "$claim2" "$found" newer false
printf 'PASS claim 2: after the pull of the record the read named and one apply-plan, the read says %s %s is held at this record and a pull is already current\n' "$bundle" "$v1"

# Claim 3
claim3="claim 3 (a successor is named, with its update)"
node_cli_ok "$claim3" "$root1" stop
node_cli_ok "$claim3" "$root1" bundle remove "$bundle"
node_cli_ok "$claim3" "$root1" bundle install "$bundle" "$work/bundles/$bundle-$v2"
node_cli_ok "$claim3" "$root1" start
wait_ready "$claim3" "$root1"
publish_share "$claim3"
hash2="$expect"
before="$(held_digest)"
read_index "$claim3"
found="$(entry_of "$claim3" "$v2")"
field_is "$claim3" "$found" entry.record_hash "$hash2"
field_is "$claim3" "$found" entry.held.state other_version
field_is "$claim3" "$found" entry.held.version "$v1"
field_is "$claim3" "$found" entry.pull_would.action update
field_is "$claim3" "$found" entry.pull_would.from_version "$v1"
field_is "$claim3" "$found" entry.pull_would.to_version "$v2"
field_is "$claim3" "$found" newer true
first="$(entry_of "$claim3" "$v1")"
field_is "$claim3" "$first" entry.pull_would.action already_current
[[ "$(held_digest)" == "$before" ]] || fail "$claim3" "the read changed node 2"
printf 'PASS claim 3: the read names %s %s (record %s), node 2 holds %s, a pull would update %s to %s, the first entry still reads already current, and node 2 is byte-identical\n' "$bundle" "$v2" "$hash2" "$v1" "$v1" "$v2"

# Claim 4
claim4="claim 4 (the successor installed, already current)"
node_cli_ok "$claim4" "$root2" pull "$bundle@$v2" --from "$registry" --replace
stage="$(python3 -I -c '
import json, sys
doc = json.load(open(sys.argv[1]))
body = doc if "stages" in doc else doc.get("result", {})
stage = body["stages"][0]
print("%s:%s:%s" % (stage["bundle_name"], stage["tree_digest"], stage["record_hash"]))
' "$out" 2>"$err")" || fail "$claim4" "the update pull staged nothing"
[[ "${stage##*:}" == "$hash2" ]] || fail "$claim4" "the pull staged record ${stage##*:}, the read named $hash2"
node_cli_ok "$claim4" "$root2" node bundle-staging apply-plan --stage "$stage" --replace "$bundle" --json
restart_node "$claim4" "$root2"
read_index "$claim4"
found="$(entry_of "$claim4" "$v2")"
field_is "$claim4" "$found" entry.held.state this_record
field_is "$claim4" "$found" entry.pull_would.action already_current
printf 'PASS claim 4: the update pull staged the record the read named, one apply-plan with replace installed it, and the read says %s %s is already current\n' "$bundle" "$v2"
