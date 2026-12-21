#!/usr/bin/env bash
# ryeos:signed:2026-12-18T16:24:20Z:8bc71f4344938962358788bde6c5718d8e765d376b6f137dcde92506bf9f0445:ed25519.VmpJcfmgWa742CdzOZ06cyiujdXOVsuJee+LxW1kIOi4sTiAllmYap183kdCGvOj3HMU+GLBbfbz1oxCSbMYDA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# Two nodes, one publishing and one pulling. Node 1 is the publisher and
# registry; node 2 is the puller. Three claims, in order, one `PASS` line each:
#
#   1. The publisher's signed index is served keylessly: a plain `curl` of
#      /published/index, with no credential, names every published bundle with
#      the record hash its publication carries, and is valid for exactly the
#      profile's `index_validity_secs`.
#   2. A pull by name through a pinned registry stages a three-bundle
#      dependency chain (root requires mid, mid requires base), and one signed
#      apply-plan installs the three in dependency order at the next start.
#   3. A pull by name of a version the index does not list is refused with its
#      typed code before anything is staged, and the puller's staging area is
#      exactly as it was.
#
# The workflow has already brought both nodes up (initialised, host setup,
# started, doctor clean) and trusts the development publisher key. This script
# does not bring nodes up or down and uses no sudo. It signs three throwaway
# bundle manifests with that development key, installs them on node 1 with the
# node stopped, restarts node 1, publishes them, and then drives node 2.
#
# Reads NODE_PROOF_NODES (at least 2), NODE_PROOF_<n>_BIND,
# NODE_PROOF_<n>_APP_ROOT and NODE_PROOF_RYEOS, which the workflow sets. It
# must run from the repository root, as the workflow does.

set -euo pipefail
export LC_ALL=C

nodes="${NODE_PROOF_NODES:?NODE_PROOF_NODES is not set}"
ryeos="${NODE_PROOF_RYEOS:?NODE_PROOF_RYEOS is not set}"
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

# Names no shipped bundle uses; versions chosen so each requirement is a caret
# range the next one up satisfies.
base=np-chain-base
mid=np-chain-mid
top=np-chain-root
base_version=1.0.0
mid_version=1.2.0
top_version=2.0.0
registry=np-registry

work="$(mktemp -d "${TMPDIR:-/tmp}/two-node-pull.XXXXXX")"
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

# ---------------------------------------------------------------------------
# Three throwaway bundles, signed with the development key, installed on
# node 1 with the node stopped.
# ---------------------------------------------------------------------------
claim_setup="setup"
umask 022
make_bundle() {
    local name="$1" version="$2" requires="$3" dir="$work/bundles/$1"
    mkdir -p "$dir/.ryeos"
    {
        printf 'name: %s\nversion: %s\nprovides_kinds: []\nrequires_kinds: []\n' "$name" "$version"
        if [[ -n "$requires" ]]; then
            printf 'requires_bundles:\n- name: %s\n  version: ^1\n' "$requires"
        fi
    } >"$dir/.ryeos/manifest.yaml"
    chmod 0644 "$dir/.ryeos/manifest.yaml"
    (cd "$repo_root" && "$sign_dev" "$dir/.ryeos/manifest.yaml") >"$out" 2>"$err" \
        || fail "$claim_setup" "signing the manifest of $name failed"
}
make_bundle "$base" "$base_version" ""
make_bundle "$mid" "$mid_version" "$base"
make_bundle "$top" "$top_version" "$mid"

# Install needs the node stopped; dependencies go first so each bundle's
# requirement is met by what is already installed.
node_cli_ok "$claim_setup" "$root1" stop
for name in "$base" "$mid" "$top"; do
    node_cli_ok "$claim_setup" "$root1" bundle install "$name" "$work/bundles/$name"
done
node_cli_ok "$claim_setup" "$root1" start
wait_ready "$claim_setup" "$root1"

# ---------------------------------------------------------------------------
# Claim 1: the signed index is served keylessly and names each publication.
# ---------------------------------------------------------------------------
claim1="claim 1 (keyless signed index)"
not_after="$(date -u -d '+1 hour' +%Y-%m-%dT%H:%M:%SZ)"
declare -A record_hash
publisher_node=""
for name in "$base" "$mid" "$top"; do
    node_cli_ok "$claim1" "$root1" publish "$name" --not-after "$not_after" --json
    share="$(require_field "$claim1" share)"
    expect="$(printf '%s' "$share" | python3 -I -c 'import json,sys; print(json.load(sys.stdin).get("expect",""))')"
    node_fp="$(printf '%s' "$share" | python3 -I -c 'import json,sys; print(json.load(sys.stdin).get("node",""))')"
    [[ "$expect" =~ ^[0-9a-f]{64}$ ]] || fail "$claim1" "publish of $name printed no record hash (expect)"
    [[ -n "$node_fp" ]] || fail "$claim1" "publish of $name printed no node fingerprint"
    record_hash[$name]="$expect"
    publisher_node="$node_fp"
done

: >"$out"
: >"$err"
timeout 60 curl -fsS "http://$bind1/published/index" >"$out" 2>"$err" \
    || fail "$claim1" "GET http://$bind1/published/index without a credential failed"
python3 -I -c '
import json, sys
doc = json.load(open(sys.argv[1]))
entries = doc["body"]["entries"]
want = json.loads(sys.argv[2])
seen = {}
for entry in entries:
    seen[entry["name"]] = entry["record_hash"]
for name, record_hash in want.items():
    if seen.get(name) != record_hash:
        sys.exit("the index entry for %s is %r, expected record hash %s" % (name, seen.get(name), record_hash))
' "$out" "$(python3 -I -c 'import json,sys; print(json.dumps(dict(zip(sys.argv[1::2], sys.argv[2::2]))))' \
    "$base" "${record_hash[$base]}" "$mid" "${record_hash[$mid]}" "$top" "${record_hash[$top]}")" \
    2>"$err" || fail "$claim1" "the served index does not name the published bundles with their record hashes"
python3 -I -c '
import datetime, re, sys
doc = __import__("json").load(open(sys.argv[1]))
want = None
for line in open(sys.argv[2]):
    found = re.match(r"\s*index_validity_secs:\s*([0-9]+)\s*$", line)
    if found:
        want = int(found.group(1))
if want is None:
    sys.exit("the profile states no index_validity_secs")
def instant(text):
    return datetime.datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)
span = int((instant(doc["body"]["valid_until"]) - instant(doc["body"]["generated_at"])).total_seconds())
if span != want:
    sys.exit("the index is valid for %d seconds, the profile states %d" % (span, want))
print(span)
' "$out" "$repo_root/bundles/.ryeos/node/init/profiles/standard.yaml" >"$work/validity" 2>"$err" \
    || fail "$claim1" "the served index validity does not equal the profile's index_validity_secs"
printf 'PASS claim 1: valid_until minus generated_at is %s seconds, the standard profile'"'"'s index_validity_secs\n' "$(cat "$work/validity")"
printf 'PASS claim 1: the publisher serves its signed index keylessly, naming %s, %s and %s with their record hashes\n' "$base" "$mid" "$top"

# ---------------------------------------------------------------------------
# Claim 2: pin node 1 as a registry on node 2, pull the chain's top by name,
# apply the plan, restart, and see all three installed.
# ---------------------------------------------------------------------------
claim2="claim 2 (chain pulled by name, installed in order)"
node_cli_ok "$claim2" "$root2" registry add "$registry" "http://$bind1" --node "$publisher_node" --json
[[ "$(require_field "$claim2" status)" == queued ]] || fail "$claim2" "registry add did not queue the pin"
# The pin takes effect at the next start.
restart_node "$claim2" "$root2"

node_cli_ok "$claim2" "$root2" pull "$top@$top_version" --from "$registry"
stage_flags=()
mapfile -t stage_flags < <(python3 -I -c '
import json, sys
doc = json.load(open(sys.argv[1]))
body = doc if "plan" in doc else doc.get("result", {})
plan = [entry["name"] for entry in body["plan"]]
if plan != sys.argv[2:5]:
    sys.exit("the plan is %r, expected %r" % (plan, sys.argv[2:5]))
stages = body["stages"]
if [stage["bundle_name"] for stage in stages] != plan:
    sys.exit("the stages do not follow the plan")
for stage in stages:
    if stage["status"] != "staged":
        sys.exit("stage %s has status %r" % (stage["bundle_name"], stage["status"]))
    print("%s:%s:%s" % (stage["bundle_name"], stage["tree_digest"], stage["record_hash"]))
' "$out" "$base" "$mid" "$top" 2>"$err") || fail "$claim2" "the pull did not plan and stage the chain dependencies first"
((${#stage_flags[@]} == 3)) || fail "$claim2" "expected three stages, got ${#stage_flags[@]}"
for name in "$base" "$mid" "$top"; do
    [[ ! -e "$root2/.ryeos/bundles/$name" ]] || fail "$claim2" "the pull put $name in the bundle root before any apply"
done

apply_args=(node bundle-staging apply-plan)
for flag in "${stage_flags[@]}"; do
    apply_args+=(--stage "$flag")
done
node_cli_ok "$claim2" "$root2" "${apply_args[@]}" --json
[[ "$(require_field "$claim2" status)" == queued ]] || fail "$claim2" "apply-plan did not queue"
restart_node "$claim2" "$root2"

node_cli_ok "$claim2" "$root2" bundle list
python3 -I -c '
import json, sys
doc = json.load(open(sys.argv[1]))
body = doc if "bundles" in doc else doc.get("result", {})
installed = [entry["name"] for entry in body["bundles"]]
staged = [entry["name"] for entry in body.get("staged", [])]
for name in sys.argv[2:5]:
    if name not in installed:
        sys.exit("%s is not installed (installed: %s)" % (name, installed))
    if name in staged:
        sys.exit("%s is still staged" % name)
' "$out" "$base" "$mid" "$top" 2>"$err" || fail "$claim2" "bundle list does not show the chain installed"
printf 'PASS claim 2: node 2 pulled %s@%s by name through a pinned registry, staged %s, %s, %s, and one apply-plan installed them at the next start\n' \
    "$top" "$top_version" "$base" "$mid" "$top"

# ---------------------------------------------------------------------------
# Claim 3: a version the index does not list is refused by its typed code and
# stages nothing.
# ---------------------------------------------------------------------------
claim3="claim 3 (unlisted version refused, nothing staged)"
before="$(staging_listing "$root2")"
node_cli "$root2" pull "$top@9.9.9" --from "$registry"
((rc != 0)) || fail "$claim3" "a pull of $top@9.9.9 was not refused"
grep -q 'index_unknown_version' "$out" "$err" \
    || fail "$claim3" "the refusal does not name index_unknown_version"
after="$(staging_listing "$root2")"
[[ "$before" == "$after" ]] \
    || fail "$claim3" "the staging area changed: before [$before] after [$after]"
printf 'PASS claim 3: a pull of %s@9.9.9 was refused with index_unknown_version and node 2 staged nothing\n' "$top"
