#!/usr/bin/env bash
# ryeos:signed:2026-12-04T15:13:19Z:c854b3c6c3fa978367113699d4aa973755584080fcf5464dc2fa6d701902dccb:fje2nimp+WtDyRaTcm8mVeJDGOdGyUX+YxNpJEG3hhfXLXw2xAO9K5g4CucFUsWK9jJzrPrIh40jJ9hNWTqaDQ==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# A publisher key rotation on one node, with throwaway keys only: key A is
# pinned as a publisher and key B is its successor. The development key plays
# no part and nothing outside the proof's own temporary directory is written.
# Four claims, in order, one `PASS` line each, after a setup that pins A and
# installs one A-signed bundle:
#
#   1. After A signs a succession statement naming B and the statement is
#      applied on the stopped node (`ryeos trust succession-statement`, then
#      `ryeos trust succeed`), and the node is restarted, the bundle installed
#      before the rotation is still listed, and the signer list shows A
#      retired and B active.
#   2. The successor takes over A's standing. A bundle signed by B installs
#      natively and is listed. A second node, which pins B, publishes another
#      B-signed bundle; node 1 pins it as a registry, pulls it by name, the
#      pull stages it, one apply-plan activates it at the next start, and it
#      is listed.
#   3. A fresh bundle signed by A is refused at install with a typed code,
#      trust_signer_retired (the item-level trust_signer_retired_unheld is
#      accepted too, and the exact code seen is printed), and it is not listed
#      after the node starts again.
#   4. Applying the same statement again converges: no trust event is
#      written, the registry digest is unchanged, and the CLI says the
#      registry already holds the requested state.
#
# Node 1 is the rotated node and the puller; node 2 is the publisher. A pull
# never takes a name a native install holds, so the pulled bundle has a name
# node 1 does not hold.
#
# The workflow has already brought the node up (initialised, host setup,
# started, doctor clean). This script does not bring nodes up or down and uses
# no sudo. It stops and starts the node itself, because a trust change and a
# bundle install both need it stopped. Cleanup removes only the proof's
# temporary directory and never decides the exit status.
#
# Reads NODE_PROOF_NODES (at least 2), NODE_PROOF_1_BIND, NODE_PROOF_2_BIND,
# NODE_PROOF_1_APP_ROOT, NODE_PROOF_2_APP_ROOT and NODE_PROOF_RYEOS, which the workflow sets. It must run from the repository
# root, as the workflow does.

set -euo pipefail
export LC_ALL=C

nodes="${NODE_PROOF_NODES:?NODE_PROOF_NODES is not set}"
ryeos="${NODE_PROOF_RYEOS:?NODE_PROOF_RYEOS is not set}"
[[ "$nodes" =~ ^[1-9][0-9]*$ ]] || { printf 'NODE_PROOF_NODES must be a whole number\n' >&2; exit 2; }
((nodes >= 2)) || { printf 'this proof needs two nodes; NODE_PROOF_NODES is %s\n' "$nodes" >&2; exit 2; }
[[ -x "$ryeos" ]] || { printf 'no ryeos binary at %s\n' "$ryeos" >&2; exit 2; }
bind2="${NODE_PROOF_2_BIND:?NODE_PROOF_2_BIND is not set}"
root2="${NODE_PROOF_2_APP_ROOT:?NODE_PROOF_2_APP_ROOT is not set}"
root1="${NODE_PROOF_1_APP_ROOT:?NODE_PROOF_1_APP_ROOT is not set}"

repo_root="$(cd "$(dirname "$0")/../../../../../.." && pwd)"
sign_dev="$repo_root/.ryeos/tools/ryeos/development/maintainer/lib/sign-dev.sh"
[[ -x "$sign_dev" ]] || { printf 'no signing helper at %s\n' "$sign_dev" >&2; exit 2; }

# Names no shipped bundle uses.
held=rotation-held
successor=rotation-new
pulled=rotation-pulled
registry=np-rotation-registry
stale=rotation-stale

work="$(mktemp -d "${TMPDIR:-/tmp}/publisher-rotation.XXXXXX")"
# Cleanup never decides the outcome.
cleanup() {
    rm -rf -- "$work" 2>/dev/null || true
}
trap cleanup EXIT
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

# Run the ryeos CLI against the node at <app root>, keeping stdout and stderr
# apart in $out and $err and the exit status in $rc. A command that fails does
# not stop the script: the caller decides what the status means.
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

# A throwaway ed25519 key: $work/<name>.pem, its PUBLISHER_TRUST.toml at
# $work/<name>.trust.toml, and its fingerprint (sha256 of the raw public key)
# printed.
make_key() {
    local name="$1" public fp
    openssl genpkey -algorithm ed25519 -out "$work/$name.pem" 2>/dev/null
    chmod 600 "$work/$name.pem"
    public="$(openssl pkey -in "$work/$name.pem" -pubout -outform DER 2>/dev/null | tail -c 32 | base64 -w0)"
    fp="$(openssl pkey -in "$work/$name.pem" -pubout -outform DER 2>/dev/null | tail -c 32 | sha256sum | cut -d' ' -f1)"
    [[ "$fp" =~ ^[0-9a-f]{64}$ ]] || { printf 'could not derive the fingerprint of key %s\n' "$name" >&2; exit 2; }
    printf 'public_key = "ed25519:%s"\nfingerprint = "%s"\nowner = "node proof %s"\n' "$public" "$fp" "$name" >"$work/$name.trust.toml"
    printf '%s' "$fp"
}

# make_bundle NAME KEY: a bundle manifest signed by the throwaway key KEY.
make_bundle() {
    local name="$1" key="$2" dir="$work/bundles/$1"
    mkdir -p "$dir/.ryeos"
    printf 'name: %s\nversion: 1.0.0\nprovides_kinds: []\nrequires_kinds: []\n' "$name" >"$dir/.ryeos/manifest.yaml"
    chmod 0644 "$dir/.ryeos/manifest.yaml"
    (cd "$repo_root" && RYEOS_DEV_KEY="$work/$key.pem" "$sign_dev" "$dir/.ryeos/manifest.yaml") >"$out" 2>"$err" \
        || fail "setup" "signing the manifest of $name with key $key failed"
}

# Whether `bundle list` names a bundle as installed, printed as yes or no.
listed() {
    python3 -I -c '
import json, sys
doc = json.load(open(sys.argv[1]))
body = doc if "bundles" in doc else doc.get("result", {})
print("yes" if sys.argv[2] in [entry["name"] for entry in body["bundles"]] else "no")
' "$out" "$1" 2>"$err"
}

# The status `trust list` shows for a fingerprint, or `absent`.
signer_status() {
    python3 -I -c '
import json, sys
doc = json.load(open(sys.argv[1]))
records = doc.get("signers") or doc.get("result", {}).get("signers") or []
mine = [r.get("status") for r in records if r.get("fingerprint") == sys.argv[2]]
print(mine[0] if len(mine) == 1 else "absent")
' "$out" "$1" 2>"$err"
}

umask 022
fp_a="$(make_key a)"
fp_b="$(make_key b)"
[[ "$fp_a" != "$fp_b" ]] || { printf 'the two throwaway keys have one fingerprint\n' >&2; exit 2; }
dev_fp="$(grep -o 'fingerprint = "[0-9a-f]*"' "$repo_root/bundles/.ryeos/PUBLISHER_TRUST.toml" | grep -o '[0-9a-f]\{64\}' | head -n 1)"
[[ "$fp_a" != "$dev_fp" && "$fp_b" != "$dev_fp" ]] || { printf 'a throwaway key matches the development key\n' >&2; exit 2; }

# ---------------------------------------------------------------------------
# Setup: pin A as a publisher on the stopped node, install one A-signed bundle
# while A is active, and show it listed.
# ---------------------------------------------------------------------------
make_bundle "$held" a
node_cli_ok setup "$root1" stop
node_cli_ok setup "$root1" trust pin --from "$work/a.trust.toml" --role publisher
node_cli_ok setup "$root1" bundle install "$held" "$work/bundles/$held"
node_cli_ok setup "$root1" start
wait_ready setup "$root1"
node_cli_ok setup "$root1" bundle list
[[ "$(listed "$held")" == yes ]] || fail setup "$held is not listed after install"
printf 'setup: key A %s pinned, %s installed and listed\n' "$fp_a" "$held"

# A signs the statement naming B's public key. It needs no node.
statement="$work/succession.txt"
node_cli_ok setup "$root1" trust succession-statement \
    --old-key "$work/a.pem" --old-fingerprint "$fp_a" \
    --new-key "$work/b.trust.toml" --out "$statement"
[[ -s "$statement" ]] || fail setup "no succession statement was written"

# Apply it on the stopped node, then a real restart.
node_cli_ok setup "$root1" stop
node_cli_ok setup "$root1" trust succeed --from "$statement" --old "$fp_a" --json
[[ "$(require_field setup status)" == applied ]] || fail setup "trust succeed did not report applied"
events_first="$(require_field setup events_written)"
((events_first >= 1)) || fail setup "trust succeed wrote no trust event ($events_first)"
digest_first="$(require_field setup registry_digest)"
node_cli_ok setup "$root1" start
wait_ready setup "$root1"

# ---------------------------------------------------------------------------
# Claim 1: the bundle installed before the rotation is still listed, and the
# signer list shows the rotation.
# ---------------------------------------------------------------------------
claim1="claim 1 (A-signed bundle survives the rotation)"
node_cli_ok "$claim1" "$root1" bundle list
[[ "$(listed "$held")" == yes ]] || fail "$claim1" "$held is not listed after the rotation and restart"
node_cli_ok "$claim1" "$root1" trust list
[[ "$(signer_status "$fp_a")" == retired ]] || fail "$claim1" "the signer list does not show A $fp_a retired"
[[ "$(signer_status "$fp_b")" == active ]] || fail "$claim1" "the signer list does not show B $fp_b active"
printf 'PASS claim 1: %s, signed by A and installed before the rotation, is still listed after the restart; A %s is retired and B %s is active\n' "$held" "$fp_a" "$fp_b"

# ---------------------------------------------------------------------------
# Claim 2: a bundle signed by B installs and is listed.
# ---------------------------------------------------------------------------
claim2="claim 2 (B-signed bundles install, stage and apply)"
make_bundle "$successor" b
node_cli_ok "$claim2" "$root1" stop
node_cli_ok "$claim2" "$root1" bundle install "$successor" "$work/bundles/$successor"
node_cli_ok "$claim2" "$root1" start
wait_ready "$claim2" "$root1"
node_cli_ok "$claim2" "$root1" bundle list
[[ "$(listed "$successor")" == yes ]] || fail "$claim2" "$successor, signed by B, is not listed after install"
[[ "$(listed "$held")" == yes ]] || fail "$claim2" "$held is no longer listed"

# Node 2 pins B, installs a B-signed bundle and publishes it; node 1 pins node
# 2 as a registry and pulls the bundle by name.
make_bundle "$pulled" b
node_cli_ok "$claim2" "$root2" stop
node_cli_ok "$claim2" "$root2" trust pin --from "$work/b.trust.toml" --role publisher
node_cli_ok "$claim2" "$root2" bundle install "$pulled" "$work/bundles/$pulled"
node_cli_ok "$claim2" "$root2" start
wait_ready "$claim2" "$root2"
not_after="$(date -u -d '+1 hour' +%Y-%m-%dT%H:%M:%SZ)"
node_cli_ok "$claim2" "$root2" publish "$pulled" --not-after "$not_after" --json
share="$(require_field "$claim2" share)"
node_fp="$(printf '%s' "$share" | python3 -I -c 'import json,sys; print(json.load(sys.stdin).get("node",""))')"
[[ -n "$node_fp" ]] || fail "$claim2" "publish of $pulled printed no node fingerprint"

node_cli_ok "$claim2" "$root1" registry add "$registry" "http://$bind2" --node "$node_fp" --json
[[ "$(require_field "$claim2" status)" == queued ]] || fail "$claim2" "registry add did not queue the pin"
# The pin takes effect at the next start.
node_cli_ok "$claim2" "$root1" stop
node_cli_ok "$claim2" "$root1" start
wait_ready "$claim2" "$root1"

node_cli_ok "$claim2" "$root1" pull "$pulled@1.0.0" --from "$registry"
stage_flags=()
mapfile -t stage_flags < <(python3 -I -c '
import json, sys
doc = json.load(open(sys.argv[1]))
body = doc if "plan" in doc else doc.get("result", {})
plan = [entry["name"] for entry in body["plan"]]
if plan != [sys.argv[2]]:
    sys.exit("the plan is %r, expected %r" % (plan, [sys.argv[2]]))
for stage in body["stages"]:
    if stage["status"] != "staged":
        sys.exit("stage %s has status %r" % (stage["bundle_name"], stage["status"]))
    print("%s:%s:%s" % (stage["bundle_name"], stage["tree_digest"], stage["record_hash"]))
' "$out" "$pulled" 2>"$err") || fail "$claim2" "the pull did not plan and stage $pulled"
((${#stage_flags[@]} == 1)) || fail "$claim2" "expected one stage, got ${#stage_flags[@]}"
[[ ! -e "$root1/.ryeos/bundles/$pulled" ]] || fail "$claim2" "the pull put $pulled in the bundle root before any apply"

node_cli_ok "$claim2" "$root1" node bundle-staging apply-plan --stage "${stage_flags[0]}" --json
[[ "$(require_field "$claim2" status)" == queued ]] || fail "$claim2" "apply-plan did not queue"
node_cli_ok "$claim2" "$root1" stop
node_cli_ok "$claim2" "$root1" start
wait_ready "$claim2" "$root1"
node_cli_ok "$claim2" "$root1" bundle list
python3 -I -c '
import json, sys
doc = json.load(open(sys.argv[1]))
body = doc if "bundles" in doc else doc.get("result", {})
installed = [entry["name"] for entry in body["bundles"]]
staged = [entry["name"] for entry in body.get("staged", [])]
if sys.argv[2] not in installed:
    sys.exit("%s is not installed (installed: %s)" % (sys.argv[2], installed))
if sys.argv[2] in staged:
    sys.exit("%s is still staged" % sys.argv[2])
' "$out" "$pulled" 2>"$err" || fail "$claim2" "bundle list does not show $pulled applied"
printf 'PASS claim 2: %s, signed by B %s, installed natively; %s, signed by B and published by node 2, was pulled, staged, applied at the next start and is listed\n' "$successor" "$fp_b" "$pulled"

# ---------------------------------------------------------------------------
# Claim 3: a fresh bundle signed by A is refused with a typed retirement code.
# ---------------------------------------------------------------------------
claim3="claim 3 (fresh A-signed bundle refused)"
make_bundle "$stale" a
node_cli_ok "$claim3" "$root1" stop
node_cli "$root1" bundle install "$stale" "$work/bundles/$stale"
((rc != 0)) || fail "$claim3" "installing $stale, signed by retired key A, was not refused"
code="$(cat "$out" "$err" | grep -o 'trust_signer_retired\(_unheld\)\?' | head -n 1 || true)"
[[ -n "$code" ]] || fail "$claim3" "the refusal names neither trust_signer_retired nor trust_signer_retired_unheld"
cat "$out" "$err" | grep -q "$fp_a" || fail "$claim3" "the refusal does not name A $fp_a"
node_cli_ok "$claim3" "$root1" start
wait_ready "$claim3" "$root1"
node_cli_ok "$claim3" "$root1" bundle list
[[ "$(listed "$stale")" == no ]] || fail "$claim3" "$stale is listed although its install was refused"
[[ "$(listed "$held")" == yes && "$(listed "$successor")" == yes ]] || fail "$claim3" "an installed bundle is no longer listed"
printf 'PASS claim 3: installing %s, signed by retired key A, was refused with %s naming %s, and it is not listed\n' "$stale" "$code" "$fp_a"

# ---------------------------------------------------------------------------
# Claim 4: applying the same statement again converges.
# ---------------------------------------------------------------------------
claim4="claim 4 (reapplying the statement converges)"
node_cli_ok "$claim4" "$root1" stop
node_cli_ok "$claim4" "$root1" trust succeed --from "$statement" --old "$fp_a" --json
[[ "$(require_field "$claim4" events_written)" == 0 ]] || fail "$claim4" "the second apply wrote a trust event"
[[ "$(require_field "$claim4" registry_digest)" == "$digest_first" ]] || fail "$claim4" "the registry digest changed on the second apply"
node_cli_ok "$claim4" "$root1" trust succeed --from "$statement" --old "$fp_a"
grep -q 'already holds the requested state' "$out" || fail "$claim4" "the CLI does not report the statement as already applied"
node_cli_ok "$claim4" "$root1" start
wait_ready "$claim4" "$root1"
printf 'PASS claim 4: applying the statement a second time wrote no trust event, left registry digest %s unchanged, and the CLI reported the registry already holds the requested state\n' "$digest_first"
