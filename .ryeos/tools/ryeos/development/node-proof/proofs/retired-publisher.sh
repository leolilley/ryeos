#!/usr/bin/env bash
# ryeos:signed:2026-12-18T16:24:20Z:d6a71cf883a65c2c180eb1613ebc678b671c39e1f4d33e00be059adcd68be4bf:ed25519.cgFwmABFql57xdCqvzpt/JTTtqUomxtXlCdHMAkWRA30lX98EM1lT5UQJ2BuqJgD+gqxcEMiWjcvViZAPlQgAg==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# A retired publisher on one node. The node trusts the development publisher
# key (the workflow initialises it with that key's trust file); the key's
# private half is public by design. Three claims, in order, one `PASS` line
# each, after a setup that installs one development-signed bundle:
#
#   1. After the development key is retired on the stopped node (`ryeos trust
#      retire`) and the node is restarted, the bundle installed before the
#      retirement is still listed: a retired signer still verifies what the
#      node held when it was retired.
#   2. `ryeos node doctor` reports the retirement: the signer list shows the
#      key retired, and the known_public_trust row is a warning that names the
#      key under retired_known_public.
#   3. A fresh bundle signed with the same key is refused at install with
#      trust_signer_retired, and it is not listed after the node starts again.
#
# The workflow has already brought the node up (initialised, host setup,
# started, doctor clean). This script does not bring nodes up or down and uses
# no sudo. It stops and starts the node itself, because a trust change and a
# bundle install both need it stopped.
#
# Reads NODE_PROOF_NODES (at least 1), NODE_PROOF_1_APP_ROOT and
# NODE_PROOF_RYEOS, which the workflow sets. It must run from the repository
# root, as the workflow does.

set -euo pipefail
export LC_ALL=C

nodes="${NODE_PROOF_NODES:?NODE_PROOF_NODES is not set}"
ryeos="${NODE_PROOF_RYEOS:?NODE_PROOF_RYEOS is not set}"
[[ "$nodes" =~ ^[1-9][0-9]*$ ]] || { printf 'NODE_PROOF_NODES must be a whole number\n' >&2; exit 2; }
[[ -x "$ryeos" ]] || { printf 'no ryeos binary at %s\n' "$ryeos" >&2; exit 2; }
root1="${NODE_PROOF_1_APP_ROOT:?NODE_PROOF_1_APP_ROOT is not set}"

repo_root="$(cd "$(dirname "$0")/../../../../../.." && pwd)"
sign_dev="$repo_root/.ryeos/tools/ryeos/development/maintainer/lib/sign-dev.sh"
[[ -x "$sign_dev" ]] || { printf 'no signing helper at %s\n' "$sign_dev" >&2; exit 2; }

# The development publisher's fingerprint, as the repository's trust file
# names it.
dev_fp=741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
grep -q "fingerprint = \"$dev_fp\"" "$repo_root/bundles/.ryeos/PUBLISHER_TRUST.toml" \
    || { printf 'the repository trust file does not name %s\n' "$dev_fp" >&2; exit 2; }

# Names no shipped bundle uses.
held=np-retire-held
fresh=np-retire-fresh

work="$(mktemp -d "${TMPDIR:-/tmp}/retired-publisher.XXXXXX")"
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


make_bundle() {
    local name="$1" dir="$work/bundles/$1"
    mkdir -p "$dir/.ryeos"
    printf 'name: %s\nversion: 1.0.0\nprovides_kinds: []\nrequires_kinds: []\n' "$name" >"$dir/.ryeos/manifest.yaml"
    chmod 0644 "$dir/.ryeos/manifest.yaml"
    (cd "$repo_root" && "$sign_dev" "$dir/.ryeos/manifest.yaml") >"$out" 2>"$err" \
        || fail "setup" "signing the manifest of $name failed"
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

# ---------------------------------------------------------------------------
# Setup: one bundle signed with the development key, installed while the key
# is active.
# ---------------------------------------------------------------------------
umask 022
make_bundle "$held"
node_cli_ok setup "$root1" stop
node_cli_ok setup "$root1" bundle install "$held" "$work/bundles/$held"
node_cli_ok setup "$root1" start
wait_ready setup "$root1"
node_cli_ok setup "$root1" bundle list
[[ "$(listed "$held")" == yes ]] || fail setup "$held is not listed after install"

# Retire the development key. A trust change needs the node stopped; the
# retirement is read at the next start.
node_cli_ok setup "$root1" stop
node_cli_ok setup "$root1" trust retire "$dev_fp"
node_cli_ok setup "$root1" start
wait_ready setup "$root1"

# ---------------------------------------------------------------------------
# Claim 1: the bundle installed before the retirement is still listed.
# ---------------------------------------------------------------------------
claim1="claim 1 (installed bundle survives the retirement)"
node_cli_ok "$claim1" "$root1" bundle list
[[ "$(listed "$held")" == yes ]] || fail "$claim1" "$held is not listed after the key was retired"
printf 'PASS claim 1: %s, installed before its signer was retired, is still listed after the restart\n' "$held"

# ---------------------------------------------------------------------------
# Claim 2: the node doctor reports the retired signer.
# ---------------------------------------------------------------------------
claim2="claim 2 (doctor reports the retired signer)"
# Doctor exits non-zero when any row fails, but still prints its report; the
# report is what is checked, not the exit status.
node_cli "$root1" node doctor --json --no-bundles
python3 -I -c '
import json, sys
doc = json.load(open(sys.argv[1]))
rows = {row["name"]: row for row in doc["checks"]}
row = rows.get("known_public_trust")
if row is None:
    sys.exit("the report has no known_public_trust row")
if row["status"] != "warning":
    sys.exit("known_public_trust is %r, expected a warning: %r" % (row["status"], row["detail"]))
if sys.argv[2] not in row["detail"].get("retired_known_public", []):
    sys.exit("known_public_trust does not name %s as retired: %r" % (sys.argv[2], row["detail"]))
' "$out" "$dev_fp" 2>"$err" || fail "$claim2" "the doctor report does not show the development key retired"
node_cli_ok "$claim2" "$root1" trust list
grep -q "$dev_fp" "$out" || fail "$claim2" "trust list does not name $dev_fp"
python3 -I -c '
import json, sys
text = open(sys.argv[1]).read()
doc = json.loads(text)
records = doc.get("signers") or doc.get("result", {}).get("signers") or []
mine = [r for r in records if r.get("fingerprint") == sys.argv[2]]
if not mine or any(r.get("status") != "retired" for r in mine):
    sys.exit("the signer list does not show %s retired: %r" % (sys.argv[2], mine))
' "$out" "$dev_fp" 2>"$err" || fail "$claim2" "the signer list does not show the development key retired"
printf 'PASS claim 2: ryeos node doctor warns with retired_known_public naming %s, and the signer list shows it retired\n' "$dev_fp"

# ---------------------------------------------------------------------------
# Claim 3: a fresh bundle signed with the retired key is refused.
# ---------------------------------------------------------------------------
claim3="claim 3 (fresh bundle signed by the retired key refused)"
make_bundle "$fresh"
node_cli_ok "$claim3" "$root1" stop
node_cli "$root1" bundle install "$fresh" "$work/bundles/$fresh"
((rc != 0)) || fail "$claim3" "installing $fresh, signed by a retired key, was not refused"
grep -q 'trust_signer_retired' "$out" "$err" \
    || fail "$claim3" "the refusal does not name trust_signer_retired"
node_cli_ok "$claim3" "$root1" start
wait_ready "$claim3" "$root1"
node_cli_ok "$claim3" "$root1" bundle list
[[ "$(listed "$fresh")" == no ]] || fail "$claim3" "$fresh is listed although its install was refused"
[[ "$(listed "$held")" == yes ]] || fail "$claim3" "$held is no longer listed"
printf 'PASS claim 3: installing %s, signed by the retired key, was refused with trust_signer_retired and it is not listed\n' "$fresh"
