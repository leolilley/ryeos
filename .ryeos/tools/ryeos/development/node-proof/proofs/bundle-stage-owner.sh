#!/usr/bin/env bash
# ryeos:signed:2026-12-25T11:47:51Z:21501dffb47fa5de1dcee1a8aafe0b804814f109ee6e674e65f18f0be48b9706:ed25519.Dhtf3IGwlJQit+OmhTVscwhWKETgwmgPZoNcjEYI/7AIZIRpUjCpd5wyKVGAF2kMmQ14Gl3t3gX3PGPZZg3DBg==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# A staged bundle belongs to the identity that staged it: the identity that
# stages is the identity that clears its own staging. Two nodes. Node 2
# publishes one throwaway bundle; node 1 pins node 2 as a registry and hosts
# two members at scope own, A and B. Every step uses the shipped CLI only.
#
#   1. A pulls the bundle by name through the registry: it is staged on node 1
#      (one entry in the staging area, the stage answered with its tree digest).
#   2. B asks to clear A's stage by its digest: refused as a stage that does
#      not exist (the same status and code as a digest nothing staged), and A's
#      stage is still in the staging area.
#   3. B clears with `all` at scope own: removes nothing, A's stage remains.
#   4. A clears its own stage by its digest: removed, the staging area is
#      empty.
#
# Reads NODE_PROOF_NODES (at least 2), NODE_PROOF_<n>_BIND,
# NODE_PROOF_<n>_APP_ROOT, NODE_PROOF_RYEOS and NODE_PROOF_LOGS. Writes its
# transcript to $NODE_PROOF_LOGS/bundle-stage-owner.txt.

set -euo pipefail
export LC_ALL=C

nodes="${NODE_PROOF_NODES:?NODE_PROOF_NODES is not set}"
ryeos="${NODE_PROOF_RYEOS:?NODE_PROOF_RYEOS is not set}"
logs="${NODE_PROOF_LOGS:?NODE_PROOF_LOGS is not set}"
[[ "$nodes" =~ ^[1-9][0-9]*$ ]] || { printf 'NODE_PROOF_NODES must be a whole number\n' >&2; exit 2; }
((nodes >= 2)) || { printf 'this proof needs two nodes; NODE_PROOF_NODES is %s\n' "$nodes" >&2; exit 2; }
[[ -x "$ryeos" ]] || { printf 'no ryeos binary at %s\n' "$ryeos" >&2; exit 2; }
bind2="${NODE_PROOF_2_BIND:?NODE_PROOF_2_BIND is not set}"
root1="${NODE_PROOF_1_APP_ROOT:?NODE_PROOF_1_APP_ROOT is not set}"
root2="${NODE_PROOF_2_APP_ROOT:?NODE_PROOF_2_APP_ROOT is not set}"
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(git -C "$here" rev-parse --show-toplevel)"
transcript="$logs/bundle-stage-owner.txt"
: >"$transcript"

note() { printf '%s\n' "$*" | tee -a "$transcript"; }
failed=0
pass() { note "PASS $*"; }
fail_check() { note "FAIL $*"; failed=1; }
die() { note "FAIL setup: $*"; exit 1; }
expect_status() { # label want-status got-line
    local status="${3%% *}"
    [[ "$status" == "$2" ]] && pass "$1: ${3:0:240}" || fail_check "$1: got '${3:0:400}', want status $2"
}

sign_dev="$repo/.ryeos/tools/ryeos/development/maintainer/lib/sign-dev.sh"
[[ -x "$sign_dev" ]] || { printf 'no signing helper at %s\n' "$sign_dev" >&2; exit 2; }
work="$(mktemp -d)"
chmod 0755 "$work"
trap 'rc=$?; rm -rf "$work"; ((rc == 0)) || printf "FAIL the proof stopped with exit %s\n" "$rc" | tee -a "$transcript" >&2' EXIT
# member.sh acts on $app_root: node 1, which hosts the members.
app_root="$root1"
# shellcheck source=../lib/member.sh
. "$here/../lib/member.sh"

cap() { printf 'ryeos.execute.service.%s' "$1"; }

rc=0
on() { # NODE-ROOT ARGS...: the CLI as that node's operator
    local root="$1"
    shift
    rc=0
    RYEOS_APP_ROOT="$root" timeout 300 "$ryeos" "$@" >"$work/out" 2>"$work/err" </dev/null || rc=$?
}
on_ok() {
    on "$@"
    ((rc == 0)) || die "ryeos ${*:2} on ${1##*/} exited $rc: $(tail -c 1500 "$work/err")"
}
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
# The entries of node 1's staging area, one name per line.
staging() {
    local dir="$root1/.ryeos/state/bundle-staging"
    { find "$dir" -mindepth 1 -maxdepth 1 -printf '%f\n' 2>/dev/null \
        || sudo -n find "$dir" -mindepth 1 -maxdepth 1 -printf '%f\n' 2>/dev/null \
        || true; } | sort
}
body_field() { # NAME LINE: a field of the JSON body of an as_key line, or empty
    python3 -I -c '
import json, sys
status, _, body = sys.argv[2].partition(" ")
try:
    doc, _ = json.JSONDecoder().raw_decode(body.lstrip())
except Exception:
    print("")
    sys.exit(0)
doc = doc.get("result", doc) if isinstance(doc, dict) else doc
value = doc
for part in sys.argv[1].split("."):
    value = value[int(part)] if isinstance(value, list) else (value or {}).get(part, "") if isinstance(value, dict) else ""
print(value if isinstance(value, str) else json.dumps(value))
' "$1" "$2"
}

note "bundle stage owner: the identity that stages is the identity that clears its own staging"
note "commit: $(git -C "$repo" rev-parse HEAD); run: ${GITHUB_RUN_ID:-local}/${GITHUB_RUN_ATTEMPT:-1}"
for bin in "${NODE_PROOF_RYEOS_BIN:-$ryeos}" "${NODE_PROOF_RYEOSD_BIN:-$(dirname "$ryeos")/ryeosd}"; do
    [[ -x "$bin" ]] && note "sha256 $(sha256sum -- "$bin" | awk '{print $1}') $(basename "$bin")"
done
note "node 1 (members): $root1; node 2 (publisher): $bind2"

# ---------------------------------------------------------------------------
# Setup: node 2 installs and publishes one throwaway bundle, signed with the
# development key.
# ---------------------------------------------------------------------------
umask 022
bundle=np-stage-own
version=1.0.0
registry=np-stage-registry
bdir="$work/bundles/$bundle"
mkdir -p "$bdir/.ryeos"
printf 'name: %s\nversion: %s\nprovides_kinds: []\nrequires_kinds: []\n' "$bundle" "$version" >"$bdir/.ryeos/manifest.yaml"
chmod 0644 "$bdir/.ryeos/manifest.yaml"
(cd "$repo" && "$sign_dev" "$bdir/.ryeos/manifest.yaml") >"$work/sign.out" 2>"$work/sign.err" \
    || die "signing the manifest of $bundle failed: $(tail -c 800 "$work/sign.err")"

# `stop` and `start` are command items of the installed package, which the
# binary finds beside its own directory: the installed copy runs them.
ryeos="${NODE_PROOF_RYEOS_BIN:-$ryeos}" on_ok "$root2" stop
on "$root2" bundle install "$bundle" "$bdir"
((rc == 0)) || die "node 2 refused to install $bundle (exit $rc): $(tail -c 1500 "$work/err")"
ryeos="${NODE_PROOF_RYEOS_BIN:-$ryeos}" on_ok "$root2" start
wait_ready "$root2"
not_after="$(date -u -d '+1 hour' +%Y-%m-%dT%H:%M:%SZ)"
on_ok "$root2" publish "$bundle" --not-after "$not_after" --json
publisher_fp="$(python3 -I -c '
import json, sys
doc = json.load(open(sys.argv[1]))
doc = doc.get("result", doc)
share = doc["share"]
share = json.loads(share) if isinstance(share, str) else share
print(share["node"].removeprefix("fp:"))' "$work/out")" || die "the publish answer carries no node fingerprint"
[[ "$publisher_fp" =~ ^[0-9a-f]{64}$ ]] || die "the publisher fingerprint is '$publisher_fp'"
note "node 2 published $bundle@$version"

# Node 1 pins node 2 as a registry (taken at its next start), and hosts two
# members. The role is written before that restart, which logs it.
on_ok "$root1" registry add "$registry" "http://$bind2" --node "$publisher_fp" --json
make_key a
make_key b
pull="$(cap bundle/pull),$(cap bundle/pull.internal)"
member_role "$pull,$(cap bundle/stage-clear)@own"
note "role member installed: $pull and bundle/stage-clear at scope own"
stopped true || die "node 1 did not restart with the registry pin and the role"
wait_ready "$root1"
# The token carries only a read: the pull and the clear come from the role.
admit_member a "$(cap bundle/list)"
admit_member b "$(cap bundle/list)"

absent="$(printf 'f%.0s' $(seq 1 64))"
before="$(staging)"
[[ -z "$before" ]] || die "node 1's staging area was not empty at the start: $before"

# ---------------------------------------------------------------------------
# 1. A pulls the bundle: it is staged.
# ---------------------------------------------------------------------------
line="$(as_key a bundle/pull "{\"source\":\"$bundle@$version\",\"from\":\"$registry\",\"allow_internal\":true}")"
expect_status "1: A pulls $bundle@$version through the registry" 200 "$line"
digest="$(body_field stages.0.tree_digest "$line")"
[[ "$digest" =~ ^[0-9a-f]{64}$ ]] || { fail_check "1: the pull answered no tree digest for the stage: ${line:0:400}"; exit 1; }
staged_after_pull="$(staging)"
if [[ "$(printf '%s\n' "$staged_after_pull" | grep -c .)" == 1 ]]; then
    pass "1: node 1's staging area holds exactly one stage after A's pull ($digest)"
else
    fail_check "1: node 1's staging area holds '$staged_after_pull', expected one stage"
fi

# ---------------------------------------------------------------------------
# 2. B cannot clear A's stage; the refusal is the one for a stage that does not
#    exist.
# ---------------------------------------------------------------------------
line_b="$(as_key b bundle/stage-clear "{\"digests\":[\"$digest\"]}")"
line_absent="$(as_key b bundle/stage-clear "{\"digests\":[\"$absent\"]}")"
status_b="${line_b%% *}"
status_absent="${line_absent%% *}"
expect_status "2: B clearing A's stage is refused" 404 "$line_b"
expect_status "2: B clearing a digest nothing staged is refused" 404 "$line_absent"
code_b="$(body_field code "$line_b")"
code_absent="$(body_field code "$line_absent")"
if [[ "$status_b" == "$status_absent" && "$code_b" == "$code_absent" && -n "$code_b" ]]; then
    pass "2: the refusal for A's stage carries the status and code of the refusal for a stage that does not exist ($status_b $code_b)"
else
    fail_check "2: refusal for A's stage '$status_b $code_b' differs from a stage that does not exist '$status_absent $code_absent'"
fi
[[ "$(staging)" == "$staged_after_pull" ]] \
    && pass "2: A's stage is still in the staging area after B's refused clear" \
    || fail_check "2: the staging area changed after B's refused clear: '$(staging)'"

# ---------------------------------------------------------------------------
# 3. B clears everything it owns: nothing.
# ---------------------------------------------------------------------------
line_all="$(as_key b bundle/stage-clear '{"all":true}')"
expect_status "3: B clears all of its own stages" 200 "$line_all"
[[ "$(staging)" == "$staged_after_pull" ]] \
    && pass "3: A's stage is still in the staging area after B's clear of all (${line_all:0:200})" \
    || fail_check "3: the staging area changed after B's clear of all: '$(staging)'"

# ---------------------------------------------------------------------------
# 4. A clears its own stage.
# ---------------------------------------------------------------------------
line_a="$(as_key a bundle/stage-clear "{\"digests\":[\"$digest\"]}")"
expect_status "4: A clears its own stage" 200 "$line_a"
if [[ -z "$(staging)" ]]; then
    pass "4: the staging area is empty after A's clear (${line_a:0:200})"
else
    fail_check "4: the staging area still holds '$(staging)' after A's clear"
fi

note "result: $([[ $failed == 0 ]] && echo all claims passed || echo a claim failed)"
exit "$failed"
