#!/usr/bin/env bash
# ryeos:signed:2027-01-01T02:26:45Z:843d4f1d86f155eb39e285784df069182ece45008a9655cd0453edc7fdd296e2:ed25519.kSb+BYA1xxWGGLkeE0i15z+hf91beURj568Z9Pib+AJ7scs5w5fMG6iXajeo9AyDEUShSSdhZn4X98WtQUNOAw==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# A person's own bundle: installed into one person's space while the node runs,
# resolved by that person's runs only, bounded by the person's role, lapsing
# with the role, removable by its owner only. Two nodes. Node 2 publishes one
# throwaway bundle `np-own` (one tool that prints a marker); node 1 pins node 2
# as a registry and hosts two members, A and B. Every step uses the shipped CLI
# only.
#
# The node-wide apply of the same bundle is the LAST step, after A's removal:
# once np-own is a node bundle the name is taken for every person and every run
# resolves the tool, so any step after it could not tell an own bundle from the
# node's.
#
#   1. A pulls np-own (staged) and installs it (under another name the install is refused): registered.
#   2. A's run of the tool prints the marker; B's run and the operator's run of
#      the same tool are refused as no such item.
#   3. A installing the name again is refused (own_bundle_shadowed); the count
#      limit of the role (one) holds on the second install; B installing A's
#      stage is refused as a stage that does not exist.
#   4. The role loses the install capability: A's next run is refused with the
#      typed own_bundle_admission_lapsed (4xx), B's is still no such item;
#      the capability returned, A's run prints the marker again.
#   5. B removing A's bundle is refused as one that does not exist and it
#      stays; A removes it, and its next run is refused as no such item.
#   6. Last: the operator pulls np-own and applies it node-wide through a staged
#      plan; then both A's and B's runs print the marker.
#
# Reads NODE_PROOF_NODES (at least 2), NODE_PROOF_<n>_BIND,
# NODE_PROOF_<n>_APP_ROOT, NODE_PROOF_RYEOS and NODE_PROOF_LOGS. Writes its
# transcript to $NODE_PROOF_LOGS/own-bundles.txt.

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
transcript="$logs/own-bundles.txt"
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

# The run of the tool as NAME's key: "<status> <body>" like as_key.
run_tool() { # NAME
    local name="$1" rc=0 out="$work/run.out" err="$work/run.err"
    RYEOS_APP_ROOT="$root1" RYEOS_CLIENT_KEY="$work/$name.pem" timeout 120 "$ryeos" execute \
        "tool:np/own-tool" --no-project --no-stream >"$out" 2>"$err" </dev/null || rc=$?
    if ((rc == 0)); then
        printf '200 %s\n' "$(tr '\n' ' ' <"$out")"
    else
        python3 -I -c '
import re, sys
err = open(sys.argv[2]).read()
match = re.search(r"HTTP (\d{3}): (.*)", err)
print(match.group(1) + " " + match.group(2).strip()) if match else print("exit" + sys.argv[1], err.strip().splitlines()[-1:])
' "$rc" "$err"
    fi
}
# The operator's read of a failed launch's thread, for the transcript.
diagnose() { # LINE
    local thread
    thread="$(printf '%s' "$1" | grep -o 'T-[0-9a-f-]*' | head -1)"
    [[ -n "$thread" ]] || return 0
    note "diagnostics of $thread: $(as_key operator threads/diagnostics "{\"thread_id\":\"$thread\"}" | cut -c1-1500)"
}
no_such_item() { [[ "$1" == 4* && "$1" == *"not found"* ]]; }
ran_marker() { [[ "$1" == 200* && "$1" == *np-own-marker* ]]; }

note "own bundles: a person's own install is theirs alone, bounded by the role, and lapses with it"
note "commit: $(git -C "$repo" rev-parse HEAD); run: ${GITHUB_RUN_ID:-local}/${GITHUB_RUN_ATTEMPT:-1}"
for bin in "${NODE_PROOF_RYEOS_BIN:-$ryeos}" "${NODE_PROOF_RYEOSD_BIN:-$(dirname "$ryeos")/ryeosd}"; do
    [[ -x "$bin" ]] && note "sha256 $(sha256sum -- "$bin" | awk '{print $1}') $(basename "$bin")"
done
note "node 1 (members): $root1; node 2 (publisher): $bind2"

# ---------------------------------------------------------------------------
# Setup: node 2 installs and publishes np-own, signed with the development key.
# ---------------------------------------------------------------------------
umask 022
bundle=np-own
version=1.0.0
registry=np-own-registry
bdir="$work/bundles/$bundle"
mkdir -p "$bdir/.ryeos/tools/np"
printf 'name: %s\nversion: %s\nprovides_kinds: []\nrequires_kinds:\n- tool\nuses_kinds: []\n' "$bundle" "$version" >"$bdir/.ryeos/manifest.yaml"
cat >"$bdir/.ryeos/tools/np/own-tool.yaml" <<'YAML'
category: np
executor_id: "@subprocess"
execution_protocol: "protocol:ryeos/core/opaque"
effects: live
config:
  command: /bin/sh
  args: ['-c', 'echo np-own-marker']
YAML
chmod 0644 "$bdir/.ryeos/manifest.yaml" "$bdir/.ryeos/tools/np/own-tool.yaml"
(cd "$repo" && "$sign_dev" "$bdir/.ryeos/manifest.yaml" "$bdir/.ryeos/tools/np/own-tool.yaml") >"$work/sign.out" 2>"$work/sign.err" \
    || die "signing $bundle failed: $(tail -c 800 "$work/sign.err")"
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

on_ok "$root1" registry add "$registry" "http://$bind2" --node "$publisher_fp" --json
make_key a
make_key b
tool_cap="ryeos.execute.tool.np/own-tool"
pull="$(cap bundle/pull),$(cap bundle/pull.internal)"
export MEMBER_ROLE_NO_HOST_LIMITS=1
export MEMBER_ROLE_LIMITS="own_bundles_max_count=1,own_bundles_max_bytes=1048576"
full_role() { member_role "$pull,$(cap bundle/install-own)@own,$(cap bundle/remove-own)@own,$tool_cap"; }
full_role
note "role member installed: pull, own install and removal at scope own, the tool, limits 2 bundles and 1 MiB"
stopped true || die "node 1 did not restart with the registry pin and the role"
wait_ready "$root1"
admit_member a "$(cap bundle/list)"
admit_member b "$(cap bundle/list)"

pull_stage() { # NAME: NAME pulls np-own; prints the stage's tree digest
    local line digest
    line="$(as_key "$1" bundle/pull "{\"source\":\"$bundle@$version\",\"from\":\"$registry\",\"allow_internal\":true}")"
    [[ "${line%% *}" == 200 ]] || die "$1's pull answered: ${line:0:400}"
    digest="$(body_field stages.0.tree_digest "$line")"
    [[ "$digest" =~ ^[0-9a-f]{64}$ ]] || die "$1's pull answered no tree digest: ${line:0:400}"
    printf '%s' "$digest"
}

# ---------------------------------------------------------------------------
# 1. A pulls and installs.
# ---------------------------------------------------------------------------
digest_a="$(pull_stage a)"
line="$(as_key a bundle/install-own "{\"name\":\"mine\",\"staged_digest\":\"$digest_a\"}")"
expect_status "1: A installing np-own under another name is refused" 422 "$line"
[[ "$line" == *own_bundle_manifest_refused* ]] && pass "1: the refusal is own_bundle_manifest_refused (the manifest names np-own)" || fail_check "1: the refusal is not own_bundle_manifest_refused: ${line:0:300}"
digest_a="$(pull_stage a)"
line="$(as_key a bundle/install-own "{\"name\":\"np-own\",\"staged_digest\":\"$digest_a\"}")"
expect_status "1: A installs np-own" 200 "$line"
[[ "$(body_field registered "$line")" == true || "$line" == *'"registered":true'* ]] \
    && pass "1: the install answers registered" || fail_check "1: the install does not answer registered: ${line:0:300}"

# ---------------------------------------------------------------------------
# 2. Only A's run resolves the tool.
# ---------------------------------------------------------------------------
line="$(run_tool a)"
ran_marker "$line" && pass "2: A's run of the tool prints the marker (${line:0:120})" || { fail_check "2: A's run answered '${line:0:300}'"; diagnose "$line"; }
line="$(run_tool b)"
no_such_item "$line" && pass "2: B's run of the tool is refused as no such item (${line:0:160})" || fail_check "2: B's run answered '${line:0:300}'"
as_operator_line="$(RYEOS_APP_ROOT="$root1" timeout 120 "$ryeos" execute "tool:np/own-tool" --no-project --no-stream 2>&1 </dev/null | tail -c 300 || true)"
[[ "$as_operator_line" != *np-own-marker* ]] \
    && pass "2: the operator's run of the tool does not resolve it (nothing joined the node's bundles)" \
    || fail_check "2: the operator's run printed the marker: $as_operator_line"

# ---------------------------------------------------------------------------
# 3. The name is taken; the count limit holds; B cannot install A's stage.
# ---------------------------------------------------------------------------
digest_a2="$(pull_stage a)"
line="$(as_key a bundle/install-own "{\"name\":\"np-own\",\"staged_digest\":\"$digest_a2\"}")"
expect_status "3: A installing the name again is refused" 409 "$line"
[[ "$(body_field error_code "$line")" == own_bundle_shadowed || "$line" == *own_bundle_shadowed* ]] \
    && pass "3: the refusal is own_bundle_shadowed" || fail_check "3: the refusal is not own_bundle_shadowed: ${line:0:300}"
digest_a3="$(pull_stage a)"
line="$(as_key a bundle/install-own "{\"name\":\"second\",\"staged_digest\":\"$digest_a3\"}")"
expect_status "3: A's second own bundle is refused (limit 1)" 422 "$line"
[[ "$line" == *own_bundle_count_limit* ]] && pass "3: the refusal is own_bundle_count_limit" || fail_check "3: the refusal is not own_bundle_count_limit: ${line:0:300}"
line="$(as_key b bundle/install-own "{\"name\":\"stolen\",\"staged_digest\":\"$digest_a3\"}")"
expect_status "3: B installing A's stage is refused as a stage that does not exist" 404 "$line"

# ---------------------------------------------------------------------------
# 4. The role loses the install capability: A's run is typed as lapsed.
# ---------------------------------------------------------------------------
member_role "$pull,$(cap bundle/remove-own)@own,$tool_cap"
stopped true || die "node 1 did not restart with the edited role"
wait_ready "$root1"
line="$(run_tool a)"
if [[ "$line" == 4* && "$line" == *own_bundle_admission_lapsed* ]]; then
    pass "4: A's run is refused with own_bundle_admission_lapsed after the role lost the capability (${line:0:200})"
else
    fail_check "4: A's run answered '${line:0:300}', want a 4xx own_bundle_admission_lapsed"
fi
line="$(run_tool b)"
no_such_item "$line" && pass "4: B's run is still refused as no such item" || fail_check "4: B's run answered '${line:0:300}'"
full_role
stopped true || die "node 1 did not restart with the role restored"
wait_ready "$root1"
line="$(run_tool a)"
ran_marker "$line" && pass "4: with the capability back, A's run prints the marker again" || { fail_check "4: A's run answered '${line:0:300}'"; diagnose "$line"; }

# ---------------------------------------------------------------------------
# 5. B cannot remove A's bundle; A removes it.
# ---------------------------------------------------------------------------
line="$(as_key b bundle/remove-own '{"name":"np-own"}')"
expect_status "5: B removing np-own is refused as one that does not exist" 404 "$line"
ran_marker "$(run_tool a)" && pass "5: A's bundle stays after B's refused removal" || fail_check "5: A's run no longer prints the marker after B's refused removal"
line="$(as_key a bundle/remove-own '{"name":"np-own"}')"
expect_status "5: A removes np-own" 200 "$line"
line="$(run_tool a)"
no_such_item "$line" && pass "5: A's next run is refused as no such item (${line:0:160})" || fail_check "5: A's run answered '${line:0:300}' after the removal"

# ---------------------------------------------------------------------------
# 6. Last: the operator applies np-own node-wide through a staged plan.
# ---------------------------------------------------------------------------
on_ok "$root1" pull "$bundle@$version" --from "$registry" --json
stage_flag="$(python3 -I -c '
import json, sys
doc = json.load(open(sys.argv[1]))
body = doc if "stages" in doc else doc.get("result", {})
stage = body["stages"][0]
print("%s:%s:%s" % (stage["bundle_name"], stage["tree_digest"], stage["record_hash"]))' "$work/out")" \
    || die "the operator's pull answers no stage"
on_ok "$root1" node bundle-staging apply-plan --stage "$stage_flag" --json
stopped true || die "node 1 did not restart with the plan queued"
wait_ready "$root1"
line="$(run_tool a)"
ran_marker "$line" && pass "6: after the node-wide install A's run prints the marker" || fail_check "6: A's run answered '${line:0:300}'"
line="$(run_tool b)"
ran_marker "$line" && pass "6: after the node-wide install B's run prints the marker" || fail_check "6: B's run answered '${line:0:300}'"

note "result: $([[ $failed == 0 ]] && echo all claims passed || echo a claim failed)"
exit "$failed"
