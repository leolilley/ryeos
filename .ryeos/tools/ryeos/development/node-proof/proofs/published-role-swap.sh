#!/usr/bin/env bash
# ryeos:signed:2026-12-25T18:22:52Z:dcf682e3e65d34623d1ea2543bae7b972ce9692e7cd82f3b2e437c6776f88f73:ed25519.Tzf4Ujj4x5dy0K1m/PWmc1js1KFhyCuxYuaI0cg1GnkaLzCHmcBk5+efLrxtG7FbP2rYtWqknEKcnM+yE5B+Aw==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no ryeos authority.
#
# The owner narrows what a stranger may read of `/published` by logged acts
# only, on a real node, and the very next request sees it:
#
#   1. A keyless `GET /published` answers 200 under the shipped no-key role.
#   2. The owner installs a second signed bundle that provides a role
#      `no-key-narrow`: the shipped no-key role without the list shape. The
#      bundle is installed but no policy names it yet, so a keyless list
#      still answers 200 (the refusal in step 4 can only come from the swap).
#   3. A policy that names a role no bundle provides is refused
#      `caller_role_unknown`; the one naming `no-key-narrow` is accepted, so
#      the installed role reads.
#   4. After `ryeos node policy-apply caller_roles` and a restart, the first
#      keyless `GET /published` is refused 403 `missing_required_capability`
#      naming `ryeos.read.published.list`, while `GET /published/node` is
#      refused for its own shape, and the keyless index is not refused.
#
# Reads NODE_PROOF_1_BIND, NODE_PROOF_1_APP_ROOT, NODE_PROOF_1_WORK,
# NODE_PROOF_RYEOS and NODE_PROOF_LOGS. Writes its transcript to
# $NODE_PROOF_LOGS/published-role-swap.txt.

set -euo pipefail
export LC_ALL=C

bind="${NODE_PROOF_1_BIND:?NODE_PROOF_1_BIND is not set}"
app_root="${NODE_PROOF_1_APP_ROOT:?NODE_PROOF_1_APP_ROOT is not set}"
node_work="${NODE_PROOF_1_WORK:-$(cd "$app_root/.." && pwd)}"
ryeos="${NODE_PROOF_RYEOS:?NODE_PROOF_RYEOS is not set}"
logs="${NODE_PROOF_LOGS:?NODE_PROOF_LOGS is not set}"
[[ -x "$ryeos" ]] || { printf 'no ryeos binary at %s\n' "$ryeos" >&2; exit 2; }
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(git -C "$here" rev-parse --show-toplevel)"
sign_dev="$repo/.ryeos/tools/ryeos/development/maintainer/lib/sign-dev.sh"
[[ -x "$sign_dev" ]] || { printf 'no signing helper at %s\n' "$sign_dev" >&2; exit 2; }
transcript="$logs/published-role-swap.txt"
: >"$transcript"

note() { printf '%s\n' "$*" | tee -a "$transcript"; }
failed=0
pass() { note "PASS $*"; }
fail_check() { note "FAIL $*"; failed=1; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

get() { curl -sS --max-time 60 -o "$work/body" -w '%{http_code}' "http://$bind$1" || true; }
op() { RYEOS_APP_ROOT="$app_root" timeout 300 "$ryeos" "$@" </dev/null; }
refused_naming() { # STATUS CAPABILITY: the last body is a typed 403 naming it
    [[ "$1" == 403 ]] && grep -q 'missing_required_capability' "$work/body" && grep -q "$2" "$work/body"
}

note "published role swap: the owner narrows the keyless read by a bundle and a policy"
note "commit: $(git -C "$repo" rev-parse HEAD); run: ${GITHUB_RUN_ID:-local}/${GITHUB_RUN_ATTEMPT:-1}"

# 1. The shipped role serves the list.
status="$(get /published)"
if [[ "$status" == 200 ]]; then
    pass "1. a keyless list answers 200 under the shipped no-key role"
else
    fail_check "1. a keyless list answered $status: $(head -c 300 "$work/body")"
    note "published role swap: FAILED"
    exit 1
fi

# 2. The narrower role arrives in its own signed bundle.
bundle=np-role-narrow
dir="$work/bundles/$bundle"
mkdir -p "$dir/.ryeos/node/roles"
cat >"$dir/.ryeos/manifest.yaml" <<YAML
name: $bundle
version: 1.0.0
description: published role swap proof
provides_kinds: []
requires_kinds:
  - role
uses_kinds: []
YAML
python3 -I - "$repo/bundles/core/.ryeos/node/roles/no-key.yaml" "$dir/.ryeos/node/roles/no-key-narrow.yaml" <<'PY'
import sys
text = "".join(l for l in open(sys.argv[1]) if not l.startswith("# ryeos:signed:"))
shape = "  - name: ryeos.read.published.list\n    scope: any\n"
assert shape in text and "ryeos.read.published.index" in text
open(sys.argv[2], "w").write(text.replace(shape, ""))
PY
chmod 0644 "$dir/.ryeos/manifest.yaml" "$dir/.ryeos/node/roles/no-key-narrow.yaml"
(cd "$repo" && "$sign_dev" "$dir/.ryeos/manifest.yaml" "$dir/.ryeos/node/roles/no-key-narrow.yaml") >>"$transcript" 2>&1 \
    || { note "FAIL signing the role bundle"; exit 1; }

stop_node() { "$here/../lib/node-stop.sh" --work "$node_work" >>"$work/node.log" 2>&1; }
start_node() { "$here/../lib/node-start.sh" --work "$node_work" >"$work/start.log" 2>&1; }
stop_node || { note "FAIL the node did not stop"; exit 1; }
if op bundle install "$bundle" "$dir" >"$work/install.out" 2>"$work/install.err"; then
    pass "2. the owner installs the signed bundle $bundle: $(head -c 200 "$work/install.out" | tr -d '\n')"
else
    fail_check "2. bundle install exited $?: $(tail -c 400 "$work/install.err")"
    start_node || true
    note "published role swap: FAILED"
    exit 1
fi
start_node || { note "FAIL the node did not start after the install: $(tail -c 400 "$work/start.log")"; exit 1; }
status="$(get /published)"
if [[ "$status" == 200 ]]; then
    pass "2. with the bundle installed and no policy naming its role, a keyless list still answers 200"
else
    fail_check "2. a keyless list answered $status after the install: $(head -c 300 "$work/body")"
fi

# 3. The policy: the live body with only no_key changed.
stop_node || { note "FAIL the node did not stop"; exit 1; }
python3 -I - "$app_root" "$work" <<'PY'
import json, re, sys
app_root, work = sys.argv[1:3]
text = open(f"{app_root}/.ryeos/node/policies/caller_roles.yaml").read()
fields = {}
section = None
for line in text.splitlines():
    if line.startswith("#") or not line.strip():
        continue
    key, _, value = line.strip().partition(":")
    value = value.strip().strip("'\"")
    if not line.startswith(" "):
        section = None
        if key == "unknown_key":
            section = "unknown_key"
            fields["unknown_key"] = {}
        elif value:
            fields[key] = value
    elif section:
        fields[section][key] = None if value in ("null", "~", "") else value
schema = int(fields["schema"])
for role, name in (("narrow", "no-key-narrow"), ("typo", "no-key-narrowed")):
    body = {"schema": schema, "no_key": name, "unknown_key": fields["unknown_key"]}
    json.dump(body, open(f"{work}/caller-roles-{role}.json", "w"))
PY
note "policy bodies: $(cat "$work/caller-roles-narrow.json")"
if op node policy-apply caller_roles "$work/caller-roles-typo.json" --app-root "$app_root" --json >"$work/typo.out" 2>"$work/typo.err"; then
    fail_check "3. a policy naming a role no bundle provides was accepted"
elif grep -q 'caller_role_unknown' "$work/typo.err" "$work/typo.out" 2>/dev/null; then
    pass "3. a policy naming a role no bundle provides is refused caller_role_unknown"
else
    fail_check "3. the unknown-role policy was refused for another reason: $(tail -c 400 "$work/typo.err")"
fi

# 4. Apply the narrowing policy and restart: the first request sees it.
if op node policy-apply caller_roles "$work/caller-roles-narrow.json" --app-root "$app_root" --json >"$work/apply.out" 2>"$work/apply.err"; then
    pass "3. the policy naming no-key-narrow is accepted, so the installed role reads: $(head -c 200 "$work/apply.out" | tr -d '\n')"
else
    fail_check "3. the narrowing policy was refused: $(tail -c 400 "$work/apply.err")"
    start_node || true
    note "published role swap: FAILED"
    exit 1
fi
start_node || { note "FAIL the node did not start on the narrowed policy: $(tail -c 400 "$work/start.log")"; exit 1; }
status="$(get /published)"
if refused_naming "$status" ryeos.read.published.list; then
    pass "4. the first keyless list is refused 403 missing_required_capability naming ryeos.read.published.list"
else
    fail_check "4. the first keyless list answered $status: $(head -c 300 "$work/body")"
fi
status="$(get /published/node)"
if refused_naming "$status" ryeos.read.published.node; then
    pass "4. the node descriptor is refused for its own shape, ryeos.read.published.node"
else
    fail_check "4. the node descriptor answered $status: $(head -c 300 "$work/body")"
fi
status="$(get /published/index)"
if [[ "$status" != 403 ]]; then
    pass "4. the keyless index is not refused for a missing capability (status $status)"
else
    fail_check "4. the keyless index was refused 403: $(head -c 300 "$work/body")"
fi

((failed == 0)) || { note "published role swap: FAILED"; exit 1; }
note "published role swap: every claim held"
