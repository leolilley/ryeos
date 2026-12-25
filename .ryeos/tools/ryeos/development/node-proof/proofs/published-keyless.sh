#!/usr/bin/env bash
# ryeos:signed:2026-12-25T15:48:36Z:630120d1a4968896c01557493da018b1fa60ddc23ccc8ba7e1d4004fa3a5c673:ed25519.+RmxHzhEoK0Tv/L66+6s5E/F1GOr0iTPy7G1EPNR5AN1QsI9JHnTofyQZIMzsmRTAxFdA0969FPFXZr79lrBBw==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no ryeos authority.
#
# A stranger reads what the owner published, and only while the owner serves
# it, through the shipped CLI and plain HTTP with no key:
#
#   1. Before any publication a keyless `GET /published` answers 200 with an
#      empty list, and a keyless `GET /published/node` is refused 403
#      `missing_required_capability` naming `ryeos.read.published.node` (the shipped
#      no-key role does not hold that shape).
#   2. The owner publishes the installed `core` bundle with `ryeos publish`
#      (signing with the operator's key). A keyless read of the list names the
#      publication, a keyless read of it answers 200 with its manifest, and a
#      keyless read of the manifest blob answers 200 with bytes that hash to
#      the manifest's hash.
#   3. The owner retires it with `ryeos publication retire`. The next keyless
#      read of it answers 410 `publication_retired`.
#
# Reads NODE_PROOF_1_BIND, NODE_PROOF_1_APP_ROOT, NODE_PROOF_RYEOS and
# NODE_PROOF_LOGS. Writes its transcript to $NODE_PROOF_LOGS/published-keyless.txt.

set -euo pipefail
export LC_ALL=C

bind="${NODE_PROOF_1_BIND:?NODE_PROOF_1_BIND is not set}"
app_root="${NODE_PROOF_1_APP_ROOT:?NODE_PROOF_1_APP_ROOT is not set}"
ryeos="${NODE_PROOF_RYEOS:?NODE_PROOF_RYEOS is not set}"
logs="${NODE_PROOF_LOGS:?NODE_PROOF_LOGS is not set}"
[[ -x "$ryeos" ]] || { printf 'no ryeos binary at %s\n' "$ryeos" >&2; exit 2; }
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(git -C "$here" rev-parse --show-toplevel)"
transcript="$logs/published-keyless.txt"
: >"$transcript"

note() { printf '%s\n' "$*" | tee -a "$transcript"; }
failed=0
pass() { note "PASS $*"; }
fail_check() { note "FAIL $*"; failed=1; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# get PATH: a keyless GET; stdout is the body then the status on its own line.
get() { curl -sS --max-time 60 -o "$work/body" -w '%{http_code}' "http://$bind$1" || true; }
op() { RYEOS_APP_ROOT="$app_root" timeout 300 "$ryeos" "$@" </dev/null; }
field() { python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); d=d.get("result", d) if isinstance(d, dict) else d; print(d.get(sys.argv[2], "") if isinstance(d, dict) else "")' "$1" "$2"; }

note "published keyless: a stranger reads what the owner publishes, until the owner retires it"
note "commit: $(git -C "$repo" rev-parse HEAD); run: ${GITHUB_RUN_ID:-local}/${GITHUB_RUN_ATTEMPT:-1}"

# 1. Nothing published; the node shape is not held.
status="$(get /published)"
if [[ "$status" == 200 ]] && python3 -I -c 'import json,sys; sys.exit(0 if json.load(open(sys.argv[1])).get("publications") == [] else 1)' "$work/body"; then
    pass "1. a keyless list answers 200 with no publication"
else
    fail_check "1. a keyless list answered $status: $(head -c 300 "$work/body")"
fi
status="$(get /published/node)"
if [[ "$status" == 403 ]] && grep -q 'missing_required_capability' "$work/body" && grep -q 'ryeos.read.published.node' "$work/body"; then
    pass "1. a keyless node-descriptor read is refused missing_required_capability naming ryeos.read.published.node"
else
    fail_check "1. a keyless node-descriptor read answered $status: $(head -c 300 "$work/body")"
fi

# 2. The owner publishes; a stranger reads it.
not_after="$(date -u -d '+1 day' +%Y-%m-%d)"
if op publish core --not-after "$not_after" >"$work/publish.out" 2>"$work/publish.err"; then
    pass "2. the owner publishes core with ryeos publish: $(head -c 200 "$work/publish.out" | tr -d '\n')"
else
    fail_check "2. ryeos publish exited $?: $(tail -c 400 "$work/publish.err")"
    note "published keyless: FAILED"
    exit 1
fi
status="$(get /published)"
id="$(python3 -I -c 'import json,sys; p=json.load(open(sys.argv[1])).get("publications") or []; print(p[0]["id"] if p else "")' "$work/body")"
if [[ "$status" == 200 && "$id" =~ ^[0-9a-f]{32}$ ]]; then
    pass "2. a keyless list names the publication $id"
else
    fail_check "2. a keyless list answered $status with id '$id': $(head -c 300 "$work/body")"
    note "published keyless: FAILED"
    exit 1
fi
status="$(get "/published/$id")"
manifest_hash="$(python3 -I -c '
import json, sys
def find(node):
    if isinstance(node, dict):
        value = node.get("manifest_hash")
        if isinstance(value, str):
            return value
        for child in node.values():
            found = find(child)
            if found:
                return found
    if isinstance(node, list):
        for child in node:
            found = find(child)
            if found:
                return found
    return ""
print(find(json.load(open(sys.argv[1]))))' "$work/body" 2>/dev/null || true)"
if [[ "$status" == 200 ]] && grep -q "$id" "$work/body"; then
    pass "2. a keyless read of the publication answers 200 ($(wc -c <"$work/body") bytes)"
else
    fail_check "2. a keyless read of the publication answered $status: $(head -c 300 "$work/body")"
fi
if [[ "$manifest_hash" =~ ^[0-9a-f]{64}$ ]]; then
    status="$(get "/published/$id/blob/$manifest_hash")"
    if [[ "$status" == 200 && "$(sha256sum <"$work/body" | cut -c1-64)" == "$manifest_hash" ]]; then
        pass "2. a keyless read of the manifest blob answers 200 and hashes to $manifest_hash"
    else
        fail_check "2. a keyless read of the manifest blob answered $status"
    fi
else
    fail_check "2. the described publication names no manifest hash: $(head -c 300 "$work/body")"
fi

# 3. The owner retires it.
if op publication retire --id "$id" >"$work/retire.out" 2>"$work/retire.err"; then
    pass "3. the owner retires the publication: $(head -c 200 "$work/retire.out" | tr -d '\n')"
else
    fail_check "3. ryeos publication retire exited $?: $(tail -c 400 "$work/retire.err")"
fi
status="$(get "/published/$id")"
if [[ "$status" == 410 ]] && grep -q 'publication_retired' "$work/body"; then
    pass "3. the next keyless read answers 410 publication_retired"
else
    fail_check "3. the next keyless read answered $status: $(head -c 300 "$work/body")"
fi

((failed == 0)) || { note "published keyless: FAILED"; exit 1; }
note "published keyless: every claim held"
