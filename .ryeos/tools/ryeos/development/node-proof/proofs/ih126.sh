#!/usr/bin/env bash
# ryeos:signed:2026-12-18T16:24:19Z:c67179049244dc432d7b6d4594dffb1d9b6793b418c0761639adf6c87c936474:ed25519.7opBo6oqVpk2WdgLWXdlgkULLx4mXkPowXgvm358sV3tLmyLjPavF069mrB1hBev48C30r2TwkpAzTW6op9yCQ==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# Key links are retired (IH-126, runner reading). On node 1:
#
#   1. with the node stopped, a key link file and a link withdrawal are
#      planted under the node's links directory, as an older release left
#      them;
#   2. `ryeos node doctor`, offline, reports `key_links_retired` and lists the
#      planted link's key, principal and expiry;
#   3. the node refuses to start (`ryeos start`'s upgrade check names the
#      link file as a stored-record finding, and the daemon itself refuses
#      `key_links_retired`), listing the same key and the cure, before
#      anything is removed;
#   4. after the cure (the links directory removed with the node stopped) the
#      node starts and becomes ready, and doctor's `key_links_retired` row is
#      clear and its `principal_keys_without_grant` row is present.
#
# Joining the key to its owner by a pinned principal record needs a command
# that writes record events; that proof joins this one when the command
# lands. The resolver's three owner sources and the record path are proved by
# the engine, API and daemon tests.
#
# Reads NODE_PROOF_1_BIND, NODE_PROOF_1_APP_ROOT, NODE_PROOF_RYEOS and
# NODE_PROOF_LOGS. Writes its transcript to $NODE_PROOF_LOGS/ih126.txt.

set -euo pipefail
export LC_ALL=C

bind="${NODE_PROOF_1_BIND:?NODE_PROOF_1_BIND is not set}"
app_root="${NODE_PROOF_1_APP_ROOT:?NODE_PROOF_1_APP_ROOT is not set}"
ryeos="${NODE_PROOF_RYEOS:?NODE_PROOF_RYEOS is not set}"
logs="${NODE_PROOF_LOGS:?NODE_PROOF_LOGS is not set}"
[[ -x "$ryeos" ]] || { printf 'no ryeos binary at %s\n' "$ryeos" >&2; exit 2; }
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(git -C "$here" rev-parse --show-toplevel)"
transcript="$logs/ih126.txt"
: >"$transcript"
node_work="${NODE_PROOF_1_WORK:-$(cd "$app_root/.." && pwd)}"

note() { printf '%s\n' "$*" | tee -a "$transcript"; }
failed=0
pass() { note "PASS $*"; }
fail_check() { note "FAIL $*"; failed=1; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

note "IH-126 runner proof: key links are retired"
note "commit: $(git -C "$repo" rev-parse HEAD); run: ${GITHUB_RUN_ID:-local}/${GITHUB_RUN_ATTEMPT:-1}"
for bin in "${NODE_PROOF_RYEOS_BIN:-$ryeos}" "${NODE_PROOF_RYEOSD_BIN:-$(dirname "$ryeos")/ryeosd}"; do
    [[ -x "$bin" ]] && note "sha256 $(sha256sum -- "$bin" | awk '{print $1}') $(basename "$bin")"
done
note "node: $bind ($app_root)"

links="$app_root/.ryeos/node/trust/links"
key="fp:$(printf 'ih126 linked key' | sha256sum | awk '{print $1}')"
principal="pid:v1:$(printf 'ih126 person' | sha256sum | awk '{print $1}')"
link_id="$(printf 'ih126 link' | sha256sum | awk '{print $1}')"
gone_id="$(printf 'ih126 withdrawn link' | sha256sum | awk '{print $1}')"

# 1. Plant, with the node stopped.
"$here/../lib/node-stop.sh" --work "$node_work" >&2 || { note "FAIL the node did not stop"; exit 1; }
mkdir -p "$links/revoked"
python3 -I -c 'import json,sys
key, principal, link_id = sys.argv[1:4]
print("# ryeos:signed:2026-01-01T00:00:00Z:planted")
print(json.dumps({"schema_version": 1, "id": link_id, "received_at": "2026-01-01T00:00:00Z",
                  "link": {"body": {"key": key, "principal": principal,
                                    "not_after": "2027-01-01T00:00:00Z"}}}))' \
    "$key" "$principal" "$link_id" >"$links/$link_id.json"
printf '{"schema_version":1,"link_id":"%s","revoked_at":"2026-02-01T00:00:00Z"}\n' "$gone_id" \
    >"$links/revoked/$gone_id.json"
note "1. planted $links/$link_id.json (key $key) and a withdrawal of $gone_id"

# 2. Doctor, offline.
RYEOS_APP_ROOT="$app_root" timeout 120 "$ryeos" node doctor --app-root "$app_root" \
    </dev/null >"$work/doctor-before.txt" 2>&1 || true
grep -F 'key_links_retired' "$work/doctor-before.txt" | sed 's/^/    /' >>"$transcript" || true
if grep -qF 'key_links_retired' "$work/doctor-before.txt" && grep -qF "$key" "$work/doctor-before.txt"; then
    pass "2. doctor reports key_links_retired and lists the planted key"
else
    fail_check "2. doctor did not report key_links_retired with the planted key"
fi

# 3. Start refuses, listing the key and the cure.
if "$here/../lib/node-start.sh" --work "$node_work" >"$work/start-refused.txt" 2>&1; then
    fail_check "3. the node started with key link files present"
    "$here/../lib/node-stop.sh" --work "$node_work" >&2 || true
else
    # A local node's daemon writes its refusal to the supervised service log;
    # an enclosed one to node.log.
    # shellcheck disable=SC1091
    service_log="$(source "$node_work/node-up.state" && printf '%s' "${service_log_dir:-}")"
    service_log="${service_log:+$service_log/current}"
    cat "$work/start-refused.txt" "$node_work/start.log" "$node_work/node.log" \
        ${service_log:+"$service_log"} 2>/dev/null >"$work/refusal.txt" || true
    grep -F 'key_links_retired' "$work/refusal.txt" | head -n 3 | sed 's/^/    /' >>"$transcript" || true
    if grep -qF 'key_links_retired' "$work/refusal.txt" && grep -qF "$key" "$work/refusal.txt" \
        && grep -qF 'ryeos trust principal pin' "$work/refusal.txt"; then
        pass "3. start refuses key_links_retired, listing the key and naming the cure"
    else
        fail_check "3. start failed without the key_links_retired listing and cure"
    fi
fi
[[ -f "$links/$link_id.json" ]] && pass "3. nothing was removed by the refusal" \
    || fail_check "3. the link file was removed without the operator"

# 4. The cure, then start.
"$here/../lib/node-stop.sh" --work "$node_work" >/dev/null 2>&1 || true
rm -rf -- "$links"
if "$here/../lib/node-start.sh" --work "$node_work" >"$work/start.txt" 2>&1; then
    pass "4. after the cure the node starts and becomes ready"
else
    sed 's/^/    /' "$work/start.txt" >>"$transcript"
    fail_check "4. the node did not start after the cure"
fi
RYEOS_APP_ROOT="$app_root" timeout 120 "$ryeos" node doctor --app-root "$app_root" \
    </dev/null >"$work/doctor-after.txt" 2>&1 || true
grep -E 'key_links_retired|principal_keys_without_grant' "$work/doctor-after.txt" \
    | sed 's/^/    /' >>"$transcript" || true
if grep -qF "$key" "$work/doctor-after.txt"; then
    fail_check "4. doctor still lists the planted key after the cure"
elif grep -qF 'principal_keys_without_grant' "$work/doctor-after.txt"; then
    pass "4. doctor's key_links_retired row is clear and principal_keys_without_grant is present"
else
    fail_check "4. doctor has no principal_keys_without_grant row"
fi

if ((failed)); then
    note "IH-126 proof FAILED"
    exit 1
fi
note "IH-126 proof passed"
