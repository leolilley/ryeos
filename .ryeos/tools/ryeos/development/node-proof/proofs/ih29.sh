#!/usr/bin/env bash
# ryeos:signed:2026-12-03T22:30:29Z:7b5fb13963a0e1e5d205f0a1e490c18216dc2c1dec87abe051cc3a3f4d1cb6bb:RZ5gj+8tF51gnAh2Uarj0eDShfUBEkIgtvXV0BTbpnWSV1P2/HOXatBwBQqbSZW45wrDh2stMQVdRbGcuuL9CQ==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# A person's second key reaches their projects (IH-29, runner reading). On
# node 1 (member profile, hosted host class):
#
#   1. the operator installs a `member` class with policy-apply;
#   2. person A's first key and person B's key are admitted by token with
#      the real claim verb;
#   3. on the stopped node the operator registers a checkout under A's owner
#      (A's pid:v1 as the node reports it to A) and applies a key link made
#      by `ryeos key link-body`, `link-sign` with both of A's keys, and
#      `key link`; the node starts again;
#   4. A's second key, with its own token grant (a link carries ownership,
#      never scopes), is told the same pid:v1 by project/owner, and
#      project/status answers on A's checkout;
#   5. B is refused on A's checkout with the one fixed
#      live_project_not_registered_to_caller answer, byte-identical in status
#      and body to B's answer for a path that does not exist.
#
# Preferences, saved views and the projects list are seat-only surfaces and
# are proved on the web node with a browser seat, not here.
#
# Reads NODE_PROOF_1_BIND, NODE_PROOF_1_APP_ROOT, NODE_PROOF_RYEOS and
# NODE_PROOF_LOGS. Writes its transcript to $NODE_PROOF_LOGS/ih29.txt.

set -euo pipefail
export LC_ALL=C

bind="${NODE_PROOF_1_BIND:?NODE_PROOF_1_BIND is not set}"
app_root="${NODE_PROOF_1_APP_ROOT:?NODE_PROOF_1_APP_ROOT is not set}"
ryeos="${NODE_PROOF_RYEOS:?NODE_PROOF_RYEOS is not set}"
logs="${NODE_PROOF_LOGS:?NODE_PROOF_LOGS is not set}"
[[ -x "$ryeos" ]] || { printf 'no ryeos binary at %s\n' "$ryeos" >&2; exit 2; }
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(git -C "$here" rev-parse --show-toplevel)"
transcript="$logs/ih29.txt"
: >"$transcript"

note() { printf '%s\n' "$*" | tee -a "$transcript"; }
failed=0
pass() { note "PASS $*"; }
fail_check() { note "FAIL $*"; failed=1; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
# shellcheck source=../lib/member.sh
. "$here/../lib/member.sh"

note "IH-29 runner proof: a second key reaches the person's projects"
note "commit: $(git -C "$repo" rev-parse HEAD); run: ${GITHUB_RUN_ID:-local}/${GITHUB_RUN_ATTEMPT:-1}"
for bin in "${NODE_PROOF_RYEOS_BIN:-$ryeos}" "${NODE_PROOF_RYEOSD_BIN:-$(dirname "$ryeos")/ryeosd}"; do
    [[ -x "$bin" ]] && note "sha256 $(sha256sum -- "$bin" | awk '{print $1}') $(basename "$bin")"
done
note "node: $bind ($app_root)"

# 1. The class.
scopes="ryeos.execute.service.project/owner,ryeos.execute.service.project/status"
member_policy "$scopes" >"$work/membership.json"
"$here/../lib/policy-restart.sh" --ryeos "$ryeos" --app-root "$app_root" \
    --work "${NODE_PROOF_1_WORK:-$(cd "$app_root/.." && pwd)}" \
    --section membership --source "$work/membership.json" >"$work/apply.json"
note "1. membership applied: $(cat "$work/apply.json")"

# 2. The people.
make_key a1
make_key a2
make_key b
admit_member a1 "$scopes"
admit_member b "$scopes"

owner_line="$(as_key a1 project/owner '{}')"
note "2. A's first key, project/owner: $owner_line"
owner="$(python3 -I -c 'import json,sys; s,_,b=sys.stdin.read().partition(" "); print(json.loads(b)["owner"] if s=="200" else "")' <<<"$owner_line")"
[[ "$owner" == pid:v1:* ]] || { fail_check "2. A's owner is not a pid:v1 ('$owner')"; note "IH-29 proof FAILED"; exit 1; }

# 3. The checkout and the link, on the stopped node.
checkout="$work/a-project"
mkdir -p "$checkout/.ryeos"
printf 'name: ih29-a-project\n' >"$checkout/.ryeos/manifest.yaml"
RYEOS_APP_ROOT="$app_root" timeout 60 "$ryeos" key link-body --linked-by "$work/a1.pem" \
    --key "$work/a2.pem" --app-root "$app_root" </dev/null | grep -v '^#' >"$work/link-body.json"
note "3. link body: $(python3 -I -c 'import json,sys; d=json.load(sys.stdin); print(json.dumps(d, sort_keys=True))' <"$work/link-body.json")"
sig_of() {
    RYEOS_APP_ROOT="$app_root" timeout 60 "$ryeos" key link-sign --body "$work/link-body.json" \
        --key-file "$work/$1.pem" </dev/null | python3 -I -c 'import json,sys; print(json.load(sys.stdin)["signature"])'
}
sig_a1="$(sig_of a1)"
sig_a2="$(sig_of a2)"
offline_steps() {
    RYEOS_APP_ROOT="$app_root" timeout 120 "$ryeos" project register "$checkout" \
        --name ih29-a-project --owner "$owner" --app-root "$app_root" </dev/null >"$work/register.out" 2>&1 \
        || { sed 's/^/    /' "$work/register.out" >>"$transcript"; note "FAIL 3. project register was refused"; return 1; }
    RYEOS_APP_ROOT="$app_root" timeout 120 "$ryeos" key link --body "$work/link-body.json" \
        --linked-by-signature "$sig_a1" --key-signature "$sig_a2" --app-root "$app_root" --json \
        </dev/null >"$work/link.json" 2>"$work/link.err" \
        || { sed 's/^/    /' "$work/link.err" >>"$transcript"; note "FAIL 3. key link was refused"; return 1; }
}
if stopped offline_steps; then
    note "3. registered: $(tr '\n' ' ' <"$work/register.out")"
    note "3. linked: $(cat "$work/link.json")"
    pass "3. checkout registered under A's owner and A's second key linked"
else
    failed=1
    note "IH-29 proof FAILED"
    exit 1
fi

# 4. A's second key: its own grant, the same owner, A's checkout answers.
admit_member a2 "$scopes"
owner2_line="$(as_key a2 project/owner '{}')"
note "4. A's second key, project/owner: $owner2_line"
owner2="$(python3 -I -c 'import json,sys; s,_,b=sys.stdin.read().partition(" "); print(json.loads(b)["owner"] if s=="200" else "")' <<<"$owner2_line")"
[[ "$owner2" == "$owner" ]] && pass "4. A's second key is told the same owner $owner" \
    || fail_check "4. A's second key's owner is '$owner2', want '$owner'"
status_input="$(python3 -I -c 'import json,sys; print(json.dumps({"project_path": sys.argv[1]}))' "$checkout")"
a2_status="$(as_key a2 project/status "$status_input")"
note "4. A's second key, project/status on A's checkout: $a2_status"
[[ "$a2_status" == 200\ * ]] && pass "4. project/status answers A's second key on A's checkout" \
    || fail_check "4. project/status refused A's second key on A's checkout"

# 5. B: A's checkout and a path that does not exist answer identically.
missing_input="$(python3 -I -c 'import json,sys; print(json.dumps({"project_path": sys.argv[1]}))' "$work/no-such-checkout")"
b_on_a="$(as_key b project/status "$status_input")"
b_on_missing="$(as_key b project/status "$missing_input")"
note "5. B on A's checkout: $b_on_a"
note "5. B on a nonexistent path: $b_on_missing"
[[ "$b_on_a" == 403\ *live_project_not_registered_to_caller* ]] \
    && pass "5. B is refused live_project_not_registered_to_caller on A's checkout" \
    || fail_check "5. B on A's checkout: got '$b_on_a'"
[[ "$b_on_a" == "$b_on_missing" ]] \
    && pass "5. B's answers on A's checkout and on a nonexistent path are byte-identical (status and body)" \
    || fail_check "5. B's answers differ between A's checkout and a nonexistent path"

if ((failed)); then
    note "IH-29 proof FAILED"
    exit 1
fi
note "IH-29 proof passed"
