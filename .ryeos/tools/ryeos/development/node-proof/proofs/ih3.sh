#!/usr/bin/env bash
# ryeos:signed:2026-12-24T07:52:40Z:778145394f17f0ba16d2f104c7b7f216afd7536c0da41ae424335954f82f7210:ed25519.9fOuNlHQwoENPwTzGtOOtxGX5gXUA+Obf7FYP0xpOrKPZIaeaMTQlTiEtWlBbK+X3oXGMTGL7P8BHxTgoCLiDQ==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# Two members on one node read none of each other's things (IH-3, runner
# proof). On node 1 (member profile, hosted host class), members A and B are
# admitted by token with the real claim verb for a node role `member` the
# proof installs. Members hold no launch capability, so threads and results
# come from two operator-issued launchers L1 and L2 (`ryeos authorize-key`). The proof shows, surface by surface:
#
#   projects   each member's project/status answers on its own registered
#              checkout; the other member's answer there is byte-identical to
#              its answer for a path that does not exist;
#   revisions  revisions/list the same way;
#   vault      ceilings name principals explicitly: each member writes and
#              lists only its own name, the operator writes and lists only
#              the name listed for it, and every other write is refused;
#   publications listed to both members as their own, an empty list;
#   threads, results  L1 and L2 each read their own; A and B (scope own)
#              are refused NotFound on L1's thread and result, byte-identical
#              to a thread id that does not exist, and L1's thread is in no
#              member's list; L2, another identity holding the reads at scope
#              any (`ryeos authorize-key` passes every name on at scope any),
#              reads L1's thread and result and lists it.
#
# It ends with a table of every surface the IH-3 bar names, each marked
# "proved here", "carried by <file::test>" or "IH-11 M3".
#
# Reads NODE_PROOF_1_BIND, NODE_PROOF_1_APP_ROOT, NODE_PROOF_RYEOS and
# NODE_PROOF_LOGS. Writes its transcript to $NODE_PROOF_LOGS/ih3.txt.

set -euo pipefail
export LC_ALL=C

bind="${NODE_PROOF_1_BIND:?NODE_PROOF_1_BIND is not set}"
app_root="${NODE_PROOF_1_APP_ROOT:?NODE_PROOF_1_APP_ROOT is not set}"
ryeos="${NODE_PROOF_RYEOS:?NODE_PROOF_RYEOS is not set}"
logs="${NODE_PROOF_LOGS:?NODE_PROOF_LOGS is not set}"
[[ -x "$ryeos" ]] || { printf 'no ryeos binary at %s\n' "$ryeos" >&2; exit 2; }
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(git -C "$here" rev-parse --show-toplevel)"
transcript="$logs/ih3.txt"
: >"$transcript"

note() { printf '%s\n' "$*" | tee -a "$transcript"; }
failed=0
pass() { note "PASS $*"; }
fail_check() { note "FAIL $*"; failed=1; }
expect_prefix() { # label want-prefix got
    [[ "$3" == "$2"* ]] && pass "$1: ${3:0:160}" || fail_check "$1: got '${3:0:300}', want '$2...'"
}
expect_same() { # label a b
    [[ "$2" == "$3" ]] && pass "$1 (byte-identical: ${2:0:160})" || fail_check "$1: '${2:0:200}' differs from '${3:0:200}'"
}

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
# shellcheck source=../lib/member.sh
. "$here/../lib/member.sh"

json_of() { python3 -I -c 'import json,sys; print(json.dumps(dict(zip(sys.argv[1::2], sys.argv[2::2]))))' "$@"; }
body_of() { local line="$1"; printf '%s' "${line#* }"; }

note "IH-3 runner proof: two members read none of each other's things"
note "commit: $(git -C "$repo" rev-parse HEAD); run: ${GITHUB_RUN_ID:-local}/${GITHUB_RUN_ATTEMPT:-1}"
for bin in "${NODE_PROOF_RYEOS_BIN:-$ryeos}" "${NODE_PROOF_RYEOSD_BIN:-$(dirname "$ryeos")/ryeosd}"; do
    [[ -x "$bin" ]] && note "sha256 $(sha256sum -- "$bin" | awk '{print $1}') $(basename "$bin")"
done
note "node: $bind ($app_root)"

# The role: what a member may call, and nothing that launches. The reads of
# a member's own checkouts and threads are at scope own: a member reaches
# only what its identity owns. The services whose items declare no owner
# (the owner lookup, publications, vault names judged by their own
# ceilings) are at scope any.
scopes="ryeos.execute.service.project/owner,ryeos.execute.service.project/status@own,ryeos.execute.service.publication/list,ryeos.execute.service.revisions/list@own,ryeos.execute.service.threads/get@own,ryeos.execute.service.threads/list@own,ryeos.execute.service.threads/result@own,ryeos.execute.service.vault/list,ryeos.execute.service.vault/set"
member_role "$scopes"
note "role member installed: $scopes"

# Only a node-wide capability goes in the token's scopes: a name there is a
# direct entry at scope any beside the role, which would read every thread.
node_wide="ryeos.execute.service.publication/list"
make_key a
make_key b
admit_member a "$node_wide"
admit_member b "$node_wide"
fp_of() { python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["fingerprint"])' "$work/$1.claim.json"; }
fp_a="$(fp_of a)"
fp_b="$(fp_of b)"
owner_of() {
    local line
    line="$(as_key "$1" project/owner '{}')"
    python3 -I -c 'import json,sys; s,_,b=sys.argv[1].partition(" "); print(json.loads(b)["owner"] if s=="200" else "")' "$line"
}
owner_a="$(owner_of a)"
owner_b="$(owner_of b)"
note "A: fp:$fp_a owner $owner_a"
note "B: fp:$fp_b owner $owner_b"

# Each member's checkout and vault name, set up by the operator on the
# stopped node: project registrations are offline operations, and the vault
# name ceiling is node policy.
for who in a b; do
    mkdir -p "$work/$who-project/.ryeos"
    printf 'name: ih3-%s-project\n' "$who" >"$work/$who-project/.ryeos/manifest.yaml"
done
# The operator's own key, as init recorded it, for a ceiling that lists the
# operator (the positive control: a name listed for the operator is the
# operator's, and still no member's).
genesis="$app_root/.ryeos/node/operator/genesis.json"
fp_op="$( { sudo -n cat "$genesis" 2>/dev/null || cat "$genesis"; } \
    | python3 -I -c 'import json,sys; f=json.load(sys.stdin)["operator_fingerprint"]; print(f[3:] if f.startswith("fp:") else f)')"
note "operator: fp:$fp_op"
python3 -I - "$fp_a" "$fp_b" "$fp_op" >"$work/vault-names.json" <<'PY'
import json, sys
a, b = sys.argv[1], sys.argv[2]
def entry(name, fp):
    who = {"principals": ["fp:" + fp], "capabilities": []}
    return {"name": name, "recipients": who, "writers": who}
op = sys.argv[3]
print(json.dumps({"schema": 1, "names": [entry("IH3_A_NAME", a), entry("IH3_B_NAME", b),
                                         entry("IH3_OP_NAME", op)]}, sort_keys=True))
PY
register_both() {
    local who owner
    for who in a b; do
        owner="$owner_a"; [[ "$who" == b ]] && owner="$owner_b"
        RYEOS_APP_ROOT="$app_root" timeout 120 "$ryeos" project register "$work/$who-project" \
            --name "ih3-$who-project" --owner "$owner" --app-root "$app_root" </dev/null \
            >>"$work/register.out" 2>&1 || { sed 's/^/    /' "$work/register.out" >>"$transcript"; return 1; }
    done
    timeout 120 "$ryeos" node policy-apply sealed_vault_names "$work/vault-names.json" \
        --app-root "$app_root" --json </dev/null >"$work/vault-apply.json" 2>&1 \
        || { sed 's/^/    /' "$work/vault-apply.json" >>"$transcript"; return 1; }
}
if stopped register_both; then
    note "checkouts registered; vault names applied: $(cat "$work/vault-apply.json")"
else
    fail_check "setup on the stopped node failed"
    note "IH-3 proof FAILED"
    exit 1
fi

path_input() { json_of project_path "$1"; }
missing="$work/no-such-checkout"

# projects
for pair in "a b" "b a"; do
    set -- $pair
    own="$(as_key "$1" project/status "$(path_input "$work/$1-project")")"
    expect_prefix "projects: $1 on its own checkout answers" "200 " "$own"
    other="$(as_key "$2" project/status "$(path_input "$work/$1-project")")"
    absent="$(as_key "$2" project/status "$(path_input "$missing")")"
    expect_prefix "projects: $2 on $1's checkout is not found" "404 " "$other"
    expect_same "projects: $2 on $1's checkout answers as on a nonexistent path" "$other" "$absent"
done

# revisions
rev_input() { python3 -I -c 'import json,sys; print(json.dumps({"project_path": sys.argv[1], "item_ref": "tool:ih3/none"}))' "$1"; }
for pair in "a b" "b a"; do
    set -- $pair
    own="$(as_key "$1" revisions/list "$(rev_input "$work/$1-project")")"
    expect_prefix "revisions: $1 lists its own checkout's chain" "200 " "$own"
    other="$(as_key "$2" revisions/list "$(rev_input "$work/$1-project")")"
    absent="$(as_key "$2" revisions/list "$(rev_input "$missing")")"
    expect_prefix "revisions: $2 on $1's checkout is not found" "404 " "$other"
    expect_same "revisions: $2 on $1's checkout answers as on a nonexistent path" "$other" "$absent"
done

# vault names
for who in a b; do
    name="IH3_$(tr a-z A-Z <<<"$who")_NAME"
    expect_prefix "vault: $who writes its own name $name" "200 " \
        "$(as_key "$who" vault/set "$(json_of name "$name" value "ih3-value-for-$who-0123456789abcdef")")"
done
expect_prefix "vault: b may not write A's name" "403 " \
    "$(as_key b vault/set "$(json_of name IH3_A_NAME value ih3-overwrite-attempt-0123456789)")"
expect_prefix "vault: a may not write B's name" "403 " \
    "$(as_key a vault/set "$(json_of name IH3_B_NAME value ih3-overwrite-attempt-0123456789)")"
# The operator's name is stored before anyone lists, so each member's list
# below shows it is not visible to them.
expect_prefix "vault: the operator writes the name listed for it, IH3_OP_NAME" "200 " \
    "$(as_key operator vault/set "$(json_of name IH3_OP_NAME value ih3-value-for-operator-0123456789ab)")"
expect_prefix "vault: a may not write the operator's name" "403 " \
    "$(as_key a vault/set "$(json_of name IH3_OP_NAME value ih3-overwrite-attempt-0123456789)")"
names_of() { python3 -I -c 'import json,sys; s,_,b=sys.argv[1].partition(" "); print(",".join(sorted(n for n in json.loads(b)["secrets"] if n.startswith("IH3_"))) if s=="200" else "refused " + sys.argv[1][:200])' "$(as_key "$1" vault/list '{}')"; }
expect_same "vault: A lists only its own name" "IH3_A_NAME" "$(names_of a)"
expect_same "vault: B lists only its own name" "IH3_B_NAME" "$(names_of b)"
# The ceiling names principals explicitly: the operator is not implied inside
# a name listed only for the members, so it lists neither.
# Listed names are judged only by their own ceilings: the operator lists the
# one name listed for it and neither member-only name.
expect_same "vault: the operator lists only the name listed for it" "IH3_OP_NAME" "$(names_of operator)"

# publications: the list holds only the caller's own publications, so a member
# who published nothing is answered an empty list, as every other member is.
for who in a b; do
    got="$(as_key "$who" publication/list '{}')"
    [[ "$got" == '200 {"publications":[]}' ]] \
        && pass "publications: $who lists only its own publications, none: $got" \
        || fail_check "publications: $who got '${got:0:200}'"
done

# threads and results, from two operator-issued launchers.
launcher_scopes=(ryeos.execute.tool.ryeos/core/identity/public_key ryeos.execute.service.threads/get
    ryeos.execute.service.threads/list ryeos.execute.service.threads/result)
for who in l1 l2; do
    make_key "$who"
    args=(authorize-key --custody file --public-key "ed25519:$(public_key_b64 "$who")" --label "ih3-$who")
    for scope in "${launcher_scopes[@]}"; do args+=(--scopes "$scope"); done
    RYEOS_APP_ROOT="$app_root" timeout 120 "$ryeos" "${args[@]}" </dev/null >"$work/$who.grant.json"
    note "launcher $who granted: $(cat "$work/$who.grant.json")"
done
thread_of() {
    # Launch asynchronously: the accepted answer names the thread. Then wait
    # until the launcher's own read of it is terminal, so its result exists.
    RYEOS_APP_ROOT="$app_root" RYEOS_CLIENT_KEY="$work/$1.pem" timeout 300 "$ryeos" execute \
        tool:ryeos/core/identity/public_key --no-project --async --no-stream \
        </dev/null >"$work/$1.launch.json" 2>"$work/$1.launch.err" || true
    {
        printf 'launch %s stdout: %s\n' "$1" "$(head -c 2000 "$work/$1.launch.json")"
        printf 'launch %s stderr: %s\n' "$1" "$(tail -c 2000 "$work/$1.launch.err")"
    } >>"$transcript"
    local thread
    thread="$(python3 -I - "$work/$1.launch.json" <<'PY'
import json, sys
def find(value):
    if isinstance(value, dict):
        if isinstance(value.get("thread_id"), str):
            return value["thread_id"]
        for inner in value.values():
            found = find(inner)
            if found:
                return found
    if isinstance(value, list):
        for inner in value:
            found = find(inner)
            if found:
                return found
    return None
try:
    print(find(json.load(open(sys.argv[1]))) or "")
except Exception:
    print("")
PY
)"
    [[ -n "$thread" ]] || { printf ''; return 0; }
    local deadline=$((SECONDS + 120)) status=""
    while ((SECONDS < deadline)); do
        status="$(python3 -I -c 'import json,sys; s,_,b=sys.argv[1].partition(" "); d=json.loads(b) if s=="200" else {}; t=d.get("thread", d); print(t.get("status",""))' "$(as_key "$1" threads/get "$(json_of thread_id "$thread")")" 2>/dev/null || true)"
        case "$status" in completed|failed|killed|cancelled|canceled) break ;; esac
        sleep 2
    done
    printf 'launch %s thread %s status %s\n' "$1" "$thread" "${status:-unknown}" >>"$transcript"
    printf '%s' "$thread"
}
t1="$(thread_of l1)"
t2="$(thread_of l2)"
note "L1's thread: $t1; L2's thread: $t2"
[[ -n "$t1" && -n "$t2" ]] || { fail_check "threads: a launcher's run gave no thread id"; note "IH-3 proof FAILED"; exit 1; }
absent_thread="T-$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')"
for service in threads/get threads/result; do
    expect_prefix "$service: L1 reads its own thread" "200 " "$(as_key l1 "$service" "$(json_of thread_id "$t1")")"
    expect_prefix "$service: L2 reads its own thread" "200 " "$(as_key l2 "$service" "$(json_of thread_id "$t2")")"
    expect_prefix "$service: L2, a scope-any holder of another identity, reads L1's thread" "200 " \
        "$(as_key l2 "$service" "$(json_of thread_id "$t1")")"
    for who in a b; do
        other="$(as_key "$who" "$service" "$(json_of thread_id "$t1")")"
        absent="$(as_key "$who" "$service" "$(json_of thread_id "$absent_thread")")"
        expect_prefix "$service: $who on L1's thread is not found" "404 " "$other"
        expect_same "$service: $who on L1's thread answers as on a thread that does not exist" "$other" "$absent"
    done
done
listed="$(as_key l2 threads/list '{}')"
[[ "$listed" == 200\ * && "$listed" == *"$t1"* ]] \
    && pass "threads/list: L1's thread is in the scope-any holder L2's list" \
    || fail_check "threads/list: l2's list: '${listed:0:200}'"
for who in a b; do
    listed="$(as_key "$who" threads/list '{}')"
    [[ "$listed" == 200\ * && "$listed" != *"$t1"* ]] \
        && pass "threads/list: L1's thread is not in $who's list" \
        || fail_check "threads/list: $who's list: '${listed:0:200}'"
done

# The surfaces the IH-3 bar names, and where each is shown.
table() {
    cat <<'TABLE'
surface                    | where it is shown
threads (read, result)     | proved here (launchers L1, L2; A and B NotFound on L1's; L2 at scope any reads it)
threads list               | proved here; carried by crates/daemon/ryeos-ui/tests/seat/ui_two_principal_reads.rs::another_principals_seat_lists_none_of_its_threads
thread tree, timelines     | carried by ui_two_principal_reads.rs::another_principals_seat_reads_none_of_its_thread_tree, ::another_principals_seat_reads_none_of_its_raw_timeline, ::another_principals_seat_reads_none_of_its_folded_timeline
projects (checkout)        | proved here (project/status, A and B)
projects list              | IH-11 M3 (seat only)
project heads              | carried by crates/bin/daemon/tests/project/objects_read_scope_e2e.rs (no member CLI push path)
files                      | IH-11 M3 (seat only)
vault names                | proved here (sealed_vault_names, A and B)
records                    | operator-only by ruling; open dated gap (operator check and empty tier owed since 29 Nov, IH-102), not proved for members; members hold no records scope here
revisions                  | proved here (revisions/list, A and B)
publications list          | proved here (A and B each list their own: none)
invocation results         | proved here for thread results (threads/result); UI invocation results IH-11 M3; carried by ui_two_principal_reads.rs::another_principals_seat_reads_none_of_its_execution_occurrence, ::another_principals_seat_reads_none_of_its_field_execution
preferences, saved views   | IH-11 M3 (seat only)
members' own threads       | IH-11 M3 (members cannot launch on a hosted node in M2)
TABLE
}
note "surface table:"
table | tee -a "$transcript"

if ((failed)); then
    note "IH-3 proof FAILED"
    exit 1
fi
note "IH-3 proof passed"
