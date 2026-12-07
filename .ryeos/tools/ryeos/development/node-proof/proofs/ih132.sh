#!/usr/bin/env bash
# ryeos:signed:2026-12-07T00:31:52Z:237ee7f85c9c4ded728a6235f71067ba465648d6094da573be786ff790dd5af8:waotGotWEWvnUGuHzZl/xK/7FAin38YuaHKdXQQPoST/5USXdUGh31mn//uFNbZrr7XSLmO9Z5+WBnSLDGlgBg==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# A second device joins a person's principal on a real node (IH-132). On node
# 1 (member profile, hosted host class), with the release binaries and no test
# seam. Every wallet signing is a real password at a terminal: each signing
# CLI call runs under util-linux `script`, which gives the child a pty as its
# controlling terminal, and the password is piped into script's stdin and
# typed to that pty. The wallet still reads only /dev/tty, never stdin.
#
#   1. three password-sealed key files, made with `ryeos key import`: device
#      A (the principal's root), device B (a fresh key) and a stranger C;
#   2. A, B and C are admitted with their own grants (a record gives
#      ownership, never scopes); the operator registers a checkout under A's
#      owner on the stopped node;
#   3. before the join B is its own owner and is refused A's checkout;
#   4. the principal record starts as the inception record: A as root, no
#      events (a file; nothing is pinned yet). On "device B",
#      `trust principal add-key request` signs as the new key; on "device A",
#      `add-key complete` signs as the root and writes the extended record;
#   5. refusals: a stale request (the record moved on), and an add_key that
#      carries only one signature, which the node refuses to pin;
#   6. the operator pins the extended record on the stopped node with
#      `trust principal pin`;
#   7. B is now told A's owner by project/owner and project/status answers B
#      on A's checkout; the stranger C is still its own owner and is refused.
#
# Reads NODE_PROOF_1_BIND, NODE_PROOF_1_APP_ROOT, NODE_PROOF_RYEOS and
# NODE_PROOF_LOGS. Writes its transcript to $NODE_PROOF_LOGS/ih132.txt.
# Needs `script` (util-linux) and openssl; it stops with status 2 without them.

set -euo pipefail
export LC_ALL=C

bind="${NODE_PROOF_1_BIND:?NODE_PROOF_1_BIND is not set}"
app_root="${NODE_PROOF_1_APP_ROOT:?NODE_PROOF_1_APP_ROOT is not set}"
ryeos="${NODE_PROOF_RYEOS:?NODE_PROOF_RYEOS is not set}"
logs="${NODE_PROOF_LOGS:?NODE_PROOF_LOGS is not set}"
[[ -x "$ryeos" ]] || { printf 'no ryeos binary at %s\n' "$ryeos" >&2; exit 2; }
command -v script >/dev/null || { printf 'util-linux `script` is not on this runner; the proof types passwords through a pty and cannot run\n' >&2; exit 2; }
command -v openssl >/dev/null || { printf 'openssl is not on this runner\n' >&2; exit 2; }
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(git -C "$here" rev-parse --show-toplevel)"
transcript="$logs/ih132.txt"
: >"$transcript"

note() { printf '%s\n' "$*" | tee -a "$transcript"; }
failed=0
pass() { note "PASS $*"; }
fail_check() { note "FAIL $*"; failed=1; }
finish() {
    if ((failed)); then note "IH-132 proof FAILED"; exit 1; fi
    note "IH-132 proof passed"
}

work="$(mktemp -d)"
# Cleanup never changes the proof's result: a hosted node's commands can leave
# files in the work tree owned by the node's user, so a failed removal is
# retried with non-interactive sudo and otherwise left for the runner.
cleanup() {
    local status=$?
    rm -rf "${work:?}" 2>/dev/null || sudo -n rm -rf "${work:?}" 2>/dev/null || true
    exit "$status"
}
trap cleanup EXIT
# shellcheck source=../lib/member.sh
. "$here/../lib/member.sh"

note "IH-132 proof: a second device joins a principal on a real node"
note "commit: $(git -C "$repo" rev-parse HEAD); run: ${GITHUB_RUN_ID:-local}/${GITHUB_RUN_ATTEMPT:-1}"
for bin in "${NODE_PROOF_RYEOS_BIN:-$ryeos}" "${NODE_PROOF_RYEOSD_BIN:-$(dirname "$ryeos")/ryeosd}"; do
    [[ -x "$bin" ]] && note "sha256 $(sha256sum -- "$bin" | awk '{print $1}') $(basename "$bin")"
done
note "script: $(script --version 2>&1 | head -n 1)"
note "node: $bind ($app_root)"

# pty_run PASSWORD OUT ERR CMD...: run CMD on a pty that is its controlling
# terminal, typing PASSWORD to it, with CMD's stdout and stderr in OUT and
# ERR. The password is sent again a few times because a wallet prompt flushes
# input that arrived before it; an unread line is discarded when the command
# ends. Sets PTY_RC to CMD's exit status.
pty_run() {
    local pw="$1" out="$2" err="$3" cmd
    shift 3
    cmd="$(printf '%q ' "$@")>$(printf '%q' "$out") 2>$(printf '%q' "$err") </dev/null"
    : >"$out"
    : >"$err"
    set +e
    { for delay in 1 2 2 3; do sleep "$delay"; printf '%s\n' "$pw"; done; } 2>/dev/null \
        | timeout 300 script -qec "$cmd" /dev/null >/dev/null 2>&1
    PTY_RC="${PIPESTATUS[1]}"
    set -e
}

pw_of() { cat "$work/$1.pw"; }

# make_sealed NAME: a password-sealed key file at $work/NAME.key for a fresh
# key, with its password at $work/NAME.pw. The plain PEM the key is imported
# from is removed once its public half is read.
make_sealed() {
    local name="$1" fingerprint
    make_key "$name"
    head -c 18 /dev/urandom | base64 | tr -d '/+=' >"$work/$name.pw"
    chmod 600 "$work/$name.pw"
    public_key_b64 "$name" >"$work/$name.pub"
    # An empty app root: `key import` only checks that no node holds a lock.
    mkdir -p "$work/empty-app-root"
    env -u RYEOS_APP_ROOT timeout 120 "$ryeos" key import "$work/$name.pem" --slot password \
        --password-file "$work/$name.pw" --role "proof-$name" --out "$work/$name.key" \
        --app-root "$work/empty-app-root" </dev/null >"$work/$name.import.txt"
    rm -f "${work:?}/${name:?}.pem"
    fingerprint="$(sed -n 's/^ *fingerprint: *//p' "$work/$name.import.txt" | head -n 1)"
    printf 'fp:%s\n' "${fingerprint#fp:}" >"$work/$name.fp"
    note "key $name: sealed key file, $(cat "$work/$name.fp")"
}

# admit_sealed NAME SCOPES_CSV: the operator mints a one-time token and
# NAME's sealed key claims it, the password typed on a pty.
admit_sealed() {
    local name="$1" scopes="$2"
    RYEOS_APP_ROOT="$app_root" timeout 120 "$ryeos" admission-token --class local_client \
        --membership-class member --scopes "$scopes" --label "proof-$name" --ttl-secs 600 \
        >"$work/$name.token.json" </dev/null
    pty_run "$(pw_of "$name")" "$work/$name.claim.json" "$work/$name.claim.err" \
        env RYEOS_APP_ROOT="$app_root" RYEOS_CLIENT_KEY="$work/$name.key" \
        "$ryeos" admission claim --token-file "$work/$name.token.json"
    if ((PTY_RC != 0)); then
        sed 's/^/    /' "$work/$name.claim.err" >>"$transcript"
        fail_check "admission claim for $name exited $PTY_RC"
        finish
    fi
    note "$name admitted: $(python3 -I -c 'import json,sys; d=json.load(sys.stdin); print(d.get("fingerprint"), "class", d.get("principal_class"), "admitted", d.get("admitted"))' <"$work/$name.claim.json")"
}

# as_sealed NAME SERVICE JSON: call SERVICE as NAME's sealed key. Prints
# "<status> <body>" as member.sh's as_key does.
as_sealed() {
    local name="$1" service="$2" input="$3"
    pty_run "$(pw_of "$name")" "$work/call.out" "$work/call.err" \
        env RYEOS_APP_ROOT="$app_root" RYEOS_CLIENT_KEY="$work/$name.key" \
        "$ryeos" execute "service:$service" --no-project --no-stream --input "$input"
    python3 -I - "$PTY_RC" "$work/call.out" "$work/call.err" <<'PY'
import json, re, sys
rc, out, err = int(sys.argv[1]), open(sys.argv[2]).read(), open(sys.argv[3]).read()
if rc == 0:
    print("200", json.dumps(json.loads(out), sort_keys=True, separators=(",", ":")) if out.strip() else "")
else:
    match = re.search(r"HTTP (\d{3}): (.*)", err)
    print(match.group(1), match.group(2).strip()) if match else print("exit%d" % rc, err.strip().splitlines()[-1:] or "")
PY
}

owner_of() {
    python3 -I -c 'import json,sys; s,_,b=sys.stdin.read().partition(" "); print(json.loads(b)["owner"] if s=="200" else "")' <<<"$1"
}

# A trust-principal CLI call that does not touch the node: PASSWORD is typed
# on a pty. Output in $work/step.out and $work/step.err.
principal_cli() {
    local pw="$1"
    shift
    pty_run "$pw" "$work/step.out" "$work/step.err" env RYEOS_APP_ROOT="$app_root" "$ryeos" trust principal "$@"
}

# 1. Keys.
make_sealed a
make_sealed b
make_sealed c

# 2. The class, the people, the checkout.
scopes="ryeos.execute.service.project/owner,ryeos.execute.service.project/status"
member_policy "$scopes" >"$work/membership.json"
"$here/../lib/policy-restart.sh" --ryeos "$ryeos" --app-root "$app_root" \
    --work "${NODE_PROOF_1_WORK:-$(cd "$app_root/.." && pwd)}" \
    --section membership --source "$work/membership.json" >"$work/apply.json"
note "2. membership applied: $(cat "$work/apply.json")"
admit_sealed a "$scopes"
admit_sealed b "$scopes"
admit_sealed c "$scopes"

owner_a="$(owner_of "$(as_sealed a project/owner '{}')")"
owner_b0="$(owner_of "$(as_sealed b project/owner '{}')")"
owner_c="$(owner_of "$(as_sealed c project/owner '{}')")"
note "2. owners before the join: A $owner_a; B $owner_b0; C $owner_c"
if ! [[ "$owner_a" == pid:v1:* && "$owner_b0" == pid:v1:* && "$owner_c" == pid:v1:* ]]; then
    fail_check "2. an owner is not a pid:v1"
    finish
fi
if [[ "$owner_a" != "$owner_b0" && "$owner_a" != "$owner_c" ]]; then
    pass "2. before the join A, B and C are three owners"
else
    fail_check "2. two of A, B and C already share an owner"
fi

checkout="$work/a-project"
mkdir -p "$checkout/.ryeos"
printf 'name: ih132-a-project\n' >"$checkout/.ryeos/manifest.yaml"
register_checkout() {
    RYEOS_APP_ROOT="$app_root" timeout 120 "$ryeos" project register "$checkout" \
        --name ih132-a-project --owner "$owner_a" --app-root "$app_root" </dev/null >"$work/register.out" 2>&1 \
        || { sed 's/^/    /' "$work/register.out" >>"$transcript"; note "FAIL 2. project register was refused"; return 1; }
}
stopped register_checkout || { failed=1; finish; }
note "2. registered: $(tr '\n' ' ' <"$work/register.out")"
status_input="$(python3 -I -c 'import json,sys; print(json.dumps({"project_path": sys.argv[1]}))' "$checkout")"

# 3. Before the join.
b_before="$(as_sealed b project/status "$status_input")"
note "3. B on A's checkout, before the join: $b_before"
if [[ "$b_before" == 403\ *live_project_not_registered_to_caller* ]]; then
    pass "3. B is refused live_project_not_registered_to_caller before the join"
else
    fail_check "3. B before the join: got '$b_before'"
fi

# 4. The record, request and complete.
python3 -I - "$owner_a" "$(cat "$work/a.pub")" >"$work/record.json" <<'PY'
import json, sys
# A record carries its keys tagged with their algorithm.
root = sys.argv[2] if sys.argv[2].startswith("ed25519:") else "ed25519:" + sys.argv[2]
print(json.dumps({"principal": sys.argv[1], "root_public": root, "events": []}))
PY
note "4. inception record: $(cat "$work/record.json")"
fp_a="$(cat "$work/a.fp")"
note "4. device B: add-key request, signer $fp_a"
principal_cli "$(pw_of b)" add-key request --record "$work/record.json" --key "$work/b.key" \
    --signer "$fp_a" --out "$work/request.json"
if ((PTY_RC != 0)); then
    sed 's/^/    /' "$work/step.err" >>"$transcript"
    fail_check "4. add-key request exited $PTY_RC"
    finish
fi
note "4. request: $(tr '\n' ' ' <"$work/step.out")"
note "4. device A: add-key complete"
principal_cli "$(pw_of a)" add-key complete --record "$work/record.json" --request "$work/request.json" \
    --signer-key "$work/a.key" --out "$work/extended.json"
if ((PTY_RC != 0)); then
    sed 's/^/    /' "$work/step.err" >>"$transcript"
    fail_check "4. add-key complete exited $PTY_RC"
    finish
fi
note "4. complete: $(tr '\n' ' ' <"$work/step.out")"
head_digest="$(awk '$1=="head"{print $3}' "$work/step.out" | head -n 1)"
if ! [[ "$head_digest" =~ ^sha256:[0-9a-f]{64}$ ]]; then
    fail_check "4. complete printed no head digest"
    finish
fi
pass "4. B's request and A's completion wrote a record ($(wc -c <"$work/extended.json") bytes), head $head_digest"

# 5. Refusals.
# A stale request: the record has moved on, so the same request is refused
# before anything is signed (no password is needed).
principal_cli "" add-key complete --record "$work/extended.json" --request "$work/request.json" \
    --signer-key "$work/a.key" --out "$work/stale.json"
if ((PTY_RC != 0)) && grep -q principal_event_stale "$work/step.err"; then
    pass "5. a stale request is refused principal_event_stale"
else
    sed 's/^/    /' "$work/step.err" >>"$transcript"
    fail_check "5. stale request: exit $PTY_RC, no principal_event_stale"
fi
if [[ -e "$work/stale.json" ]]; then
    fail_check "5. a stale request wrote a record"
else
    pass "5. the refused request wrote nothing"
fi

# An add_key with one signature only: the new key's signature removed.
python3 -I - "$work/extended.json" >"$work/one-signature.json" <<'PY'
import json, sys
record = json.load(open(sys.argv[1]))
record["events"][0].pop("subject_signature", None)
print(json.dumps(record))
PY
refused_pin() {
    if RYEOS_APP_ROOT="$app_root" timeout 120 "$ryeos" trust principal pin --record "$work/one-signature.json" \
        --expect-head "$head_digest" --app-root "$app_root" </dev/null >"$work/pin-bad.out" 2>&1; then
        return 1
    fi
    return 0
}
pin_steps() {
    if refused_pin; then
        note "5. pin of the one-signature record: $(tr '\n' ' ' <"$work/pin-bad.out" | cut -c1-300)"
        if grep -q principal_record_bad_signature "$work/pin-bad.out"; then
            pass "5. the node refuses to pin an add_key with one signature (principal_record_bad_signature)"
        else
            fail_check "5. one-signature pin refused without principal_record_bad_signature"
        fi
    else
        fail_check "5. the one-signature record was pinned"
    fi
    RYEOS_APP_ROOT="$app_root" timeout 120 "$ryeos" trust principal pin --record "$work/extended.json" \
        --expect-head "$head_digest" --app-root "$app_root" </dev/null >"$work/pin.out" 2>&1 \
        || { sed 's/^/    /' "$work/pin.out" >>"$transcript"; return 1; }
}

# 6. Pin the real record on the stopped node.
if stopped pin_steps; then
    note "6. pinned: $(tr '\n' ' ' <"$work/pin.out")"
    pass "6. the extended record is pinned on the node"
else
    fail_check "6. the extended record was not pinned"
    finish
fi

# 7. After the join.
owner_b="$(owner_of "$(as_sealed b project/owner '{}')")"
note "7. B, project/owner: $owner_b"
if [[ "$owner_b" == "$owner_a" ]]; then
    pass "7. B is now told A's owner $owner_a"
else
    fail_check "7. B's owner is '$owner_b', want '$owner_a'"
fi
b_after="$(as_sealed b project/status "$status_input")"
note "7. B on A's checkout: $b_after"
if [[ "$b_after" == 200\ * ]]; then
    pass "7. project/status answers B on A's checkout: B is judged as the owner"
else
    fail_check "7. project/status refused B after the join"
fi
owner_c2="$(owner_of "$(as_sealed c project/owner '{}')")"
c_after="$(as_sealed c project/status "$status_input")"
note "7. C, project/owner: $owner_c2; project/status on A's checkout: $c_after"
if [[ "$owner_c2" == "$owner_c" && "$owner_c2" != "$owner_a" ]]; then
    pass "7. the stranger C is still its own owner"
else
    fail_check "7. C's owner changed: '$owner_c2'"
fi
if [[ "$c_after" == 403\ *live_project_not_registered_to_caller* ]]; then
    pass "7. the stranger C is refused live_project_not_registered_to_caller on A's checkout"
else
    fail_check "7. C on A's checkout: got '$c_after'"
fi

finish
