#!/usr/bin/env bash
# ryeos:signed:2026-12-21T10:32:42Z:43edd32837a49c250f2f120a04bd91833dc77f72f204b4bd241ee00ec137c6e8:ed25519.XluJpjIZ4z5M6Z36MXUYkt2TUNCi9CF3tKgQyUJpzphRzVEKj/PAXzyvLDPfBk1tyeerwo6hLbH8nEvfUN7lCQ==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# A two-key principal record pinned on a node makes both keys one owner. A
# person's record names two keys, `alice` (the root) and `bob` (added by an
# add_key event both keys sign). It is pinned with `ryeos trust principal pin`
# while the node is stopped. Both keys are granted
# before the pin, and a thread read answers by its owner. Shown:
#
#   0. a negative control first: with no record pinned, bob is refused alice's
#      thread and it is not in his list;
#   1. the record pinned: `ryeos trust list` shows one owner holding both
#      keys, and bob reads the thread alice made (one owner);
#   2. a key revoked by the other: a second record, whose revoke_key event is
#      signed by bob and names alice, is pinned over the first; `trust list`
#      shows the owner holding bob and not alice, and alice's grants stop in that step
#      (her call is refused) while bob still reads her thread;
#   3. an unpin leaves bob in his own empty space: after
#      `ryeos trust principal unpin` bob no longer sees alice's thread and his
#      list is empty, as a key that was never joined.
#
#   4. a revoked key's signatures stop verifying except the exact digests the
#      person vouched for: alice is pinned as a project author for the
#      person's project `own:ih25-project`, and two tools there are signed by
#      her. While she stands, bob launches both. After bob revokes her, both
#      launches are refused with the code principal_key_revoked. A third record adds a
#      vouch event for one tool's exact digest: that tool launches again and
#      the other is still refused.
#
# Reads NODE_PROOF_1_BIND, NODE_PROOF_1_APP_ROOT, NODE_PROOF_RYEOS and
# NODE_PROOF_LOGS. Writes its transcript to $NODE_PROOF_LOGS/ih25.txt.

set -euo pipefail
export LC_ALL=C

bind="${NODE_PROOF_1_BIND:?NODE_PROOF_1_BIND is not set}"
app_root="${NODE_PROOF_1_APP_ROOT:?NODE_PROOF_1_APP_ROOT is not set}"
ryeos="${NODE_PROOF_RYEOS:?NODE_PROOF_RYEOS is not set}"
logs="${NODE_PROOF_LOGS:?NODE_PROOF_LOGS is not set}"
[[ -x "$ryeos" ]] || { printf 'no ryeos binary at %s\n' "$ryeos" >&2; exit 2; }
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(git -C "$here" rev-parse --show-toplevel)"
transcript="$logs/ih25.txt"
: >"$transcript"

note() { printf '%s\n' "$*" | tee -a "$transcript"; }
failed=0
pass() { note "PASS $*"; }
fail_check() { note "FAIL $*"; failed=1; }
expect_prefix() { # label want-prefix got
    [[ "$3" == "$2"* ]] && pass "$1: ${3:0:160}" || fail_check "$1: got '${3:0:300}', want '$2...'"
}

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
# shellcheck source=../lib/member.sh
. "$here/../lib/member.sh"

json_of() { python3 -I -c 'import json,sys; print(json.dumps(dict(zip(sys.argv[1::2], sys.argv[2::2]))))' "$@"; }

note "IH-25 two-key principal record proof"
note "commit: $(git -C "$repo" rev-parse HEAD); run: ${GITHUB_RUN_ID:-local}/${GITHUB_RUN_ATTEMPT:-1}"
for bin in "${NODE_PROOF_RYEOS_BIN:-$ryeos}" "${NODE_PROOF_RYEOSD_BIN:-$(dirname "$ryeos")/ryeosd}"; do
    [[ -x "$bin" ]] && note "sha256 $(sha256sum -- "$bin" | awk '{print $1}') $(basename "$bin")"
done
note "node: $bind ($app_root)"

make_key alice
make_key bob

# Two records of one principal: record1 holds the add_key event for bob;
# record2 extends it with a revoke_key event for alice signed by bob. Each
# writes its head (the last event's digest) to its own file.
python3 -I - "$work/alice.pem" "$work/bob.pem" "$work" <<'PY' >"$work/record.err" 2>&1 \
    || { note "FAIL writing the records: $(tail -c 600 "$work/record.err")"; exit 1; }
import base64, hashlib, json, subprocess, sys, tempfile
alice_pem, bob_pem, work = sys.argv[1:4]
def raw_public(pem):
    run = subprocess.run(["openssl", "pkey", "-in", pem, "-pubout", "-outform", "DER"], capture_output=True)
    if run.returncode:
        sys.exit(f"openssl could not read {pem}: {run.stderr.decode(errors='replace')[-400:]}")
    return run.stdout[-32:]
def sign(pem, text):
    with tempfile.NamedTemporaryFile(dir=work) as message:
        message.write(text.encode())
        message.flush()
        out = subprocess.run(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", pem, "-in", message.name],
                             capture_output=True, check=True).stdout
    return base64.b64encode(out).decode()
def compact(value): return json.dumps(value, separators=(",", ":"))
def digest_hex(domain, body): return hashlib.sha256(f"{domain}\n{compact(body)}".encode()).hexdigest()
alice, bob = raw_public(alice_pem), raw_public(bob_pem)
alice_fp, bob_fp = hashlib.sha256(alice).hexdigest(), hashlib.sha256(bob).hexdigest()
alice_public = "ed25519:" + base64.b64encode(alice).decode()
bob_public = "ed25519:" + base64.b64encode(bob).decode()
solo = compact({"key_fingerprint": alice_fp, "kind": "key", "schema": "ryeos/principal-inception/v1"})
principal = "pid:v1:" + hashlib.sha256(solo.encode()).hexdigest()
inception = {"schema": "ryeos/principal-record-inception/v1", "principal": principal,
             "subject_public": alice_public, "custody": "file"}
inception_hex = digest_hex("ryeos-principal-record-inception-v1", inception)
add = {"schema": "ryeos/principal-event/v2", "principal": principal, "seq": 1,
       "previous": "sha256:" + inception_hex, "kind": "add_key", "subject": "fp:" + bob_fp,
       "subject_public": bob_public, "custody": "file", "signer": "fp:" + alice_fp,
       "signer_public": alice_public}
add_hex = digest_hex("ryeos-principal-event-v1", add)
add_event = {"body": add, "signature": sign(alice_pem, add_hex), "subject_signature": sign(bob_pem, add_hex)}
revoke = {"schema": "ryeos/principal-event/v2", "principal": principal, "seq": 2,
          "previous": "sha256:" + add_hex, "kind": "revoke_key", "subject": "fp:" + alice_fp,
          "signer": "fp:" + bob_fp, "signer_public": bob_public}
revoke_hex = digest_hex("ryeos-principal-event-v1", revoke)
revoke_event = {"body": revoke, "signature": sign(bob_pem, revoke_hex)}
base = {"principal": principal, "root_public": alice_public,
        "inception": {"body": inception, "signature": sign(alice_pem, inception_hex)}}
# Two project tools signed by alice, in the item signature envelope. The
# signature covers the digest of the content after the signature line.
import os, datetime
project = work + "/project"
os.makedirs(project + "/.ryeos/tools/ih25")
with open(project + "/.ryeos/manifest.yaml", "w") as out:
    out.write("name: ih25-project\n")
def sign_item(path, body):
    digest = hashlib.sha256(body.encode()).hexdigest()
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    signed = hashlib.sha256(f"ryeos-item-line-v1\n{stamp}\n{digest}\n{alice_fp}\ned25519\n".encode()).hexdigest()
    line = f"# ryeos:signed:{stamp}:{digest}:ed25519.{sign(alice_pem, signed)}:{alice_fp}"
    with open(path, "w") as out:
        out.write(line + "\n" + body)
    return digest
vouched_digest = None
for tool in ("vouched", "unvouched"):
    digest = sign_item(f"{project}/.ryeos/tools/ih25/{tool}.yaml",
        'category: ih25\nexecutor_id: "@subprocess"\nexecution_protocol: "protocol:ryeos/core/opaque"\n'
        f"effects: live\nconfig:\n  command: /bin/sh\n  args: ['-c', 'echo ih25-{tool}']\n")
    if tool == "vouched":
        vouched_digest = digest
vouch = {"schema": "ryeos/principal-event/v2", "principal": principal, "seq": 3,
         "previous": "sha256:" + revoke_hex, "kind": "vouch", "subject": "fp:" + alice_fp,
         "vouched": ["sha256:" + vouched_digest], "signer": "fp:" + bob_fp, "signer_public": bob_public}
vouch_hex = digest_hex("ryeos-principal-event-v1", vouch)
vouch_event = {"body": vouch, "signature": sign(bob_pem, vouch_hex)}
with open(f"{work}/alice.trust.toml", "w") as out:
    out.write(f'public_key = "{alice_public}"\nfingerprint = "{alice_fp}"\nowner = "ih25 alice"\n')
for name, events, head in (("record1", [add_event], add_hex), ("record2", [add_event, revoke_event], revoke_hex),
                           ("record3", [add_event, revoke_event, vouch_event], vouch_hex)):
    with open(f"{work}/{name}.json", "w") as out:
        out.write(compact({**base, "events": events}))
    with open(f"{work}/{name}.head", "w") as out:
        out.write("sha256:" + head)
with open(f"{work}/principal", "w") as out:
    out.write(principal)
with open(f"{work}/alice.fp", "w") as out:
    out.write(alice_fp)
with open(f"{work}/bob.fp", "w") as out:
    out.write(bob_fp)
PY
principal="$(cat "$work/principal")"
alice_fp="$(cat "$work/alice.fp")"
bob_fp="$(cat "$work/bob.fp")"
note "principal $principal; alice fp:$alice_fp; bob fp:$bob_fp"

pin_record() { # NAME
    RYEOS_APP_ROOT="$app_root" timeout 120 "$ryeos" trust principal pin --record "$work/$1.json" \
        --expect-head "$(cat "$work/$1.head")" --app-root "$app_root" --json \
        >"$work/pin.json" 2>"$work/pin.err" </dev/null
}
unpin_record() {
    RYEOS_APP_ROOT="$app_root" timeout 120 "$ryeos" trust principal unpin "$principal" --reason "ih25 proof" --app-root "$app_root" --json \
        >"$work/unpin.json" 2>"$work/unpin.err" </dev/null
}
stopped_step() { # LABEL FUNCTION [ARG]
    if stopped "$2" "${3-}"; then
        note "$1: $(tr -d '\n' <"$work/${4:-pin}.json" | cut -c1-300)"
    else
        note "FAIL $1: $(tail -c 600 "$work/${4:-pin}.err")"
        exit 1
    fi
}

# Both keys are admitted before any record is pinned, each its own identity,
# under the `member` role whose thread reads are at scope own: a key reads a
# thread only when its identity owns it. (A grant written by authorize-client
# passes every name on at scope any, which reads every identity's threads.)
# Alice's role also holds the tool launch, at scope any, so that she can make a
# thread of her own. The node here is local, so the role asks for no host that
# enforces a member's tool limits (that is not what this proof is about).
launch_scope="ryeos.execute.tool.ryeos/core/identity/public_key,ryeos.execute.tool.ih25/vouched,ryeos.execute.tool.ih25/unvouched,ryeos.read.project.live,ryeos.write.project.live,ryeos.use.vault.operator"
own_reads="ryeos.execute.service.threads/get@own,ryeos.execute.service.threads/list@own,ryeos.execute.service.threads/result@own"
# Only a node-wide capability goes in the token's scopes: a name there is a
# direct entry at scope any beside the role, which would read every thread.
node_wide="ryeos.execute.service.node/locality"
MEMBER_ROLE_NO_HOST_LIMITS=1 member_role "$node_wide,$launch_scope,$own_reads"
admit_member alice "$node_wide"
admit_member bob "$node_wide"

# Alice launches a thread. With no record pinned, bob does not read it.
RYEOS_APP_ROOT="$app_root" RYEOS_CLIENT_KEY="$work/alice.pem" timeout 300 "$ryeos" execute \
    tool:ryeos/core/identity/public_key --no-project --async --no-stream \
    </dev/null >"$work/launch.json" 2>"$work/launch.err" || true
thread="$(python3 -I - "$work/launch.json" <<'PY'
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
[[ -n "$thread" ]] || { note "FAIL alice's launch gave no thread id: $(head -c 400 "$work/launch.json") $(tail -c 400 "$work/launch.err")"; exit 1; }
note "alice's thread: $thread"
neg="$(as_key bob threads/get "$(json_of thread_id "$thread")")"
expect_prefix "0. no pin: bob is refused alice's thread (negative control)" "404 " "$neg"
listed="$(as_key bob threads/list '{}')"
[[ "$listed" == 200\ * && "$listed" != *"$thread"* ]] \
    && pass "0. no pin: alice's thread is not in bob's list" || fail_check "0. no pin: bob's list: '${listed:0:300}'"
as_alice="$(as_key alice threads/get "$(json_of thread_id "$thread")")"
expect_prefix "0. no pin: alice reads her own thread" "200 " "$as_alice"


# Bob launches a tool of the person's project; prints "ok" or the refusal.
project_tool() { # TOOL
    local rc=0
    RYEOS_APP_ROOT="$app_root" RYEOS_CLIENT_KEY="$work/bob.pem" timeout 300 "$ryeos" execute "tool:ih25/$1" \
        --project "$work/project" --no-stream </dev/null >"$work/tool.out" 2>"$work/tool.err" || rc=$?
    if ((rc == 0)); then printf 'ok'; else printf 'refused: %s %s' "$(tail -c 700 "$work/tool.err" | tr '\n' ' ')" "$(head -c 200 "$work/tool.out" | tr '\n' ' ')"; fi
}

# 1. The two-key record pinned.
stopped_step "two-key record pinned" pin_record record1 pin
# Alice is pinned as a project author for the person's own project, and the
# project is registered to the person, so her tools are the person's own.
project_setup() {
    RYEOS_APP_ROOT="$app_root" timeout 120 "$ryeos" trust pin --from "$work/alice.trust.toml" \
        --role project_author --project own:ih25-project --app-root "$app_root" --json \
        >"$work/pin.json" 2>"$work/pin.err" </dev/null || return 1
    RYEOS_APP_ROOT="$app_root" timeout 120 "$ryeos" project register "$work/project" \
        --owner "$principal" --app-root "$app_root" --json >>"$work/pin.json" 2>>"$work/pin.err" </dev/null
}
stopped_step "alice pinned as project author; project registered" project_setup "" pin
trust_list="$(as_key operator trust/list '{}')"
note "trust list: ${trust_list:0:1200}"
python3 -I - "$principal" "$alice_fp" "$bob_fp" "${trust_list#* }" <<'PY' \
    && pass "1. trust list shows one owner holding both keys" \
    || fail_check "1. trust list does not show one owner holding both keys"
import json, sys
principal, alice, bob, text = sys.argv[1:5]
owners = [o for o in json.loads(text).get("owners", []) if o.get("principal") == principal]
keys = {k.removeprefix("fp:") for o in owners for k in o.get("current_keys", [])}
sys.exit(0 if len(owners) == 1 and {alice, bob} <= keys else 1)
PY

for tool in vouched unvouched; do
    got="$(project_tool "$tool")"
    [[ "$got" == ok ]] && pass "1. while alice stands, bob launches the project's $tool tool" \
        || fail_check "1. bob's launch of $tool before the revoke: ${got:0:600}"
done
expect_prefix "1. bob reads alice's thread (one owner)" "200 " "$(as_key bob threads/get "$(json_of thread_id "$thread")")"
listed="$(as_key bob threads/list '{}')"
[[ "$listed" == 200\ * && "$listed" == *"$thread"* ]] \
    && pass "1. alice's thread is in bob's list" || fail_check "1. bob's list: '${listed:0:300}'"

# 2. Bob revokes alice; the record pinned over the first.
stopped_step "revoking record pinned" pin_record record2 pin
trust_list="$(as_key operator trust/list '{}')"
note "trust list after the revoke: ${trust_list:0:1200}"
python3 -I - "$principal" "$alice_fp" "$bob_fp" "${trust_list#* }" <<'PY' \
    && pass "2. trust list shows bob current and alice only as revoked" \
    || fail_check "2. trust list does not show bob current and alice as revoked"
import json, sys
principal, alice, bob, text = sys.argv[1:5]
owners = [o for o in json.loads(text).get("owners", []) if o.get("principal") == principal]
# Alice is also a pinned signer, so the registry holds an active entry of
# her own under the same principal id: the list still shows her only as
# revoked, never as a current key.
keys = {k.removeprefix("fp:") for o in owners for k in o.get("current_keys", [])}
revoked = {k.removeprefix("fp:") for o in owners for k in o.get("revoked_keys", [])}
sys.exit(0 if len(owners) == 1 and bob in keys and alice not in keys and alice in revoked else 1)
PY
alice_call="$(as_key alice threads/list '{}')"
case "$alice_call" in
    200\ *) fail_check "2. alice's grants still answer after the revoke: ${alice_call:0:300}" ;;
    *) pass "2. alice's call is refused after the revoke: ${alice_call:0:200}" ;;
esac
expect_prefix "2. bob still reads alice's thread" "200 " "$(as_key bob threads/get "$(json_of thread_id "$thread")")"

for tool in vouched unvouched; do
    got="$(project_tool "$tool")"
    [[ "$got" == refused:* && "$got" == *"\"code\":\"principal_key_revoked\""* ]] \
        && pass "2. after the revoke the $tool tool alice signed is refused: ${got:0:200}" \
        || fail_check "2. the $tool tool after the revoke: ${got:0:600}"
done

# Bob vouches for one tool's exact digest: a third record pinned over the second.
stopped_step "vouching record pinned" pin_record record3 pin
got="$(project_tool vouched)"
[[ "$got" == ok ]] && pass "4. the vouched tool launches again after the vouch" \
    || fail_check "4. the vouched tool after the vouch: ${got:0:600}"
got="$(project_tool unvouched)"
[[ "$got" == refused:* && "$got" == *"\"code\":\"principal_key_revoked\""* ]] \
    && pass "4. the tool not vouched for is still refused: ${got:0:200}" \
    || fail_check "4. the unvouched tool after the vouch: ${got:0:600}"

# 3. Unpin: bob is a key of his own, in his own empty space.
stopped_step "record unpinned" unpin_record "" unpin
trust_list="$(as_key operator trust/list '{}')"
python3 -I - "$principal" "$bob_fp" "${trust_list#* }" <<'PY' \
    && pass "3. no principal in the trust list holds bob after the unpin" \
    || fail_check "3. the trust list still shows bob under the withdrawn record's principal"
import json, sys
principal, bob, text = sys.argv[1:4]
owners = [o for o in json.loads(text).get("owners", []) if o.get("principal") == principal]
keys = {k.removeprefix("fp:") for o in owners for k in o.get("current_keys", [])}
sys.exit(0 if bob not in keys else 1)
PY
thread_ids() { # ANSWER: the thread ids a list answer holds, one per line
    python3 -I -c '
import json, sys
status, _, body = sys.argv[1].partition(" ")
for row in (json.loads(body).get("rows", []) if status == "200" else []):
    print(row.get("thread_id", ""))
' "$1"
}
listed="$(as_key bob threads/list '{}')"
note "bob's list after the unpin: ${listed:0:600}"
[[ "$listed" == 200\ * && -z "$(thread_ids "$listed")" ]] \
    && pass "3. after the unpin bob's list is empty (his own empty space; he launched nothing)" \
    || fail_check "3. bob's list after the unpin holds: $(thread_ids "$listed" | tr '\n' ' ')"
after="$(as_key bob threads/get "$(json_of thread_id "$thread")")"
expect_prefix "3. after the unpin bob is refused alice's thread" "404 " "$after"
# Bob launches one thing of his own: it is his, and only it is in his list.
RYEOS_APP_ROOT="$app_root" RYEOS_CLIENT_KEY="$work/bob.pem" timeout 300 "$ryeos" execute \
    tool:ryeos/core/identity/public_key --no-project --async --no-stream \
    </dev/null >"$work/bob-launch.json" 2>"$work/bob-launch.err" || true
listed="$(as_key bob threads/list '{}')"
mine="$(thread_ids "$listed")"
note "bob's list after his own launch: $(printf '%s' "$mine" | tr '\n' ' ')"
[[ -n "$mine" && "$(printf '%s\n' "$mine" | wc -l)" -eq 1 && "$mine" != "$thread" ]] \
    && pass "3. bob's own launch is the one thread in his list, and it is not alice's" \
    || fail_check "3. bob's list after his own launch: '${mine//$'\n'/ }' (launch: $(head -c 300 "$work/bob-launch.json") $(tail -c 300 "$work/bob-launch.err"))"

if ((failed)); then
    note "IH-25 proof FAILED"
    exit 1
fi
note "IH-25 proof passed"
