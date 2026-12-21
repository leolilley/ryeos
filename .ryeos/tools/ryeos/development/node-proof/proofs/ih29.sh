#!/usr/bin/env bash
# ryeos:signed:2026-12-21T18:08:14Z:8b1860792626e539e98401822fcf13a250e7438195135de2f3beccb55fb3f374:ed25519.1P1vmTVFclgyqDOmHxRGXDv6QdJHHVEcUiHRUGNeMhqwL1tBBkxjN5gMyMcFb1w+0wRF8sB96X9Yoomhh5BnBQ==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# A person's state is the same from every key of the identity (IH-29, runner
# proof). A person's pinned record names two keys, `alice` (the root) and
# `bob` (added by an add_key event both keys sign); `carol` is another person
# with no record. All three are admitted by token under the node role `member`,
# whose reads of a checkout are at scope own: a key reaches a checkout only
# when its identity owns it. Alice's checkout is registered to her identity.
# Shown:
#
#   0. before the record is pinned, bob is refused alice's checkout, and the
#      answer is byte-identical to the answer for a path that does not exist
#      (negative control);
#   1. with the record pinned, bob's `project/status` on alice's checkout
#      answers as alice's does, and `project/owner` names the same owner from
#      either key; carol is refused, byte-identical to a nonexistent path;
#   2. after `ryeos trust principal unpin`, bob is refused alice's checkout
#      again at his next call, with nothing copied or merged.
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

note "IH-29 proof: a person's state is the same from every key of the identity"
note "commit: $(git -C "$repo" rev-parse HEAD); run: ${GITHUB_RUN_ID:-local}/${GITHUB_RUN_ATTEMPT:-1}"
note "node: $bind ($app_root)"

make_key alice
make_key bob
make_key carol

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
base = {"principal": principal, "root_public": alice_public,
        "inception": {"body": inception, "signature": sign(alice_pem, inception_hex)}}
with open(f"{work}/record1.json", "w") as out:
    out.write(compact({**base, "events": [add_event]}))
with open(f"{work}/record1.head", "w") as out:
    out.write("sha256:" + add_hex)
with open(f"{work}/principal", "w") as out:
    out.write(principal)
PY
principal="$(cat "$work/principal")"
note "principal $principal"

pin_record() { # NAME
    RYEOS_APP_ROOT="$app_root" timeout 120 "$ryeos" trust principal pin --record "$work/$1.json" \
        --expect-head "$(cat "$work/$1.head")" --app-root "$app_root" --json \
        >"$work/pin.json" 2>"$work/pin.err" </dev/null
}
unpin_record() {
    RYEOS_APP_ROOT="$app_root" timeout 120 "$ryeos" trust principal unpin "$principal" --reason "ih29 proof" --app-root "$app_root" --json \
        >"$work/unpin.json" 2>"$work/unpin.err" </dev/null
}
register_alice_project() {
    RYEOS_APP_ROOT="$app_root" timeout 120 "$ryeos" project register "$work/alice-project" \
        --name ih29-project --owner "$principal" --app-root "$app_root" --json \
        >"$work/pin.json" 2>"$work/pin.err" </dev/null
}
stopped_step() { # LABEL FUNCTION
    if stopped "${@:2}"; then
        note "$1: $(tr -d '\n' <"$work/pin.json" | cut -c1-300)"
    else
        note "FAIL $1: $(tail -c 600 "$work/pin.err")"
        exit 1
    fi
}

# The role: reads of a checkout at scope own. project/owner declares no owner
# of its own, so it is at scope any.
member_role "ryeos.execute.service.project/owner,ryeos.execute.service.project/status@own"
node_wide="ryeos.execute.service.project/owner"
admit_member alice "$node_wide"
admit_member bob "$node_wide"
admit_member carol "$node_wide"

mkdir -p "$work/alice-project/.ryeos"
printf 'name: ih29-project\n' >"$work/alice-project/.ryeos/manifest.yaml"
missing="$work/no-such-checkout"
path_input() { json_of project_path "$1"; }
body_of() { printf '%s' "${1#* }"; }

stopped_step "alice's checkout registered to her identity" register_alice_project

# 0. Negative control: bob is not yet joined to alice.
own="$(as_key alice project/status "$(path_input "$work/alice-project")")"
expect_prefix "0. alice on her own checkout answers" "200 " "$own"
neg="$(as_key bob project/status "$(path_input "$work/alice-project")")"
absent="$(as_key bob project/status "$(path_input "$missing")")"
expect_prefix "0. no record: bob on alice's checkout is refused" "404 " "$neg"
expect_same "0. no record: bob's refusal equals his answer for a nonexistent path" "$neg" "$absent"

# 1. The record pinned: bob is alice's second key.
stopped_step "two-key record pinned" pin_record record1
via_bob="$(as_key bob project/status "$(path_input "$work/alice-project")")"
expect_prefix "1. bob on alice's checkout answers" "200 " "$via_bob"
expect_same "1. the status is the same from either key" "$(body_of "$own")" "$(body_of "$via_bob")"
owner_alice="$(as_key alice project/owner "$(path_input "$work/alice-project")")"
owner_bob="$(as_key bob project/owner "$(path_input "$work/alice-project")")"
expect_prefix "1. alice's owner lookup answers" "200 " "$owner_alice"
expect_same "1. the owner is the same from either key" "$(body_of "$owner_alice")" "$(body_of "$owner_bob")"
carol_status="$(as_key carol project/status "$(path_input "$work/alice-project")")"
carol_absent="$(as_key carol project/status "$(path_input "$missing")")"
expect_prefix "1. carol (another person) is refused" "404 " "$carol_status"
expect_same "1. carol's refusal equals her answer for a nonexistent path" "$carol_status" "$carol_absent"

# 2. Unpin: the owner change applies at bob's next call.
stopped_step "record unpinned" unpin_record
after="$(as_key bob project/status "$(path_input "$work/alice-project")")"
after_absent="$(as_key bob project/status "$(path_input "$missing")")"
expect_prefix "2. after the unpin bob is refused alice's checkout" "404 " "$after"
expect_same "2. bob's refusal equals his answer for a nonexistent path" "$after" "$after_absent"
back="$(as_key alice project/status "$(path_input "$work/alice-project")")"
expect_prefix "2. alice still answers on her checkout" "200 " "$back"

if ((failed)); then
    note "IH-29 proof FAILED"
    exit 1
fi
note "IH-29 proof passed"
