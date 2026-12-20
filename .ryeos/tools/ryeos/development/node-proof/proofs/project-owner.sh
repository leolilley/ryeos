#!/usr/bin/env bash
# ryeos:signed:2026-12-20T17:30:22Z:9aaff194491d16ec2653397010b3c294b737f4907daedaaa862bf9e05104f9a7:ed25519.FQ8242n2uAS2upLgT2SExL8ZMCgPjw3ATS2dZqb1PS8BrWGHYaLt8ZJNbRiF6aqWgPkdEogKkp0VXRa3OZDZBA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# A project is owned by an identity, not by the key that registered it. On one
# node a checkout is registered to the operator's identity. Two raw keys are
# admitted under a role `project-owner` whose project entries are at scope
# own: `second`, which the operator's principal record gains by an add_key
# event (pinned with `ryeos trust principal pin` while the node is stopped),
# and `other`, which belongs to another identity. Shown, in order:
#
#   0. a negative control first: with no record pinned, `second` creates no
#      snapshot of the operator's checkout, and its project reads there answer
#      as on a checkout nobody registered;
#   1. the record pinned: `second` pushes the checkout into the node
#      (the snapshot-create tool `ryeos snapshot create` runs, executed
#      without the operator vault) and pulls it back (project/status,
#      revisions/list and the snapshot thread's result), answering as
#      the operator does;
#   2. `other` is refused every step on the operator's checkout and on the
#      snapshot thread, byte-identical to the same call on an unregistered
#      checkout or a thread that does not exist.
#
# Reads NODE_PROOF_1_BIND, NODE_PROOF_1_APP_ROOT, NODE_PROOF_RYEOS and
# NODE_PROOF_LOGS. Writes its transcript to $NODE_PROOF_LOGS/project-owner.txt.

set -euo pipefail
export LC_ALL=C

bind="${NODE_PROOF_1_BIND:?NODE_PROOF_1_BIND is not set}"
app_root="${NODE_PROOF_1_APP_ROOT:?NODE_PROOF_1_APP_ROOT is not set}"
ryeos="${NODE_PROOF_RYEOS:?NODE_PROOF_RYEOS is not set}"
logs="${NODE_PROOF_LOGS:?NODE_PROOF_LOGS is not set}"
[[ -x "$ryeos" ]] || { printf 'no ryeos binary at %s\n' "$ryeos" >&2; exit 2; }
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(git -C "$here" rev-parse --show-toplevel)"
transcript="$logs/project-owner.txt"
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
status_of() { printf '%s' "${1%% *}"; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
# shellcheck source=../lib/member.sh
. "$here/../lib/member.sh"

json_of() { python3 -I -c 'import json,sys; print(json.dumps(dict(zip(sys.argv[1::2], sys.argv[2::2]))))' "$@"; }

note "project owner: a project is pushed and pulled under a second key of its owner and refused for another identity"
note "commit: $(git -C "$repo" rev-parse HEAD); run: ${GITHUB_RUN_ID:-local}/${GITHUB_RUN_ATTEMPT:-1}"
for bin in "${NODE_PROOF_RYEOS_BIN:-$ryeos}" "${NODE_PROOF_RYEOSD_BIN:-$(dirname "$ryeos")/ryeosd}"; do
    [[ -x "$bin" ]] && note "sha256 $(sha256sum -- "$bin" | awk '{print $1}') $(basename "$bin")"
done
note "node: $bind ($app_root)"

make_key second
make_key other

# The operator's principal record with the second key added, written now and
# pinned only after the negative control.
operator_pem="$app_root/.ryeos/node/operator/signing/private_key.pem"
[[ -f "$operator_pem" ]] || { note "FAIL no operator key at $operator_pem"; exit 1; }
python3 -I - "$operator_pem" "$work/second.pem" "$work" >"$work/record.head" 2>"$work/record.err" <<'PY' \
    || { note "FAIL writing the operator's record: $(tail -c 600 "$work/record.err")"; exit 1; }
import base64, hashlib, json, subprocess, sys, tempfile
node_pem, second_pem, work = sys.argv[1:4]
# The node writes its key as PKCS#8 v2 (the public key included), which this
# runner's OpenSSL does not read; the same seed is rewritten as PKCS#8 v1.
text = open(node_pem).read()
der = base64.b64decode("".join(line for line in text.splitlines() if not line.startswith("-----")))
at = der.find(bytes.fromhex("04220420"))
if at < 0:
    sys.exit("the operator key is not an Ed25519 PKCS#8 key")
seed = der[at + 4:at + 36]
v1 = bytes.fromhex("302e020100300506032b657004220420") + seed
operator_pem = f"{work}/operator.pem"
with open(operator_pem, "w") as out:
    out.write("-----BEGIN PRIVATE KEY-----\n" + base64.b64encode(v1).decode() + "\n-----END PRIVATE KEY-----\n")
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
root, added = raw_public(operator_pem), raw_public(second_pem)
root_fp, added_fp = hashlib.sha256(root).hexdigest(), hashlib.sha256(added).hexdigest()
root_public = "ed25519:" + base64.b64encode(root).decode()
added_public = "ed25519:" + base64.b64encode(added).decode()
solo = compact({"key_fingerprint": root_fp, "kind": "key", "schema": "ryeos/principal-inception/v1"})
principal = "pid:v1:" + hashlib.sha256(solo.encode()).hexdigest()
inception = {"schema": "ryeos/principal-record-inception/v1", "principal": principal,
             "subject_public": root_public, "custody": "file"}
inception_hex = digest_hex("ryeos-principal-record-inception-v1", inception)
event = {"schema": "ryeos/principal-event/v2", "principal": principal, "seq": 1,
         "previous": "sha256:" + inception_hex, "kind": "add_key", "subject": "fp:" + added_fp,
         "subject_public": added_public, "custody": "file", "signer": "fp:" + root_fp,
         "signer_public": root_public}
event_hex = digest_hex("ryeos-principal-event-v1", event)
record = {"principal": principal, "root_public": root_public,
          "inception": {"body": inception, "signature": sign(operator_pem, inception_hex)},
          "events": [{"body": event, "signature": sign(operator_pem, event_hex),
                      "subject_signature": sign(second_pem, event_hex)}]}
with open(f"{work}/record.json", "w") as out:
    out.write(compact(record))
print("sha256:" + event_hex)
PY
pin_record() {
    RYEOS_APP_ROOT="$app_root" timeout 120 "$ryeos" trust principal pin --record "$work/record.json" \
        --expect-head "$(cat "$work/record.head")" --app-root "$app_root" --json \
        >"$work/pin.json" 2>"$work/pin.err" </dev/null
}

# The checkout registered to the operator's identity, and one with the same
# shape that nobody registered.
checkout="$work/owned-project"
unregistered="$work/unregistered-project"
for dir in "$checkout" "$unregistered"; do
    mkdir -p "$dir/.ryeos"
    printf 'name: %s\n' "$(basename "$dir")" >"$dir/.ryeos/manifest.yaml"
    printf 'proof content of %s\n' "$(basename "$dir")" >"$dir/README.md"
done
register_checkout() {
    RYEOS_APP_ROOT="$app_root" timeout 120 "$ryeos" project register "$checkout" --app-root "$app_root" \
        </dev/null >"$work/register.out" 2>&1
}
if stopped register_checkout; then
    note "checkout registered to the operator's identity: $(tr -d '\n' <"$work/register.out" | cut -c1-300)"
else
    note "FAIL registering the checkout: $(tail -c 600 "$work/register.out")"
    exit 1
fi

# Both raw keys hold the project entries at scope own (an entry written
# NAME@own), so a key reaches a checkout only when its identity owns it. The
# snapshot tool itself is a node-wide item, held at scope any; what it writes
# is judged by the live-write entry at scope own.
launch="ryeos.execute.tool.core/snapshot-create"
own="ryeos.write.project.live@own,ryeos.read.project.live@own,ryeos.execute.service.project/status@own,ryeos.execute.service.revisions/list@own,ryeos.execute.service.threads/get@own,ryeos.execute.service.threads/list@own,ryeos.execute.service.threads/result@own"
member_role "$launch,$own"
# A claimed token writes its --scopes as direct entries at scope any beside
# the role, so only the node-wide launch is named there; every project entry
# comes from the role, at scope own.
for who in second other; do
    admit_member "$who" "$launch"
    note "$who admitted: $(tr -d '\n' <"$work/$who.claim.json" | cut -c1-300)"
done

# snapshot NAME PATH: NAME pushes PATH into the node. Prints the status word
# and the answer, as as_key does, and leaves the answer in $work/NAME.snap.json.
snapshot() {
    local key_env=() rc=0
    [[ "$1" == operator ]] || key_env=(RYEOS_CLIENT_KEY="$work/$1.pem")
    (cd "$2" && env RYEOS_APP_ROOT="$app_root" "${key_env[@]}" timeout 300 "$ryeos" execute \
        tool:core/snapshot-create --project "$2" --no-operator-vault --no-stream \
        --input "$(json_of project_path "$2" message "project owner proof")" \
        </dev/null >"$work/$1.snap.json" 2>"$work/$1.snap.err") || rc=$?
    {
        printf 'snapshot %s %s rc %s stdout: %s\n' "$1" "$2" "$rc" "$(head -c 2000 "$work/$1.snap.json")"
        printf 'snapshot %s %s stderr: %s\n' "$1" "$2" "$(tail -c 2000 "$work/$1.snap.err")"
    } >>"$transcript"
    if ((rc == 0)); then printf '200 %s' "$(tr -d '\n' <"$work/$1.snap.json")"; else
        printf 'refused %s' "$(tr -d '\n' <"$work/$1.snap.err" | sed -E 's#'"$work"'[^" ]*#<path>#g')"
    fi
}
path_input() { json_of project_path "$1"; }
rev_input() { json_of project_path "$1" item_ref "tool:project-owner/none"; }
thread_input() { json_of thread_id "$1"; }
# reads NAME PATH: NAME's project reads on PATH, one line each.
reads() {
    printf 'status %s\n' "$(as_key "$1" project/status "$(path_input "$2")")"
    printf 'revisions %s\n' "$(as_key "$1" revisions/list "$(rev_input "$2")")"
}

# 0. Negative control: no record pinned.
neg_snap="$(snapshot second "$checkout")"
case "$neg_snap" in
    200\ *) fail_check "0. no pin: second created a snapshot of the operator's checkout: ${neg_snap:0:300}" ;;
    *) pass "0. no pin: second creates no snapshot of the operator's checkout: ${neg_snap:0:200}" ;;
esac
expect_same "0. no pin: second's refusal on the operator's checkout answers as on an unregistered one" \
    "$(sed "s#$checkout#<checkout>#g" <<<"$neg_snap")" \
    "$(sed "s#$unregistered#<checkout>#g" <<<"$(snapshot second "$unregistered")")"
expect_same "0. no pin: second's reads of the operator's checkout answer as on an unregistered one" \
    "$(reads second "$checkout")" "$(reads second "$unregistered")"

# The operator's own answers, the positive control for step 1.
op_snap="$(snapshot operator "$checkout")"
expect_prefix "the operator pushes its own checkout" "200 " "$op_snap"
operator_reads="$(reads operator "$checkout")"
note "operator's reads: ${operator_reads:0:600}"

# 1. The record pinned: the second key acts for the operator's identity.
if stopped pin_record; then
    note "operator record with the second key pinned: $(tr -d '\n' <"$work/pin.json" | cut -c1-300)"
else
    note "FAIL pinning the operator's record with the second key: $(tail -c 600 "$work/pin.err")"
    exit 1
fi
# A change in the checkout, so second's push writes a new snapshot rather
# than answering that the head already holds the tree.
printf 'pushed by the second key\n' >"$checkout/second.txt"
snap="$(snapshot second "$checkout")"
expect_prefix "1. second pushes the operator's checkout (snapshot create)" "200 " "$snap"
snapshot_hash="$(python3 -I - "$work/second.snap.json" <<'PY'
import json, sys
try:
    result = json.load(open(sys.argv[1])).get("result", {})
    print(result.get("snapshot_hash", "") if result.get("created") else "")
except Exception:
    print("")
PY
)"
[[ -n "$snapshot_hash" ]] \
    && pass "1. second's push created snapshot $snapshot_hash" \
    || fail_check "1. second's push created no snapshot: ${snap:0:600}"
# A waited launch answers with the result only, and second's list holds the
# operator's threads too (second acts for that identity): the snapshot thread
# is the snapshot-create thread whose result names the snapshot second pushed.
second_list="$(as_key second threads/list '{}')"
thread=""
second_result=""
for candidate in $(python3 -I - "${second_list#* }" <<'PY'
import json, sys
try:
    rows = json.loads(sys.argv[1]).get("rows", [])
    for row in rows:
        if row.get("item_ref") == "tool:core/snapshot-create":
            print(row["thread_id"])
except Exception:
    pass
PY
); do
    answer="$(as_key second threads/result "$(thread_input "$candidate")")"
    if [[ -n "$snapshot_hash" && "$answer" == "200 "* && "$answer" == *"\"snapshot_hash\":\"$snapshot_hash\""* ]]; then
        thread="$candidate"
        second_result="$answer"
        break
    fi
done
note "second's snapshot thread: ${thread:-none}"
second_reads="$(reads second "$checkout")"
[[ "$(cut -d' ' -f1,2 <<<"$second_reads")" == "$(cut -d' ' -f1,2 <<<"$operator_reads")" \
    && "$second_reads" != *" 403 "* && "$second_reads" != *" 404 "* ]] \
    && pass "1. second pulls the checkout's status and revisions as the operator does: ${second_reads:0:300}" \
    || fail_check "1. second's reads '${second_reads:0:400}' differ from the operator's '${operator_reads:0:400}'"
if [[ -n "$thread" ]]; then
    pass "1. second pulls its snapshot thread's result, which names the pushed snapshot: ${second_result:0:300}"
else
    fail_check "1. no snapshot-create thread in second's list answers second's snapshot: ${second_list:0:600}"
fi

# 2. Another identity, on every step.
other_snap="$(snapshot other "$checkout")"
case "$other_snap" in
    200\ *) fail_check "2. other created a snapshot of the operator's checkout: ${other_snap:0:300}" ;;
    *) pass "2. other creates no snapshot of the operator's checkout: ${other_snap:0:200}" ;;
esac
expect_same "2. other's snapshot refusal answers as on an unregistered checkout" \
    "$(sed "s#$checkout#<checkout>#g" <<<"$other_snap")" \
    "$(sed "s#$unregistered#<checkout>#g" <<<"$(snapshot other "$unregistered")")"
other_reads="$(reads other "$checkout")"
[[ "$other_reads" != *"status 200"* && "$other_reads" != *"revisions 200"* ]] \
    && pass "2. other is refused the checkout's status and revisions: ${other_reads:0:300}" \
    || fail_check "2. other reads the operator's checkout: ${other_reads:0:400}"
expect_same "2. other's reads of the operator's checkout answer as on an unregistered one" \
    "$other_reads" "$(reads other "$unregistered")"
absent_thread="T-$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')"
if [[ -n "$thread" ]]; then
    on_thread="$(as_key other threads/result "$(thread_input "$thread")")"
    on_absent="$(as_key other threads/result "$(thread_input "$absent_thread")")"
    case "$on_thread" in
        200\ *) fail_check "2. other reads second's snapshot thread result: ${on_thread:0:300}" ;;
        *) pass "2. other is refused second's snapshot thread result: ${on_thread:0:200}" ;;
    esac
    expect_same "2. other on the snapshot thread answers as on a thread that does not exist" \
        "$(sed "s#$thread#<thread>#g" <<<"$on_thread")" "$(sed "s#$absent_thread#<thread>#g" <<<"$on_absent")"
fi

if ((failed)); then
    note "project owner proof FAILED"
    exit 1
fi
note "project owner proof passed"
