#!/usr/bin/env bash
# ryeos:signed:2026-12-18T16:24:19Z:da3655db9c426e1d4cb7d34e61788f2e96028ca4340073d5fbc346068802a714:ed25519.Kn0V+ewCrXtvqNCh4iw3DhgtHAusJ6AlZSdhf30rkUNHGpnZSxM3KSNamVSsaebeUhSB+Hk/dkp8sg0KpjbUCA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# Threads are owned by an identity, not by the key that created them. On one
# node, the operator's identity gains a second key: the operator's principal
# record (its inception and one add_key event, signed by the operator's key
# and the added key) is pinned with `ryeos trust principal pin` while the node
# is stopped. A third key, `other`, belongs to another identity. Both added
# keys are granted the thread reads with `authorize-client`, and the second
# key may also launch the proof's tool.
#
#   operator's key launches  the second key reads the thread and its result
#                            (200) and finds it in its list; `other` is
#                            refused NotFound, byte-identical to a thread id
#                            that does not exist, and its list leaves it out;
#   second key launches      the operator's key reads the thread and its
#                            result; `other` is refused the same way.
#
# Reads NODE_PROOF_1_BIND, NODE_PROOF_1_APP_ROOT, NODE_PROOF_RYEOS and
# NODE_PROOF_LOGS. Writes its transcript to $NODE_PROOF_LOGS/owner-identity.txt.

set -euo pipefail
export LC_ALL=C

bind="${NODE_PROOF_1_BIND:?NODE_PROOF_1_BIND is not set}"
app_root="${NODE_PROOF_1_APP_ROOT:?NODE_PROOF_1_APP_ROOT is not set}"
ryeos="${NODE_PROOF_RYEOS:?NODE_PROOF_RYEOS is not set}"
logs="${NODE_PROOF_LOGS:?NODE_PROOF_LOGS is not set}"
[[ -x "$ryeos" ]] || { printf 'no ryeos binary at %s\n' "$ryeos" >&2; exit 2; }
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(git -C "$here" rev-parse --show-toplevel)"
transcript="$logs/owner-identity.txt"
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

note "owner identity: a thread is read under a second key of its identity and refused for another identity"
note "commit: $(git -C "$repo" rev-parse HEAD); run: ${GITHUB_RUN_ID:-local}/${GITHUB_RUN_ATTEMPT:-1}"
for bin in "${NODE_PROOF_RYEOS_BIN:-$ryeos}" "${NODE_PROOF_RYEOSD_BIN:-$(dirname "$ryeos")/ryeosd}"; do
    [[ -x "$bin" ]] && note "sha256 $(sha256sum -- "$bin" | awk '{print $1}') $(basename "$bin")"
done
note "node: $bind ($app_root)"

make_key second
make_key other

# The operator's principal record with the second key added, pinned.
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
if stopped pin_record; then
    note "operator record with the second key pinned: $(tr -d '\n' <"$work/pin.json" | cut -c1-300)"
else
    note "FAIL pinning the operator's record with the second key: $(tail -c 600 "$work/pin.err")"
    exit 1
fi

launch_scope="ryeos.execute.tool.ryeos/core/identity/public_key"
read_scopes="ryeos.execute.service.threads/get,ryeos.execute.service.threads/list,ryeos.execute.service.threads/result"
grant() { # NAME SCOPES_CSV
    RYEOS_APP_ROOT="$app_root" timeout 120 "$ryeos" authorize-client --custody file --public-key "$(public_key_b64 "$1")" \
        --scopes "$2" --label "owner-identity-$1" </dev/null >"$work/$1.grant.json" 2>"$work/$1.grant.err" \
        || { note "FAIL grant for $1: $(tail -c 400 "$work/$1.grant.err")"; exit 1; }
    note "$1 granted: $(tr -d '\n' <"$work/$1.grant.json" | cut -c1-300)"
}
grant second "$launch_scope,$read_scopes"
grant other "$read_scopes"

# whoami NAME: the identity the node resolves for NAME's key, as the key's
# own grants answer name it (for the transcript only).
whoami() { as_key "$1" identity/grants/list '{}' | cut -c1-300; }
for who in operator second other; do note "$who: $(whoami "$who")"; done

thread_of() {
    # Launch asynchronously as NAME: the accepted answer names the thread.
    # Then wait until NAME's own read of it is terminal, so its result exists.
    local key_env=()
    [[ "$1" == operator ]] || key_env=(RYEOS_CLIENT_KEY="$work/$1.pem")
    env RYEOS_APP_ROOT="$app_root" "${key_env[@]}" timeout 300 "$ryeos" execute \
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

absent_thread="T-$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')"
# check LAUNCHER READER: READER (the launcher's identity, another key) reads
# LAUNCHER's thread; `other` is refused as on a thread that does not exist.
check() {
    local launcher="$1" reader="$2" thread
    thread="$(thread_of "$launcher")"
    note "$launcher's thread: $thread"
    [[ -n "$thread" ]] || { fail_check "$launcher's launch gave no thread id"; return; }
    for service in threads/get threads/result; do
        expect_prefix "$service: $launcher reads its own thread" "200 " \
            "$(as_key "$launcher" "$service" "$(json_of thread_id "$thread")")"
        expect_prefix "$service: $reader (same identity, another key) reads $launcher's thread" "200 " \
            "$(as_key "$reader" "$service" "$(json_of thread_id "$thread")")"
        other="$(as_key other "$service" "$(json_of thread_id "$thread")")"
        absent="$(as_key other "$service" "$(json_of thread_id "$absent_thread")")"
        expect_prefix "$service: other (another identity) on $launcher's thread is not found" "404 " "$other"
        expect_same "$service: other on $launcher's thread answers as on a thread that does not exist" "$other" "$absent"
    done
    listed="$(as_key "$reader" threads/list '{}')"
    [[ "$listed" == 200\ * && "$listed" == *"$thread"* ]] \
        && pass "threads/list: $launcher's thread is in $reader's list" \
        || fail_check "threads/list: $reader's list: '${listed:0:300}'"
    listed="$(as_key other threads/list '{}')"
    [[ "$listed" == 200\ * && "$listed" != *"$thread"* ]] \
        && pass "threads/list: $launcher's thread is not in other's list" \
        || fail_check "threads/list: other's list: '${listed:0:300}'"
}
check operator second
check second operator

if ((failed)); then
    note "owner identity proof FAILED"
    exit 1
fi
note "owner identity proof passed"
