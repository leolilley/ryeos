#!/usr/bin/env bash
# ryeos:signed:2026-12-24T07:49:26Z:36d16904a850400234ef88631d3b398528efe2fd55151bdbb9353af620b5ce4e:ed25519.l/oeXpmYMb9VUNoz87kzt6fb9YrXHlG1kHfUz6qDr83yNUrgPmcudcrRFvCqnMGQe8Pd2Uuh7cl7IFjELCE+DQ==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# A publication is signed by the identity that owns what it covers, and no
# grant replaces that signature. One node, two members at scope own, A and
# B. Each launches one run, so each owns one recorded run. The records are
# built and signed here, with each member's own key: this script stands in
# for the members' devices, and no step asks the node to sign a record. The
# node only stores and verifies.
#
#   1. A publishes a record for A's run, signed by A's key: stored.
#   2. B names A's run in a record B signed: refused as a run that does not
#      exist (byte-identical to the answer for an absent run), because B's
#      scope reaches only B's runs.
#   3. A, whose scope reaches A's run, submits a record for it signed by B's
#      key: refused publication_signer_not_owner. No grant substitutes for the
#      owner's signature.
#   4. B publishes a record for B's own run, signed by B: stored (so claims 2
#      and 3 are refusals of ownership, not of B's key or role).
#   5. B retiring A's publication is refused as a publication that does not
#      exist; A retires it, naming itself; the same record put back is refused
#      (409 publication_exists: a retired id is never reused), a read of it
#      answers 410 publication_retired, and retiring it again changes nothing.
#   6. The same two refusals on a frozen bundle export, through the shipped
#      `ryeos publish` for the owner's own record.
#
# The record names the head digest the run was read at. The run's head is not
# checked until the run-root freeze exists, so the digest here is the run's
# own id hashed; the owner check is the whole gate for a run root.
#
# Nothing in this script runs `ryeos init`: the node was brought up by the
# workflow, whose binaries are installed root-owned in a directory of their
# own, and every call here goes through the CLI or the node's services.
#
# Reads NODE_PROOF_1_BIND, NODE_PROOF_1_APP_ROOT, NODE_PROOF_RYEOS and
# NODE_PROOF_LOGS. Writes its transcript to $NODE_PROOF_LOGS/publication-owner.txt.

set -euo pipefail
export LC_ALL=C

bind="${NODE_PROOF_1_BIND:?NODE_PROOF_1_BIND is not set}"
app_root="${NODE_PROOF_1_APP_ROOT:?NODE_PROOF_1_APP_ROOT is not set}"
ryeos="${NODE_PROOF_RYEOS:?NODE_PROOF_RYEOS is not set}"
logs="${NODE_PROOF_LOGS:?NODE_PROOF_LOGS is not set}"
[[ -x "$ryeos" ]] || { printf 'no ryeos binary at %s\n' "$ryeos" >&2; exit 2; }
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(git -C "$here" rev-parse --show-toplevel)"
transcript="$logs/publication-owner.txt"
: >"$transcript"

note() { printf '%s\n' "$*" | tee -a "$transcript"; }
failed=0
pass() { note "PASS $*"; }
fail_check() { note "FAIL $*"; failed=1; }
expect_status() { # label want-status got-line
    local status="${3%% *}"
    [[ "$status" == "$2" ]] && pass "$1: ${3:0:200}" || fail_check "$1: got '${3:0:400}', want status $2"
}
expect_contains() { # label want-text got-line
    [[ "$3" == *"$2"* ]] && pass "$1: ${3:0:200}" || fail_check "$1: got '${3:0:400}', want text '$2'"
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
field_of() { # NAME LINE: a field of the JSON body of an as_key line, or empty
    python3 -I -c 'import json,sys; s,_,b=sys.argv[2].partition(" "); 
try: print(json.loads(b).get(sys.argv[1], ""))
except Exception: print("")' "$1" "$2"
}

note "publication owner: a publication is signed by the identity that owns what it covers"
note "commit: $(git -C "$repo" rev-parse HEAD); run: ${GITHUB_RUN_ID:-local}/${GITHUB_RUN_ATTEMPT:-1}"
for bin in "${NODE_PROOF_RYEOS_BIN:-$ryeos}" "${NODE_PROOF_RYEOSD_BIN:-$(dirname "$ryeos")/ryeosd}"; do
    [[ -x "$bin" ]] && note "sha256 $(sha256sum -- "$bin" | awk '{print $1}') $(basename "$bin")"
done
note "node: $bind ($app_root)"

make_key a
make_key b
# A publication is verified under the owner's own key, which must be an
# active signer of the node: each member's key is pinned as a signer on the
# stopped node, from a trust file naming only that key. This comes before the
# role file is written: a restart refuses a role file the node did not log.
for who in a b; do
    python3 -I - "$(public_key_b64 "$who")" "$who" "$work/$who.trust.toml" <<'PY'
import base64, hashlib, sys
public, who, path = sys.argv[1:4]
open(path, "w").write(
    'public_key = "ed25519:%s"\nfingerprint = "%s"\nowner = "proof member %s"\n'
    % (public, hashlib.sha256(base64.b64decode(public)).hexdigest(), who))
PY
done
pin_members() {
    local who
    for who in a b; do
        RYEOS_APP_ROOT="$app_root" timeout 120 "$ryeos" trust pin --from "$work/$who.trust.toml" --role publisher \
            --app-root "$app_root" --json </dev/null >"$work/$who.pin.json" 2>"$work/$who.pin.err" || return 1
    done
}
if stopped pin_members; then
    note "members pinned as signers: $(tr -d '\n' <"$work/a.pin.json" | cut -c1-200)"
else
    note "FAIL pinning the members' keys: $(tail -c 400 "$work/a.pin.err" "$work/b.pin.err" 2>/dev/null)"
    exit 1
fi

# The role: what a member may call, at scope own. The launch is one tool that
# reads nothing, so no host limits are asked for on this local node.
export MEMBER_ROLE_NO_HOST_LIMITS=1
launch_tool="ryeos.execute.tool.ryeos/core/identity/public_key@own"
scopes="ryeos.execute.service.publication/publish@own,ryeos.execute.service.publication/retire@own,ryeos.execute.service.publication/freeze@own,ryeos.execute.service.threads/get@own,$launch_tool"
member_role "$scopes"
note "role member installed: $scopes"
# The token carries no scope of its own: a name there would be a direct entry
# at scope any beside the role, which would reach the other member's things.
admit_member a "ryeos.execute.service.publication/list"
admit_member b "ryeos.execute.service.publication/list"

# The node's fingerprint, read from its public identity as the record names it.
node_fp="$(python3 -I - "$app_root" "$work" <<'PY'
import base64, hashlib, subprocess, sys
app_root, work = sys.argv[1:3]
path = app_root + "/.ryeos/node/identity/private_key.pem"
try:
    text = open(path).read()
except PermissionError:
    text = subprocess.run(["sudo", "-n", "cat", path], capture_output=True, check=True).stdout.decode()
der = base64.b64decode("".join(line for line in text.splitlines() if not line.startswith("-----")))
at = der.find(bytes.fromhex("04220420"))
if at < 0:
    sys.exit("the node key is not an Ed25519 PKCS#8 key")
v1 = bytes.fromhex("302e020100300506032b657004220420") + der[at + 4:at + 36]
pem = work + "/node-v1.pem"
open(pem, "w").write("-----BEGIN PRIVATE KEY-----\n" + base64.b64encode(v1).decode() + "\n-----END PRIVATE KEY-----\n")
public = subprocess.run(["openssl", "pkey", "-in", pem, "-pubout", "-outform", "DER"], capture_output=True, check=True).stdout[-32:]
print(hashlib.sha256(public).hexdigest())
PY
)"
rm -f "$work/node-v1.pem"
[[ "$node_fp" =~ ^[0-9a-f]{64}$ ]] || { note "FAIL the node fingerprint could not be read: '$node_fp'"; exit 1; }
note "node: fp:$node_fp"

# sign_params KEY ROOT_JSON BUNDLE VERSION: the parameters of
# publication/publish for a record that covers ROOT_JSON, signed with
# $work/KEY.pem. The signature is over the canonical record body, with the
# publication domain; the node never sees the private key.
not_after="$(date -u -d '+2 days' +%Y-%m-%dT%H:%M:%SZ)"
sign_params() {
    python3 -I - "$work/$1.pem" "$2" "$3" "$4" "$node_fp" "$not_after" "$work" "${5:-1048576}" <<'PY'
import base64, datetime, hashlib, json, os, subprocess, sys, tempfile
pem, root, bundle, version, node_fp, not_after, work, max_bytes = sys.argv[1:9]
statement = ("published by the owner of this content; retiring it stops this node serving it; copies already "
             "taken are not recalled and remain verifiable against the owner's signature")
record = {
    "schema": "ryeos.publication/v1",
    "id": os.urandom(16).hex(),
    "nonce": os.urandom(16).hex(),
    "node_fingerprint": node_fp,
    "root": json.loads(root),
    "bundle_name": bundle,
    "version": version,
    "not_after": not_after,
    "created_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "limits": {"max_bytes_per_read": int(max_bytes)},
    "statement": statement,
}
body = json.dumps(record, sort_keys=True, separators=(",", ":"))
text = "ryeos-publication-v1\n" + hashlib.sha256(body.encode()).hexdigest()
public = subprocess.run(["openssl", "pkey", "-in", pem, "-pubout", "-outform", "DER"], capture_output=True, check=True).stdout[-32:]
with tempfile.NamedTemporaryFile(dir=work) as message:
    message.write(text.encode())
    message.flush()
    signature = subprocess.run(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", pem, "-in", message.name],
                               capture_output=True, check=True).stdout
print(json.dumps({"record": record, "signature": base64.b64encode(signature).decode(),
                  "signer": "fp:" + hashlib.sha256(public).hexdigest()}, sort_keys=True, separators=(",", ":")))
PY
}
run_root() { python3 -I -c 'import hashlib,json,sys; print(json.dumps({"kind":"recorded_run","chain_root_id":sys.argv[1],"head_digest":hashlib.sha256(sys.argv[1].encode()).hexdigest()}))' "$1"; }
id_of() { python3 -I -c 'import json,sys; print(json.loads(sys.argv[1])["record"]["id"])' "$1"; }

# thread_of NAME: launch the tool as NAME's key, wait until it is terminal and
# print the thread (the run's chain root id).
thread_of() {
    env RYEOS_APP_ROOT="$app_root" RYEOS_CLIENT_KEY="$work/$1.pem" timeout 300 "$ryeos" execute \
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
        status="$(python3 -I -c 'import json,sys; s,_,b=sys.argv[1].partition(" "); d=json.loads(b) if s=="200" else {}; t=d.get("thread", d); print(t.get("status",""))' "$(as_key "$1" threads/get "$(json_of thread_id "$thread")")")"
        case "$status" in completed|failed|killed|cancelled|canceled) break ;; esac
        sleep 2
    done
    printf 'launch %s thread %s status %s\n' "$1" "$thread" "${status:-unknown}" >>"$transcript"
    printf '%s' "$thread"
}

run_a="$(thread_of a)"
run_b="$(thread_of b)"
[[ -n "$run_a" && -n "$run_b" ]] || { note "FAIL a run did not launch (a '$run_a', b '$run_b')"; exit 1; }
note "A's run: $run_a; B's run: $run_b"
absent_run="T-$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')"

# 1. The owner's record, signed by the owner.
params_a="$(sign_params a "$(run_root "$run_a")" run-a 1.0.0)"
id_a="$(id_of "$params_a")"
got="$(as_key a publication/publish "$params_a")"
expect_status "1. A publishes a record for A's run signed by A" 200 "$got"
expect_contains "1. the answer names the record's id" "$id_a" "$got"

# 2. B names A's run in a record B signed.
params_b_for_a="$(sign_params b "$(run_root "$run_a")" run-a 1.0.0)"
params_b_for_absent="$(sign_params b "$(run_root "$absent_run")" run-a 1.0.0)"
got_a="$(as_key b publication/publish "$params_b_for_a")"
got_absent="$(as_key b publication/publish "$params_b_for_absent")"
expect_status "2. B naming A's run" 404 "$got_a"
expect_same "2. B's answer for A's run is the answer for a run that does not exist" "$got_a" "$got_absent"

# 3. A's own scope reaches A's run, but the record is signed by B.
got="$(as_key a publication/publish "$params_b_for_a")"
expect_contains "3. a record for A's run signed by B, submitted by A" publication_signer_not_owner "$got"

# 4. The positive control: B's own run, B's own signature.
params_b="$(sign_params b "$(run_root "$run_b")" run-b 1.0.0)"
id_b="$(id_of "$params_b")"
got="$(as_key b publication/publish "$params_b")"
expect_status "4. B publishes a record for B's run signed by B" 200 "$got"

# 5. Retiring: the owner only.
got_b_retire="$(as_key b publication/retire "$(json_of id "$id_a")")"
got_absent_retire="$(as_key b publication/retire "$(json_of id "$(openssl rand -hex 16)")")"
expect_status "5. B retiring A's publication" 404 "$got_b_retire"
expect_same "5. B's answer is the answer for a publication that does not exist" "$got_b_retire" "$got_absent_retire"
got="$(as_key a publication/retire "$(json_of id "$id_a")")"
expect_status "5. A retires its publication" 200 "$got"
expect_contains "5. the tombstone names A's identity" retired_by "$got"
got="$(as_key a publication/publish "$params_a")"
expect_status "5. the same record put back is refused" 409 "$got"
expect_contains "5. the refusal is that the id is taken, not stored again" publication_exists "$got"
# A read by a stranger of the retired publication answers that it is retired.
read_out="$(curl -sS --max-time 30 -w '\n%{http_code}' "http://$bind/published/$id_a" || true)"
read_status="${read_out##*$'\n'}"
read_body="${read_out%$'\n'*}"
[[ "$read_status" == 410 && "$read_body" == *publication_retired* ]] \
    && pass "5. a read of the retired publication answers 410 publication_retired: ${read_body:0:160}" \
    || fail_check "5. a read of the retired publication answered $read_status: ${read_body:0:300}"
got="$(as_key a publication/retire "$(json_of id "$id_a")")"
expect_contains "5. retiring it again changes nothing" '"newly_retired":false' "$got"
got="$(as_key b publication/publish "$params_b")"
[[ "$got" != *publication_retired* ]] \
    && pass "5. B's own publication is not retired by A's retirement: ${got:0:200}" \
    || fail_check "5. B's own publication reads as retired: ${got:0:400}"

# 6. The same two refusals on a frozen bundle export.
bundle=core
frozen="$(as_key a publication/freeze "$(json_of bundle_name "$bundle")")"
if [[ "$frozen" == 200\ * ]]; then
    manifest="$(field_of manifest_hash "$frozen")"
    version="$(field_of bundle_version "$frozen")"
    root="$(python3 -I -c 'import json,sys; print(json.dumps({"kind":"bundle_export","manifest_hash":sys.argv[1]}))' "$manifest")"
    # The read bound the shipped command writes: the larger of the largest
    # file and the manifest, within the record's limits.
    bound="$(python3 -I -c 'import json,sys; d=json.loads(sys.argv[1].partition(" ")[2]); print(min(max(max(d["largest_file_bytes"], d["manifest_bytes"]), 4096), 33554432))' "$frozen")"
    params="$(sign_params b "$root" "$bundle" "$version" "$bound")"
    got="$(as_key b publication/publish "$params")"
    expect_status "6. B naming A's frozen export" 404 "$got"
    got="$(as_key a publication/publish "$params")"
    expect_contains "6. a record for A's export signed by B, submitted by A" publication_signer_not_owner "$got"
    rc=0
    RYEOS_APP_ROOT="$app_root" RYEOS_CLIENT_KEY="$work/a.pem" timeout 300 "$ryeos" publish "$bundle" \
        --not-after "$not_after" >"$work/publish.out" 2>"$work/publish.err" </dev/null || rc=$?
    if ((rc == 0)); then
        pass "6. A publishes the export with the shipped command, signing with A's key: $(head -c 200 "$work/publish.out" | tr -d '\n')"
    else
        fail_check "6. ryeos publish as A exited $rc: $(tail -c 400 "$work/publish.err")"
    fi
else
    fail_check "6. A could not freeze $bundle: ${frozen:0:400}"
fi

((failed == 0)) || { note "publication owner: FAILED"; exit 1; }
note "publication owner: every claim held"
