#!/usr/bin/env bash
# ryeos:signed:2026-12-18T16:24:19Z:d56735305fe48a110dc0db1b03b5ee827904f550fd48bec8d24957f48f468ef8:ed25519.nrJkoQXrAssMWSRrQzab/F7j6nxU4ydYy0RFVlUvhp7uK37u131bWCclC8QoIOwa8f7ZD+dJkm3unbkfOyJCBQ==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# Grant files in the current format on a real node:
#   1. every grant file the node holds (the operator's, written at init, and a
#      key authorized here with `authorize-client`) is schema 4 with an
#      `[issued]` table, and `ryeos node doctor` loads each (no stale or
#      invalid grant);
#   2. a key whose grant holds `ryeos.execute.service.trust/list` at scope
#      `any` is admitted for service trust/list and refused for node/locality,
#      which that capability does not cover;
#   3. the same grant rewritten on the stopped node with that capability at
#      scope `own` (and signed again with the node key, as the node's writers
#      sign) still loads, and the key is refused for trust/list: only direct
#      capabilities of scope `any` reach the gate.
#
# Reads NODE_PROOF_1_BIND, NODE_PROOF_1_APP_ROOT, NODE_PROOF_RYEOS and
# NODE_PROOF_LOGS. Writes its transcript to $NODE_PROOF_LOGS/grant-fields.txt.

set -euo pipefail
export LC_ALL=C

bind="${NODE_PROOF_1_BIND:?NODE_PROOF_1_BIND is not set}"
app_root="${NODE_PROOF_1_APP_ROOT:?NODE_PROOF_1_APP_ROOT is not set}"
ryeos="${NODE_PROOF_RYEOS:?NODE_PROOF_RYEOS is not set}"
logs="${NODE_PROOF_LOGS:?NODE_PROOF_LOGS is not set}"
[[ -x "$ryeos" ]] || { printf 'no ryeos binary at %s\n' "$ryeos" >&2; exit 2; }
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(git -C "$here" rev-parse --show-toplevel)"
transcript="$logs/grant-fields.txt"
: >"$transcript"

note() { printf '%s\n' "$*" | tee -a "$transcript"; }
failed=0

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
# shellcheck source=../lib/member.sh
. "$here/../lib/member.sh"

covered="trust/list"
uncovered="node/locality"
capability="ryeos.execute.service.$covered"
auth_dir="$app_root/.ryeos/node/auth/authorized_keys"
node_pem="$app_root/.ryeos/node/identity/private_key.pem"

note "grant fields: current-format grant files on a real node"
note "commit: $(git -C "$repo" rev-parse HEAD); run: ${GITHUB_RUN_ID:-local}/${GITHUB_RUN_ATTEMPT:-1}"
note "node: $bind ($app_root)"
python3 -I -c 'import tomllib' 2>/dev/null || { note "FAIL python3 has no tomllib module"; exit 1; }
[[ -f "$node_pem" ]] || { note "FAIL no node key at $node_pem"; exit 1; }

op() { RYEOS_APP_ROOT="$app_root" timeout 120 "$ryeos" "$@" </dev/null; }

make_key holder
op authorize-client --custody file --public-key "$(public_key_b64 holder)" --scopes "$capability" \
    --label grant-fields-holder >"$work/holder.grant.json" 2>"$work/holder.grant.err" \
    || { note "FAIL authorizing the holder: $(tail -c 400 "$work/holder.grant.err")"; exit 1; }
holder_fp="$(openssl pkey -in "$work/holder.pem" -pubout -outform DER 2>/dev/null | tail -c 32 | sha256sum | cut -c1-64)"
holder_file="$auth_dir/$holder_fp.toml"
[[ -f "$holder_file" ]] || { note "FAIL no grant file for the holder at $holder_file"; exit 1; }

# files_current STEP: every grant file is schema 4 with an [issued] table,
# and the node's doctor loads each with none stale or invalid.
files_current() {
    local step="$1" answer
    answer="$(python3 -I - "$auth_dir" <<'PY'
import pathlib, sys, tomllib
files = sorted(pathlib.Path(sys.argv[1]).glob("*.toml"))
problems = []
for path in files:
    lines = path.read_text().split("\n", 1)
    body = lines[1] if lines[0].startswith("# ryeos:signed:") else path.read_text()
    grant = tomllib.loads(body)
    if grant.get("schema_version") != 4 or not isinstance(grant.get("issued"), dict):
        problems.append(f"{path.name}: schema {grant.get('schema_version')}, issued {grant.get('issued')!r}")
print(len(files), "; ".join(problems) or "ok")
PY
)"
    if [[ "${answer#* }" == ok && "${answer%% *}" -ge 2 ]]; then
        note "PASS $step: ${answer%% *} grant files, each schema 4 with [issued]"
    else
        note "FAIL $step: grant files: $answer"
        failed=1
    fi
    timeout 120 "$ryeos" node doctor --app-root "$app_root" --json --no-bundles \
        >"$work/doctor.json" 2>"$work/doctor.err" </dev/null || true
    answer="$(python3 -I - "$work/doctor.json" <<'PY'
import json, sys
try:
    report = json.load(open(sys.argv[1]))
except ValueError as error:
    print("unreadable", error); sys.exit()
for check in report.get("checks", []):
    if check.get("name") == "authorized_keys":
        detail = check.get("detail", {})
        print(check.get("status"), detail.get("grants"), len(detail.get("stale", [])),
              len(detail.get("invalid", [])), json.dumps(detail.get("stale", []) + detail.get("invalid", []))[:600])
        break
else:
    print("missing")
PY
)"
    read -r status grants stale invalid rest <<<"$answer"
    if [[ "$status" != FAIL && "$status" != missing && "$status" != unreadable && "$stale" == 0 && "$invalid" == 0 ]]; then
        note "PASS $step: doctor loads $grants grants ($status), none stale or invalid"
    else
        note "FAIL $step: doctor authorized_keys: $answer $(tail -c 300 "$work/doctor.err")"
        failed=1
    fi
}

# expect NAME SERVICE WANT: one call as the holder; WANT is admit or refuse.
expect() {
    local step="$1" service="$2" want="$3" got
    got="$(as_key holder "$service" '{}')"
    case "${got%% *}" in
        200) got_word=admit ;;
        401 | 403) got_word=refuse ;;
        *) got_word="stopped" ;;
    esac
    if [[ "$got_word" == "$want" ]]; then
        note "PASS $step: $service $want (${got:0:200})"
    else
        note "FAIL $step: $service wanted $want, got ${got:0:400}"
        failed=1
    fi
}

files_current "loads (any)"
grep -qx 'scope = "any"' "$holder_file" \
    || { note "FAIL the holder's grant has no scope any line: $(tail -c 600 "$holder_file")"; exit 1; }
expect "scope any covers" "$covered" admit
expect "scope any does not cover" "$uncovered" refuse

# The node writes its key as PKCS#8 v2 (the public key included), which this
# runner's OpenSSL does not read; the same seed is rewritten as PKCS#8 v1 and
# the grant is signed as the node signs a grant file: one leading `#` line
# over the body's SHA-256 hex.
rescope_own() {
    python3 -I - "$node_pem" "$holder_file" "$work" 2>"$work/rescope.err" <<'PY'
import base64, datetime, hashlib, subprocess, sys, tempfile
node_pem, grant_path, work = sys.argv[1:4]
text = open(node_pem).read()
der = base64.b64decode("".join(line for line in text.splitlines() if not line.startswith("-----")))
at = der.find(bytes.fromhex("04220420"))
if at < 0:
    sys.exit("the node key is not an Ed25519 PKCS#8 key")
v1 = bytes.fromhex("302e020100300506032b657004220420") + der[at + 4:at + 36]
pem = f"{work}/node.pem"
with open(pem, "w") as out:
    out.write("-----BEGIN PRIVATE KEY-----\n" + base64.b64encode(v1).decode() + "\n-----END PRIVATE KEY-----\n")
public = subprocess.run(["openssl", "pkey", "-in", pem, "-pubout", "-outform", "DER"],
                        capture_output=True, check=True).stdout[-32:]
signature_line, body = open(grant_path).read().split("\n", 1)
if not signature_line.startswith("# ryeos:signed:") or not signature_line.endswith(hashlib.sha256(public).hexdigest()):
    sys.exit("the grant file is not signed by the node key")
if body.count('scope = "any"\n') != 1:
    sys.exit("the grant does not hold exactly one capability of scope any")
body = body.replace('scope = "any"\n', 'scope = "own"\n')
digest = hashlib.sha256(body.encode()).hexdigest()
with tempfile.NamedTemporaryFile(dir=work) as message:
    message.write(digest.encode())
    message.flush()
    signature = subprocess.run(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", pem, "-in", message.name],
                               capture_output=True, check=True).stdout
stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
line = f"# ryeos:signed:{stamp}:{digest}:{base64.b64encode(signature).decode()}:{hashlib.sha256(public).hexdigest()}"
with open(grant_path, "w") as out:
    out.write(line + "\n" + body)
PY
}
if stopped rescope_own; then
    note "the holder's capability rewritten at scope own on the stopped node"
else
    note "FAIL rewriting the holder's grant at scope own: $(tail -c 600 "$work/rescope.err")"
    exit 1
fi
grep -qx 'scope = "own"' "$holder_file" || { note "FAIL the rewritten grant has no scope own line"; failed=1; }

files_current "loads (own)"
expect "scope own does not reach the gate" "$covered" refuse

if ((failed)); then
    note "grant fields proof FAILED"
    exit 1
fi
note "grant fields proof PASSED"
