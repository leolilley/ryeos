#!/usr/bin/env bash
# ryeos:signed:2026-12-18T16:24:20Z:852356c8db7f5ce1fec37b749f2767b7807077ae7bf709d02d6e13664c95708b:ed25519.Ammi+rlzf8XN5HhcrTE/m2syqGIGXXDsLKRoaPDRr5Ux2+fcngqZslld1RlJdYK4KU/JfTw7ahaumOeBqgShBA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# A grant's named role is read live on a real node:
#   1. a key whose grant names role `proof-reader` (and gives
#      `node/locality` directly) is admitted for service trust/list because
#      the role, signed with the node key under `node/roles/`, gives it;
#   2. the role item is signed again without trust/list while the node runs;
#      the holder's next trust/list request is refused, with no restart (the
#      daemon's pid and start time are unchanged);
#   3. the role item is removed; the holder's next request is refused with
#      `role_unknown`, naming the role;
#   4. timing: requests by the holder (one role read per request) and by a
#      key whose grant names no role, alternating, each timed end to end
#      through the CLI; the medians are reported, not judged.
#
# Reads NODE_PROOF_1_BIND, NODE_PROOF_1_APP_ROOT, NODE_PROOF_RYEOS and
# NODE_PROOF_LOGS. Writes its transcript to $NODE_PROOF_LOGS/role-live.txt.

set -euo pipefail
export LC_ALL=C

bind="${NODE_PROOF_1_BIND:?NODE_PROOF_1_BIND is not set}"
app_root="${NODE_PROOF_1_APP_ROOT:?NODE_PROOF_1_APP_ROOT is not set}"
ryeos="${NODE_PROOF_RYEOS:?NODE_PROOF_RYEOS is not set}"
logs="${NODE_PROOF_LOGS:?NODE_PROOF_LOGS is not set}"
[[ -x "$ryeos" ]] || { printf 'no ryeos binary at %s\n' "$ryeos" >&2; exit 2; }
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(git -C "$here" rev-parse --show-toplevel)"
transcript="$logs/role-live.txt"
: >"$transcript"

note() { printf '%s\n' "$*" | tee -a "$transcript"; }
failed=0

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
# shellcheck source=../lib/member.sh
. "$here/../lib/member.sh"

role="proof-reader"
covered="trust/list"
direct="node/locality"
auth_dir="$app_root/.ryeos/node/auth/authorized_keys"
role_dir="$app_root/.ryeos/node/roles"
role_file="$role_dir/$role.yaml"
node_pem="$app_root/.ryeos/node/identity/private_key.pem"
samples=10

note "role live: a grant's named role read at each request on a real node"
note "commit: $(git -C "$repo" rev-parse HEAD); run: ${GITHUB_RUN_ID:-local}/${GITHUB_RUN_ATTEMPT:-1}"
note "node: $bind ($app_root)"
[[ -f "$node_pem" ]] || { note "FAIL no node key at $node_pem"; exit 1; }

op() { RYEOS_APP_ROOT="$app_root" timeout 120 "$ryeos" "$@" </dev/null; }
fingerprint_of() {
    openssl pkey -in "$work/$1.pem" -pubout -outform DER 2>/dev/null | tail -c 32 | sha256sum | cut -c1-64
}
# The daemon's pid and start time, from `ryeos node status`.
daemon_pid() {
    op node status --json --app-root "$app_root" >"$work/status.json" 2>/dev/null || true
    python3 -I - "$work/status.json" <<'PY'
import json, sys
try:
    d = json.load(open(sys.argv[1]))
except Exception:
    print("unknown")
    raise SystemExit
def find(v, key):
    if isinstance(v, dict):
        if key in v and isinstance(v[key], (int, str)):
            return v[key]
        v = list(v.values())
    if isinstance(v, list):
        for inner in v:
            found = find(inner, key)
            if found is not None:
                return found
    return None
pid, started = find(d, "pid"), find(d, "started_at")
print(f"{pid}@{started}" if pid is not None else "unknown")
PY
}

# node_sign MODE PATH [BODY-FILE]: sign as the node signs a file: one leading
# `#` line over the body's SHA-256 hex. MODE grant: add the role to the grant
# at PATH and sign it again. MODE role: write BODY-FILE to PATH, signed.
node_sign() {
    python3 -I - "$node_pem" "$work" "$role" "$@" 2>"$work/sign.err" <<'PY'
import base64, datetime, hashlib, subprocess, sys, tempfile
node_pem, work, role, mode, path = sys.argv[1:6]
text = open(node_pem).read()
der = base64.b64decode("".join(line for line in text.splitlines() if not line.startswith("-----")))
at = der.find(bytes.fromhex("04220420"))
if at < 0:
    sys.exit("the node key is not an Ed25519 PKCS#8 key")
# The node writes PKCS#8 v2, which this runner's OpenSSL does not read; the
# same seed is rewritten as PKCS#8 v1.
v1 = bytes.fromhex("302e020100300506032b657004220420") + der[at + 4:at + 36]
pem = f"{work}/node.pem"
with open(pem, "w") as out:
    out.write("-----BEGIN PRIVATE KEY-----\n" + base64.b64encode(v1).decode() + "\n-----END PRIVATE KEY-----\n")
public = subprocess.run(["openssl", "pkey", "-in", pem, "-pubout", "-outform", "DER"],
                        capture_output=True, check=True).stdout[-32:]
node_fp = hashlib.sha256(public).hexdigest()
if mode == "grant":
    signature_line, body = open(path).read().split("\n", 1)
    if not signature_line.startswith("# ryeos:signed:") or not signature_line.endswith(node_fp):
        sys.exit("the grant file is not signed by the node key")
    if body.count("\nroles = []\n") != 1:
        sys.exit("the grant does not name an empty role list")
    body = body.replace("\nroles = []\n", f'\nroles = ["{role}"]\n')
else:
    body = open(sys.argv[6]).read()
digest = hashlib.sha256(body.encode()).hexdigest()
with tempfile.NamedTemporaryFile(dir=work) as message:
    message.write(digest.encode())
    message.flush()
    signature = subprocess.run(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", pem, "-in", message.name],
                               capture_output=True, check=True).stdout
stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
line = f"# ryeos:signed:{stamp}:{digest}:{base64.b64encode(signature).decode()}:{node_fp}"
with open(path, "w") as out:
    out.write(line + "\n" + body)
PY
}

write_role() {
    mkdir -p "$role_dir"
    printf '%s' "$1" >"$work/role.yaml"
    node_sign role "$role_file" "$work/role.yaml" \
        || { note "FAIL signing the role item: $(tail -c 600 "$work/sign.err")"; exit 1; }
}

# expect STEP KEY SERVICE WANT [TEXT]: one call; WANT admit or refuse; a
# refusal must carry TEXT when given.
expect() {
    local step="$1" key="$2" service="$3" want="$4" text="${5:-}" got got_word
    got="$(as_key "$key" "$service" '{}')"
    case "${got%% *}" in
        200) got_word=admit ;;
        401 | 403) got_word=refuse ;;
        *) got_word=stopped ;;
    esac
    if [[ "$got_word" == "$want" && ( -z "$text" || "$got" == *"$text"* ) ]]; then
        note "PASS $step: $key $service $want (${got:0:240})"
    else
        note "FAIL $step: $key $service wanted $want${text:+ with $text}, got ${got:0:400}"
        failed=1
    fi
}

make_key holder
make_key plain
op authorize-client --custody file --public-key "$(public_key_b64 holder)" \
    --scopes "ryeos.execute.service.$direct" --label role-live-holder \
    >"$work/holder.grant.json" 2>"$work/holder.grant.err" \
    || { note "FAIL authorizing the holder: $(tail -c 400 "$work/holder.grant.err")"; exit 1; }
op authorize-client --custody file --public-key "$(public_key_b64 plain)" \
    --scopes "ryeos.execute.service.$covered" --label role-live-plain \
    >"$work/plain.grant.json" 2>"$work/plain.grant.err" \
    || { note "FAIL authorizing the plain key: $(tail -c 400 "$work/plain.grant.err")"; exit 1; }
holder_file="$auth_dir/$(fingerprint_of holder).toml"
[[ -f "$holder_file" ]] || { note "FAIL no grant file for the holder at $holder_file"; exit 1; }

write_role "capabilities:
  - name: ryeos.execute.service.$covered
    scope: any
expiry_required: false
"
if stopped node_sign grant "$holder_file"; then
    note "the holder's grant names role $role (rewritten on the stopped node)"
else
    note "FAIL naming the role in the holder's grant: $(tail -c 600 "$work/sign.err")"
    exit 1
fi
grep -qx "roles = \[\"$role\"\]" "$holder_file" || { note "FAIL the grant names no role"; exit 1; }

pid_before="$(daemon_pid)"
expect "the role gives trust/list" holder "$covered" admit
expect "the plain key's direct capability" plain "$covered" admit

# Timing: alternate holder and plain, each call timed end to end.
for _ in $(seq "$samples"); do
    for key in holder plain; do
        start="$(date +%s%N)"
        as_key "$key" "$covered" '{}' >/dev/null
        printf '%s %s\n' "$key" "$(( ($(date +%s%N) - start) / 1000000 ))" >>"$work/times"
    done
done
note "timing ($samples each, ms, CLI end to end): $(python3 -I - "$work/times" <<'PY'
import statistics, sys
times = {}
for line in open(sys.argv[1]):
    key, ms = line.split()
    times.setdefault(key, []).append(int(ms))
print("; ".join(f"{key} (role read: {'yes' if key == 'holder' else 'no'}) median {statistics.median(v)} min {min(v)} max {max(v)}"
                for key, v in sorted(times.items())))
PY
)"

write_role "capabilities:
  - name: ryeos.execute.service.vault/list
    scope: any
expiry_required: false
"
note "role $role signed again without trust/list, node running"
expect "the changed role no longer gives trust/list" holder "$covered" refuse
expect "the grant's direct capability is untouched" holder "$direct" admit

rm -f "$role_file"
note "role $role removed, node running"
expect "a missing role refuses with its code" holder "$covered" refuse role_unknown

pid_after="$(daemon_pid)"
if [[ "$pid_before" != unknown && "$pid_before" == "$pid_after" ]]; then
    note "PASS no restart: daemon pid and start $pid_before throughout"
else
    note "FAIL daemon pid before $pid_before, after $pid_after"
    failed=1
fi

if ((failed)); then
    note "role live proof FAILED"
    exit 1
fi
note "role live proof PASSED"
