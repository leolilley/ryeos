#!/usr/bin/env bash
# ryeos:signed:2026-12-25T04:16:28Z:b698ea9ffe7225f7048bab58c5e996aad403e7d49215a2465bd72b1172ff9c88:ed25519.Epb9u0JjPWKo47CPkIC0PKsJhjq/1OGiEOrdvmsTpWUm7OM+5PhBnycw2DUx1jdoFWrOAH04kKmCerL+iHV+Cw==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# A person's grant is ended on a real node and the person tries each
# capability:
#   1. before the end, a holder whose grant names role `proof-member` (and
#      names `threads/list` and `authority-log/read` directly) is admitted
#      for both;
#   2. the node's own key records an end a few seconds ahead with
#      `identity/end-grant`; the end is read back, and until it passes the
#      holder is still admitted for both;
#   3. after the end the holder is admitted for `authority-log/read`, which
#      the leaver role `proof-leaver` gives, and refused `threads/list`,
#      whose direct grant ends with the grant; no restart;
#   4. a second holder is revoked with `identity/revoke-key`: the next
#      request is refused at once for both services, leaver role or not.
#
# Reads NODE_PROOF_1_BIND, NODE_PROOF_1_APP_ROOT, NODE_PROOF_RYEOS and
# NODE_PROOF_LOGS. Writes its transcript to $NODE_PROOF_LOGS/ar44b1-end.txt.

set -euo pipefail
export LC_ALL=C

bind="${NODE_PROOF_1_BIND:?NODE_PROOF_1_BIND is not set}"
app_root="${NODE_PROOF_1_APP_ROOT:?NODE_PROOF_1_APP_ROOT is not set}"
ryeos="${NODE_PROOF_RYEOS:?NODE_PROOF_RYEOS is not set}"
logs="${NODE_PROOF_LOGS:?NODE_PROOF_LOGS is not set}"
[[ -x "$ryeos" ]] || { printf 'no ryeos binary at %s\n' "$ryeos" >&2; exit 2; }
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(git -C "$here" rev-parse --show-toplevel)"
transcript="$logs/ar44b1-end.txt"
: >"$transcript"

note() { printf '%s\n' "$*" | tee -a "$transcript"; }
failed=0

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
# shellcheck source=../lib/member.sh
. "$here/../lib/member.sh"

role="proof-member"
leaver="proof-leaver"
kept="authority-log/read"
cleared="threads/list"
auth_dir="$app_root/.ryeos/node/auth/authorized_keys"
role_dir="$app_root/.ryeos/node/roles"
node_pem="$app_root/.ryeos/node/identity/private_key.pem"

note "ar44b1 end: a person's grant ended on a real node, each capability tried"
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
stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
# The signature covers the digest of the line's payload for the item domain
# (lillux `signature::envelope`): domain, time, content hash, key and tag.
payload = f"ryeos-item-line-v1\n{stamp}\n{digest}\n{node_fp}\ned25519\n"
message_text = hashlib.sha256(payload.encode()).hexdigest()
with tempfile.NamedTemporaryFile(dir=work) as message:
    message.write(message_text.encode())
    message.flush()
    signature = subprocess.run(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", pem, "-in", message.name],
                               capture_output=True, check=True).stdout
line = f"# ryeos:signed:{stamp}:{digest}:ed25519.{base64.b64encode(signature).decode()}:{node_fp}"
with open(path, "w") as out:
    out.write(line + "\n" + body)
PY
}

write_role() {
    mkdir -p "$role_dir"
    printf '%s' "$2" >"$work/role.yaml"
    node_sign role "$role_dir/$1.yaml" "$work/role.yaml" \
        || { note "FAIL signing role $1: $(tail -c 600 "$work/sign.err")"; exit 1; }
}

# expect STEP KEY SERVICE WANT [TEXT]: one call; WANT admit or refuse.
expect() {
    local step="$1" key="$2" service="$3" want="$4" text="${5:-}" got got_word
    got="$(as_key "$key" "$service" '{}')"
    case "${got%% *}" in
        200) got_word=admit ;;
        401 | 403) got_word=refuse ;;
        *) got_word=stopped ;;
    esac
    if [[ "$got_word" == "$want" && ( -z "$text" || "$got" == *"$text"* ) ]]; then
        note "PASS $step: $key $service $want (${got:0:200})"
    else
        note "FAIL $step: $key $service wanted $want${text:+ with $text}, got ${got:0:400}"
        failed=1
    fi
}

write_role "$leaver" "capabilities:
  - name: ryeos.execute.service.$kept
    scope: own
expiry_required: false
notice_before_end_days: 0
data_period_days: 1
allow_short_notice_end: false
leaver_role: none
"
write_role "$role" "capabilities:
  - name: ryeos.execute.service.$cleared
    scope: any
  - name: ryeos.execute.service.$kept
    scope: any
expiry_required: false
notice_before_end_days: 0
data_period_days: 1
allow_short_notice_end: true
leaver_role: $leaver
"

# edit_stopped_node GRANT-FILE: on the stopped node, name the role in the grant
# and take the two role files written above as one logged act each: a role
# file that differs from the one the node's log records and carries no holder's
# edit line stops the start, so each is signed with `ryeos node sign-edit`
# (once, before the first start that follows the write).
edit_stopped_node() {
    node_sign grant "$1" || return 1
    local logged
    for logged in "$leaver" "$role"; do
        [[ -f "$work/role-logged.$logged" ]] && continue
        op node sign-edit "$role_dir/$logged.yaml" --app-root "$app_root" --json \
            >"$work/sign-edit.$logged.json" 2>&1 \
            || { note "FAIL sign-edit of role $logged: $(tail -c 400 "$work/sign-edit.$logged.json")"; return 1; }
        : >"$work/role-logged.$logged"
    done
}

for name in ended revoked; do
    make_key "$name"
    op authorize-client --custody file --public-key "$(public_key_b64 "$name")" \
        --scopes "ryeos.execute.service.$cleared,ryeos.execute.service.$kept" \
        --label "ar44b1-end-$name" >"$work/$name.grant.json" 2>"$work/$name.grant.err" \
        || { note "FAIL authorizing $name: $(tail -c 400 "$work/$name.grant.err")"; exit 1; }
    [[ -f "$auth_dir/$(fingerprint_of "$name").toml" ]] || { note "FAIL no grant file for $name"; exit 1; }
    if stopped edit_stopped_node "$auth_dir/$(fingerprint_of "$name").toml"; then
        note "$name's grant names role $role (rewritten on the stopped node)"
    else
        note "FAIL naming the role in $name's grant: $(tail -c 600 "$work/sign.err")"
        exit 1
    fi
done

expect "before the end" ended "$cleared" admit
expect "before the end" ended "$kept" admit

pid_before="$(daemon_pid)"
ends_at="$(date -u -d '+6 seconds' +%Y-%m-%dT%H:%M:%SZ)"
# The harness names the node's own key by its first argument; the proof calls it by what it is.
as_node_key() { as_key operator "$@"; }

got="$(as_node_key identity/end-grant "{\"fingerprint\":\"$(fingerprint_of ended)\",\"ends_at\":\"$ends_at\"}")"
if [[ "${got%% *}" == 200 && "$got" == *"$ends_at"* ]]; then
    note "PASS the node's own key records the end: ${got:0:240}"
else
    note "FAIL recording the end: ${got:0:400}"
    exit 1
fi
expect "recorded, not yet passed" ended "$cleared" admit

sleep 8
expect "after the end the leaver role gives" ended "$kept" admit
expect "after the end the direct capability is gone" ended "$cleared" refuse missing_required_capability

got="$(as_node_key identity/revoke-key "{\"fingerprint\":\"$(fingerprint_of revoked)\",\"reason\":\"ar44b1 end proof\"}")"
if [[ "${got%% *}" == 200 ]]; then
    note "PASS the node's own key revokes the second key: ${got:0:200}"
else
    note "FAIL revoking: ${got:0:400}"
    exit 1
fi
expect "revoked, at once" revoked "$kept" refuse grant_revoked
expect "revoked, at once" revoked "$cleared" refuse grant_revoked

got="$(as_node_key identity/grants/list '{}')"
if [[ "${got%% *}" == 200 && "$got" == *"\"ends_at\":\"$ends_at\""* && "$got" == *'"data_kept_until"'* ]]; then
    note "PASS grants/list states the recorded end and the date the data is kept until"
else
    note "FAIL grants/list: ${got:0:600}"
    failed=1
fi

pid_after="$(daemon_pid)"
if [[ "$pid_before" != unknown && "$pid_before" == "$pid_after" ]]; then
    note "PASS no restart: daemon pid and start $pid_before from the end to the revocation"
else
    note "FAIL daemon pid before $pid_before, after $pid_after"
    failed=1
fi

if ((failed)); then
    note "ar44b1 end proof FAILED"
    exit 1
fi
note "ar44b1 end proof PASSED"
