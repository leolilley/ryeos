#!/usr/bin/env bash
# ryeos:signed:2026-12-18T16:24:19Z:211ca543fc729c95adf72f7b38eb938f439945035f0b347ceb14362458178890:ed25519./4BxCrO6fAUyFfsoM+Q7KmQaRi+m6wtGYbvWJvPofnSVbpPeEiIFFlwR41yxS2yIQ9I5r+8sa/dF2vlqdY7yDQ==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# A grant that requires arriving on the node's operator socket, on a real
# node:
#   1. a key whose grant gives trust/list and requires `local_socket` sends
#      the same signed service request over HTTP and over the operator socket
#      (`RYEOS_TRANSPORT=socket`); HTTP is refused with `condition_unmet`
#      naming `local_socket`, the socket is admitted;
#   2. a key whose grant requires nothing is admitted on both.
#
# Reads NODE_PROOF_1_BIND, NODE_PROOF_1_APP_ROOT, NODE_PROOF_RYEOS and
# NODE_PROOF_LOGS. Writes its transcript to $NODE_PROOF_LOGS/local-socket.txt.

set -euo pipefail
export LC_ALL=C

bind="${NODE_PROOF_1_BIND:?NODE_PROOF_1_BIND is not set}"
app_root="${NODE_PROOF_1_APP_ROOT:?NODE_PROOF_1_APP_ROOT is not set}"
ryeos="${NODE_PROOF_RYEOS:?NODE_PROOF_RYEOS is not set}"
logs="${NODE_PROOF_LOGS:?NODE_PROOF_LOGS is not set}"
[[ -x "$ryeos" ]] || { printf 'no ryeos binary at %s\n' "$ryeos" >&2; exit 2; }
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(git -C "$here" rev-parse --show-toplevel)"
transcript="$logs/local-socket.txt"
: >"$transcript"

note() { printf '%s\n' "$*" | tee -a "$transcript"; }
failed=0

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
# shellcheck source=../lib/member.sh
. "$here/../lib/member.sh"

service="trust/list"
auth_dir="$app_root/.ryeos/node/auth/authorized_keys"
node_pem="$app_root/.ryeos/node/identity/private_key.pem"

note "local socket: a grant requiring the operator socket on a real node"
note "commit: $(git -C "$repo" rev-parse HEAD); run: ${GITHUB_RUN_ID:-local}/${GITHUB_RUN_ATTEMPT:-1}"
note "node: $bind ($app_root)"
[[ -f "$node_pem" ]] || { note "FAIL no node key at $node_pem"; exit 1; }

op() { RYEOS_APP_ROOT="$app_root" timeout 120 "$ryeos" "$@" </dev/null; }
fingerprint_of() {
    openssl pkey -in "$work/$1.pem" -pubout -outform DER 2>/dev/null | tail -c 32 | sha256sum | cut -c1-64
}

# node_sign grant PATH: require local_socket in the grant at PATH and sign it
# again as the node signs a grant file.
node_sign() {
    python3 -I - "$node_pem" "$work" "-" "$@" 2>"$work/sign.err" <<'PY'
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
    if body.count("\nconditions = []\n") != 1:
        sys.exit("the grant does not name an empty condition list")
    body = body.replace("\nconditions = []\n", '\nconditions = [{ fact = "local_socket" }]\n')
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

# via TRANSPORT KEY: one call; prints "<status> <body>" as as_key does.
via() {
    RYEOS_TRANSPORT="$1" as_key "$2" "$service" '{}'
}

# expect STEP TRANSPORT KEY WANT [TEXT]
expect() {
    local step="$1" transport="$2" key="$3" want="$4" text="${5:-}" got got_word
    got="$(via "$transport" "$key")"
    case "${got%% *}" in
        200) got_word=admit ;;
        401 | 403) got_word=refuse ;;
        *) got_word=stopped ;;
    esac
    if [[ "$got_word" == "$want" && ( -z "$text" || "$got" == *"$text"* ) ]]; then
        note "PASS $step: $key over $transport $want (${got:0:240})"
    else
        note "FAIL $step: $key over $transport wanted $want${text:+ with $text}, got ${got:0:400}"
        failed=1
    fi
}

for key in local plain; do
    make_key "$key"
    op authorize-client --custody file --public-key "$(public_key_b64 "$key")" \
        --scopes "ryeos.execute.service.$service" --label "local-socket-$key" \
        >"$work/$key.grant.json" 2>"$work/$key.grant.err" \
        || { note "FAIL authorizing $key: $(tail -c 400 "$work/$key.grant.err")"; exit 1; }
done
local_file="$auth_dir/$(fingerprint_of local).toml"
[[ -f "$local_file" ]] || { note "FAIL no grant file at $local_file"; exit 1; }
if stopped node_sign grant "$local_file"; then
    note "the local key's grant requires local_socket (rewritten on the stopped node)"
else
    note "FAIL requiring local_socket: $(tail -c 600 "$work/sign.err")"
    exit 1
fi
grep -q 'fact = "local_socket"' "$local_file" || { note "FAIL the grant names no condition"; exit 1; }

expect "the condition refuses HTTP" http local refuse condition_unmet
expect "the refusal names the fact" http local refuse local_socket
expect "the operator socket meets the condition" socket local admit
expect "no condition: HTTP" http plain admit
expect "no condition: socket" socket plain admit

if ((failed)); then
    note "local socket proof FAILED"
    exit 1
fi
note "local socket proof PASSED"
