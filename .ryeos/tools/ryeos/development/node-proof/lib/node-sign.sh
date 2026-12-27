#!/usr/bin/env bash
# ryeos:signed:2026-12-25T05:46:43Z:fff7e4d4088756e0d35212c0ceae9d917727eba75ac04a18816f026027f76562:ed25519.Ci/nufDwYesT5QP1Ivnhi7Ad7ldFP4Dk7HjQUBkBayg+pl4cKmRXWeqrWHK2upYofRWeE1nQSGMlVOaIxm+NCg==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI helper in the development bundle; lib/ is excluded from
# Tool resolution, so this is signed source, not an admitted Tool. It grants no
# ryeos authority.
#
# Sourced by the node proofs that write a node file by hand on the node's own
# key (a role, or a grant edited on a stopped node).
#
# node_sign_body NODE_PEM WORK PATH BODY-FILE: write BODY-FILE to PATH under a
# signature line made as the node signs an item: the line's signature covers
# the digest of `ryeos-item-line-v1`, the time, the content hash, the key's
# fingerprint and the tag `ed25519` (lillux `signature::envelope`), and reads
# `ed25519.<base64>`. A grant that names a role is issued by token and claim
# (member.sh `admit_member`), never by rewriting a grant to name one.

node_sign_body() {
    python3 -I - "$1" "$2" "$3" "$4" <<'PY'
import base64, datetime, hashlib, subprocess, sys, tempfile
node_pem, work, path, body_file = sys.argv[1:5]
text = open(node_pem).read()
der = base64.b64decode("".join(line for line in text.splitlines() if not line.startswith("-----")))
at = der.find(bytes.fromhex("04220420"))
if at < 0:
    sys.exit("the node key is not an Ed25519 PKCS#8 key")
# The node writes PKCS#8 v2, which this runner's OpenSSL does not read; the
# same seed is rewritten as PKCS#8 v1.
v1 = bytes.fromhex("302e020100300506032b657004220420") + der[at + 4:at + 36]
pem = f"{work}/node-v1.pem"
with open(pem, "w") as out:
    out.write("-----BEGIN PRIVATE KEY-----\n" + base64.b64encode(v1).decode() + "\n-----END PRIVATE KEY-----\n")
public = subprocess.run(["openssl", "pkey", "-in", pem, "-pubout", "-outform", "DER"],
                        capture_output=True, check=True).stdout[-32:]
node_fp = hashlib.sha256(public).hexdigest()
body = open(body_file).read()
digest = hashlib.sha256(body.encode()).hexdigest()
stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
signed = hashlib.sha256(f"ryeos-item-line-v1\n{stamp}\n{digest}\n{node_fp}\ned25519\n".encode()).hexdigest()
with tempfile.NamedTemporaryFile(dir=work) as message:
    message.write(signed.encode())
    message.flush()
    signature = subprocess.run(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", pem, "-in", message.name],
                               capture_output=True, check=True).stdout
line = f"# ryeos:signed:{stamp}:{digest}:ed25519.{base64.b64encode(signature).decode()}:{node_fp}"
with open(path, "w") as out:
    out.write(line + "\n" + body)
PY
}
