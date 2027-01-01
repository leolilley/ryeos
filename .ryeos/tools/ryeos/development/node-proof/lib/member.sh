#!/usr/bin/env bash
# ryeos:signed:2026-12-31T21:41:52Z:df8d5627c80480ff0747c48f9f99a2c98926f5e80ba30571f38da1347a579629:ed25519.shmdtsv6bN3faRvQfwmF5EQ1XpUrZrimIHcjqMB+eNKVOkhzs67MKhKybiAfB61jBMXYPWmefIYCU+Ey9fYkAA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof helper in the development bundle; lib/ beside
# proofs/ is sourced by proofs, not an admitted Tool. It grants no RyeOS
# authority.
#
# Shared steps for proofs that act as people on a member node, sourced by a
# proof after it sets: ryeos (the CLI), app_root (node 1's app root), work
# (a private scratch directory), here (the proofs directory) and the note
# function. Every step uses the shipped CLI only.

# member_role SCOPES_CSV: install role `member` in node 1's own space,
# signed with the node key, giving exactly SCOPES_CSV at scope any (an entry
# written NAME@own gives NAME at scope own). Each
# entry carries the custody condition of the shipped `full` role the
# operator holds, so the operator holds every entry with leave to pass it on
# and may mint a token for the role. An entry that launches (a tool,
# directive or graph, or a wildcard reaching them) also asks that the node's
# host class enforce a member's tool limits, unless MEMBER_ROLE_NO_HOST_LIMITS
# is set (a proof on a local node whose point is not the tool limits).
# MEMBER_ROLE_LIMITS ("name=value,...") adds role limits under `limits:`. The node reads the role at each
# check, so no restart is needed. A start does judge the file: a role file the
# node's authority log does not record is refused with node_space_role_not_logged
# unless it carries a holder's edit line, so `stopped` (below) signs the file with
# `ryeos node sign-edit` before it starts the node again.
member_role() {
    # On a hosted node the app root belongs to the service user, so the node
    # key is read and the role written with sudo when the runner cannot.
    local node_pem="$app_root/.ryeos/node/identity/private_key.pem"
    local roles="$app_root/.ryeos/node/roles"
    (umask 077; { cat "$node_pem" 2>/dev/null || sudo -n cat "$node_pem"; } >"$work/node.pem")
    python3 -I - "$1" "$work/node.pem" "$work" "$work/member.yaml" <<'PY'
import base64, datetime, hashlib, os, subprocess, sys, tempfile
scopes, node_pem, work, path = sys.argv[1].split(","), sys.argv[2], sys.argv[3], sys.argv[4]
def launches(scope):
    return scope.split(".")[:3] in (
        ["ryeos", "execute", "tool"], ["ryeos", "execute", "directive"], ["ryeos", "execute", "graph"]
    ) or scope in ("*", "ryeos.*", "ryeos.execute.*")
def entry(scope):
    name, _, reach = scope.partition("@")
    return (
        f'  - name: "{name}"\n    scope: {reach or "any"}\n    conditions:\n'
        "      - fact: custody\n        accepted: [file, hardware_store, node_volume_file]\n"
        + ("      - fact: host_enforces_tool_limits\n" if launches(name) and not os.environ.get("MEMBER_ROLE_NO_HOST_LIMITS") else "")
        + "    pass_on: false\n"
    )
# A role states the notice before a grant ends, the data period and the
# leaver role: a member of this proof's node gets no notice, no data period
# and no leaver role. A grant made under it through a token takes its end
# from the role's lifetime: an hour, longer than any proof.
# MEMBER_ROLE_LIMITS ("name=value,...") adds role limits, each a whole number.
limits = [pair.split("=", 1) for pair in os.environ.get("MEMBER_ROLE_LIMITS", "").split(",") if pair]
limit_lines = ("limits:\n" + "".join(f"  {name}: {int(value)}\n" for name, value in limits)) if limits else ""
body = ("capabilities:\n" + "".join(entry(scope) for scope in scopes) + limit_lines + "expiry_required: false\nlifetime_secs: 3600\n"
        "notice_before_end_days: 0\ndata_period_days: 0\nallow_short_notice_end: false\nleaver_role: none\n")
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
digest = hashlib.sha256(body.encode()).hexdigest()
stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
# The signature covers the item line's envelope: the digest of the item
# domain, the time, the content hash, the signer and the key type.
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
    rm -f "$work/node.pem"
    { mkdir -p "$roles" 2>/dev/null && cp "$work/member.yaml" "$roles/member.yaml" 2>/dev/null; } \
        || { sudo -n mkdir -p "$roles" && sudo -n cp "$work/member.yaml" "$roles/member.yaml"; }
    # The log does not record this file yet: the next start of this node needs it signed.
    : >"$(member_role_marker)"
}

# member_role_marker: the file that says the member role of the node at
# $app_root is not in its authority log yet. One per app root, so a node that
# was never written to is never asked to sign a role file it does not have.
member_role_marker() {
    printf '%s/member-role-unlogged.%s' "$work" "$(printf '%s' "$app_root" | sha256sum | cut -c1-16)"
}

# log_member_role: on a stopped node, put the operator's edit line on the role
# file member_role wrote, so the next start takes it as one logged act. Does
# nothing when no member_role call since the last start is waiting.
log_member_role() {
    local marker
    marker="$(member_role_marker)"
    [[ -f "$marker" ]] || return 0
    if timeout 120 "$ryeos" node sign-edit "$app_root/.ryeos/node/roles/member.yaml" \
        --app-root "$app_root" --json </dev/null >"$work/sign-edit.json" 2>&1; then
        rm -f "$marker"
    else
        note "FAIL sign-edit of the member role: $(tail -c 400 "$work/sign-edit.json")"
        return 1
    fi
}

# make_key NAME: an Ed25519 PKCS#8 key at $work/NAME.pem, mode 0600.
make_key() {
    openssl genpkey -algorithm ed25519 -out "$work/$1.pem" 2>/dev/null
    chmod 600 "$work/$1.pem"
}

# public_key_b64 NAME: the raw 32-byte public key of $work/NAME.pem, base64.
public_key_b64() {
    openssl pkey -in "$work/$1.pem" -pubout -outform DER 2>/dev/null | tail -c 32 | base64 -w0
}

# admit_member NAME SCOPES_CSV: the operator mints a one-time token for role
# `member` (see member_role) and NAME's own key claims it with the real claim
# verb.
# Leaves the claim answer at $work/NAME.claim.json.
admit_member() {
    local name="$1" scopes="$2"
    RYEOS_APP_ROOT="$app_root" timeout 120 "$ryeos" admission-token --class local_client \
        --role member --scopes "$scopes" --label "proof-$name" --ttl-secs 600 \
        >"$work/$name.token.json" </dev/null
    RYEOS_APP_ROOT="$app_root" RYEOS_CLIENT_KEY="$work/$name.pem" timeout 120 \
        "$ryeos" admission claim --token-file "$work/$name.token.json" --custody file \
        >"$work/$name.claim.json" </dev/null
    note "$name admitted: $(python3 -I -c 'import json,sys; d=json.load(sys.stdin); print(d.get("fingerprint"), "class", d.get("principal_class"), "admitted", d.get("admitted"))' <"$work/$name.claim.json")"
}

# as_key NAME SERVICE JSON: call service SERVICE with input JSON as NAME's key
# (NAME "operator" is the node's operator). Prints one line:
# "<status> <body>", the status 200 on success, the body as the node sent it
# (from the CLI's "daemon returned HTTP <status>: <body>" on a refusal).
as_key() {
    local name="$1" service="$2" input="$3" rc=0 out="$work/call.out" err="$work/call.err"
    if [[ "$name" == operator ]]; then
        RYEOS_APP_ROOT="$app_root" timeout 120 "$ryeos" execute "service:$service" \
            --no-project --no-stream --input "$input" >"$out" 2>"$err" </dev/null || rc=$?
    else
        RYEOS_APP_ROOT="$app_root" RYEOS_CLIENT_KEY="$work/$name.pem" timeout 120 \
            "$ryeos" execute "service:$service" --no-project --no-stream --input "$input" \
            >"$out" 2>"$err" </dev/null || rc=$?
    fi
    python3 -I - "$rc" "$out" "$err" <<'PY'
import json, re, sys
rc, out, err = int(sys.argv[1]), open(sys.argv[2]).read(), open(sys.argv[3]).read()
if rc == 0:
    print("200", json.dumps(json.loads(out), sort_keys=True, separators=(",", ":")) if out.strip() else "")
else:
    match = re.search(r"HTTP (\d{3}): (.*)", err)
    print(match.group(1), match.group(2).strip()) if match else print("exit%d" % rc, err.strip().splitlines()[-1:] or "")
PY
}

# stopped NODE-STEP...: run the given commands with node 1 stopped, log a
# member role written since the last start (log_member_role), then start it
# again and wait for ready.
stopped() {
    local node_work
    node_work="${NODE_PROOF_1_WORK:-$(cd "$app_root/.." && pwd)}"
    "$here/../lib/node-stop.sh" --work "$node_work" >&2 || { note "FAIL the node did not stop"; return 1; }
    "$@"
    local rc=$?
    log_member_role || return 1
    "$here/../lib/node-start.sh" --work "$node_work" >&2 || { note "FAIL the node did not start again"; return 1; }
    return "$rc"
}
