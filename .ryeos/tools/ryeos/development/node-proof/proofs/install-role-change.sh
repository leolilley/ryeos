#!/usr/bin/env bash
# ryeos:signed:2027-01-02T05:10:33Z:627d01ac3d7ed5b6177353781d4adb091181769672f312ded6de9b4d4029aa0e:ed25519.gUriJxKe8/IK7xXKqBc2YFisKo312XxCHdDJZ0R0imodLgyWnMCAMe6sWoXdMINVa0hloGgPELaunr0URYQBCw==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# A bundle update that changes a role installs only for an installer holding
# the role-change capability, and its log entry holds each role file's
# digests before and after. Two nodes, two identities: each node's operator
# installs on its own node through the shipped `ryeos bundle install` on the
# stopped node. One throwaway bundle `np-role` carrying one role file, in two
# versions, is signed by the development publisher key both nodes pin, a third
# signer that is neither operator.
#
#   0. Both operators' key fingerprints are printed and differ. Each node
#      installs np-role 1.0.0, which adds the role: both are first holders and
#      hold ryeos.offline.node.role-change.
#   1. Node 2's operator grant is rewritten without ryeos.offline.node.role-change,
#      node-signed with node 2's own key. No product act narrows an operator's
#      own grant today, so the proof
#      prints the grant's digest before and after and that node 2's authority
#      log holds no entry recording the rewrite.
#   2. On stopped node 2, under the rewritten grant, the update to np-role
#      2.0.0, which changes the role, is refused. Node 2's completion is
#      sealed by its operator's own key, so a stopped-node service judges that
#      key's grant in force against the log before it runs, and refuses the
#      unlogged rewrite completion_root_grant_unrecorded, naming the rewritten
#      grant's digest. (The refusal bundle_role_change_not_authorized under a
#      logged narrowing is shown by the install_role_change e2e, whose fixture
#      logs each rewrite; no product act can.) A start refuses an operator
#      grant the log does not hold too, so the grant as the log holds it is
#      put back before node 2 starts again. Node 2's installed role file is
#      unchanged and its log has no bundle_install entry for the update.
#   3. On node 1 the same update installs, and its bundle_install entry lists
#      the role as changed with before and after digests equal to the
#      digests of the role file as 1.0.0 and as 2.0.0 installed it.
#
# Reads NODE_PROOF_NODES (at least 2), NODE_PROOF_<n>_APP_ROOT and _WORK,
# NODE_PROOF_RYEOS and NODE_PROOF_LOGS. Writes its transcript to
# $NODE_PROOF_LOGS/install-role-change.txt.

set -euo pipefail
export LC_ALL=C

nodes="${NODE_PROOF_NODES:?NODE_PROOF_NODES is not set}"
ryeos="${NODE_PROOF_RYEOS:?NODE_PROOF_RYEOS is not set}"
logs="${NODE_PROOF_LOGS:?NODE_PROOF_LOGS is not set}"
[[ "$nodes" =~ ^[1-9][0-9]*$ ]] || { printf 'NODE_PROOF_NODES must be a whole number\n' >&2; exit 2; }
((nodes >= 2)) || { printf 'this proof needs two nodes; NODE_PROOF_NODES is %s\n' "$nodes" >&2; exit 2; }
[[ -x "$ryeos" ]] || { printf 'no ryeos binary at %s\n' "$ryeos" >&2; exit 2; }
root1="${NODE_PROOF_1_APP_ROOT:?NODE_PROOF_1_APP_ROOT is not set}"
root2="${NODE_PROOF_2_APP_ROOT:?NODE_PROOF_2_APP_ROOT is not set}"
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(git -C "$here" rev-parse --show-toplevel)"
transcript="$logs/install-role-change.txt"
: >"$transcript"

note() { printf '%s\n' "$*" | tee -a "$transcript"; }
failed=0
pass() { note "PASS $*"; }
fail_check() { note "FAIL $*"; failed=1; }
die() { note "FAIL setup: $*"; exit 1; }

sign_dev="$repo/.ryeos/tools/ryeos/development/maintainer/lib/sign-dev.sh"
[[ -x "$sign_dev" ]] || { printf 'no signing helper at %s\n' "$sign_dev" >&2; exit 2; }
work="$(mktemp -d)"
chmod 0755 "$work"
trap 'rc=$?; rm -rf "$work"; ((rc == 0)) || printf "FAIL the proof stopped with exit %s\n" "$rc" | tee -a "$transcript" >&2' EXIT

bundle=np-role
role_file=np-reader.yaml
role_change=ryeos.offline.node.role-change

rc=0
on() { # NODE-ROOT ARGS...: the CLI as that node's operator
    local root="$1"
    shift
    rc=0
    RYEOS_APP_ROOT="$root" timeout 300 "$ryeos" "$@" >"$work/out" 2>"$work/err" </dev/null || rc=$?
}
on_ok() {
    on "$@"
    ((rc == 0)) || die "ryeos ${*:2} on $(label "$1") exited $rc: $(tail -c 1500 "$work/err")"
}
work1="${NODE_PROOF_1_WORK:?NODE_PROOF_1_WORK is not set}"
work2="${NODE_PROOF_2_WORK:?NODE_PROOF_2_WORK is not set}"
label() { [[ "$1" == "$root1" ]] && printf 'node 1' || printf 'node 2'; }
work_of() { [[ "$1" == "$root1" ]] && printf '%s' "$work1" || printf '%s' "$work2"; }
# The nodes run as node-up.sh brought them up; they stop and start as it does.
stop_node() {
    "$here/../lib/node-stop.sh" --work "$(work_of "$1")" >"$work/node.out" 2>&1 \
        || die "$(label "$1") did not stop: $(tail -c 800 "$work/node.out")"
}
start_node() {
    "$here/../lib/node-start.sh" --work "$(work_of "$1")" >"$work/node.out" 2>&1 \
        || die "$(label "$1") did not start: $(tail -c 800 "$work/node.out")"
    wait_ready "$1"
}
wait_ready() {
    local root="$1" deadline=$((SECONDS + 240)) state
    while :; do
        state="$(timeout 30 "$ryeos" node status --json --app-root "$root" 2>/dev/null | python3 -I -c '
import json, sys
try:
    doc = json.loads(sys.stdin.read())
except Exception:
    sys.exit(0)
if isinstance(doc, dict) and len(doc) == 1:
    variant, body = next(iter(doc.items()))
    if variant == "Running" and isinstance(body, dict) and body.get("ready_at"):
        print("ready")
' || true)"
        [[ "$state" == ready ]] && return 0
        ((SECONDS < deadline)) || die "the node at $root did not become ready in 240s"
        sleep 2
    done
}
read_root() { cat -- "$1" 2>/dev/null || sudo -n cat -- "$1"; }
digest_of() { read_root "$1" | sha256sum | cut -c1-64; }
write_root() { # SOURCE TARGET: copy SOURCE over TARGET, keeping TARGET's owner and mode
    cat -- "$1" >"$2" 2>/dev/null || sudo -n tee -- "$2" <"$1" >/dev/null
}

# The operator's key fingerprint, as the node's genesis record names it.
operator_of() {
    read_root "$1/.ryeos/node/genesis.json" | python3 -I -c '
import json, sys
record = json.load(sys.stdin)
body = record.get("body", record)
full = [h["key"].removeprefix("fp:") for h in body["holders"] if h.get("role") == "full"]
print(full[0] if len(full) == 1 else "")
'
}

# Every authority log entry the operator of ROOT reads, one JSON per line.
log_entries() {
    local root="$1" rc=0
    RYEOS_APP_ROOT="$root" timeout 120 "$ryeos" execute service:authority-log/read \
        --no-project --no-stream --input '{}' >"$work/log.out" 2>"$work/log.err" </dev/null || rc=$?
    ((rc == 0)) || die "authority-log/read on $(label "$root") exited $rc: $(tail -c 800 "$work/log.err")"
    python3 -I -c '
import json, sys
doc = json.load(open(sys.argv[1]))
doc = doc.get("result", doc)
for entry in doc["entries"]:
    print(json.dumps(entry, sort_keys=True))
' "$work/log.out"
}
# The act of each bundle_install entry for np-role, one JSON per line.
install_acts() {
    log_entries "$1" | python3 -I -c '
import json, sys
for line in sys.stdin:
    entry = json.loads(line)
    if entry["envelope"]["kind"] != "bundle_install":
        continue
    act = ((entry.get("body") or {}).get("body") or {}).get("act") or {}
    if act.get("bundle") == sys.argv[1]:
        print(json.dumps(act, sort_keys=True))
' "$bundle"
}

note "install role change: a role-changing update installs only for a holder of $role_change"
note "commit: $(git -C "$repo" rev-parse HEAD); run: ${GITHUB_RUN_ID:-local}/${GITHUB_RUN_ATTEMPT:-1}"
for bin in "${NODE_PROOF_RYEOS_BIN:-$ryeos}" "${NODE_PROOF_RYEOSD_BIN:-$(dirname "$ryeos")/ryeosd}"; do
    [[ -x "$bin" ]] && note "sha256 $(sha256sum -- "$bin" | awk '{print $1}') $(basename "$bin")"
done

# ---------------------------------------------------------------------------
# Setup: np-role in two versions, signed by the development publisher.
# ---------------------------------------------------------------------------
umask 022
make_version() { # VERSION EXTRA-CAPABILITY-OR-EMPTY
    local dir="$work/bundles/$1/$bundle"
    mkdir -p "$dir/.ryeos/node/roles"
    printf 'name: %s\nversion: %s\ndescription: proof\nprovides_kinds: []\nrequires_kinds:\n- role\nuses_kinds: []\n' \
        "$bundle" "$1" >"$dir/.ryeos/manifest.yaml"
    {
        printf 'capabilities:\n  - name: ryeos.execute.service.health/status\n    scope: any\n'
        [[ -n "$2" ]] && printf '  - name: %s\n    scope: any\n' "$2"
        printf 'expiry_required: false\nnotice_before_end_days: 0\ndata_period_days: 0\n'
        printf 'allow_short_notice_end: false\nleaver_role: none\n'
    } >"$dir/.ryeos/node/roles/$role_file"
    chmod 0644 "$dir/.ryeos/manifest.yaml" "$dir/.ryeos/node/roles/$role_file"
    (cd "$repo" && "$sign_dev" "$dir/.ryeos/manifest.yaml" "$dir/.ryeos/node/roles/$role_file") \
        >"$work/sign.out" 2>"$work/sign.err" || die "signing $bundle $1 failed: $(tail -c 800 "$work/sign.err")"
    printf '%s' "$dir"
}
v1="$(make_version 1.0.0 "")"
v2="$(make_version 2.0.0 ryeos.execute.service.bundle/list)"
v1_digest="$(sha256sum -- "$v1/.ryeos/node/roles/$role_file" | cut -c1-64)"
v2_digest="$(sha256sum -- "$v2/.ryeos/node/roles/$role_file" | cut -c1-64)"
note "np-role 1.0.0 role file digest $v1_digest; 2.0.0 role file digest $v2_digest"

# ---------------------------------------------------------------------------
# 0. Two distinct identities; each node installs 1.0.0.
# ---------------------------------------------------------------------------
op1="$(operator_of "$root1")"
op2="$(operator_of "$root2")"
[[ "$op1" =~ ^[0-9a-f]{64}$ && "$op2" =~ ^[0-9a-f]{64}$ ]] || die "a genesis record does not name one full holder"
note "node 1 installer: fp:$op1"
note "node 2 installer: fp:$op2"
[[ "$op1" != "$op2" ]] && pass "0: the two installing keys differ" || fail_check "0: both nodes' installing key is fp:$op1"

installed_role() { printf '%s/.ryeos/bundles/%s/.ryeos/node/roles/%s' "$1" "$bundle" "$role_file"; }
for root in "$root1" "$root2"; do
    stop_node "$root"
    on "$root" bundle install "$bundle" "$v1"
    ((rc == 0)) || die "$(label "$root") refused to install $bundle 1.0.0 (exit $rc): $(tail -c 1500 "$work/err")"
    start_node "$root"
    [[ "$(digest_of "$(installed_role "$root")")" == "$v1_digest" ]] \
        && pass "0: $(label "$root") installed 1.0.0 and its role file is the 1.0.0 file" \
        || fail_check "0: $(label "$root")'s installed role file is not the 1.0.0 file"
done

# ---------------------------------------------------------------------------
# 1. Node 2's operator grant is rewritten without the role-change capability.
# ---------------------------------------------------------------------------
grant2="$root2/.ryeos/node/auth/authorized_keys/$op2.toml"
before_entries="$(log_entries "$root2" | wc -l)"
acts_before="$(install_acts "$root2" | wc -l)"
grant_before="$(digest_of "$grant2")"
stop_node "$root2"
node_pem="$root2/.ryeos/node/identity/private_key.pem"
(umask 077; read_root "$node_pem" >"$work/node2.pem")
read_root "$grant2" >"$work/grant2.toml"
python3 -I - "$work/grant2.toml" "$work/node2.pem" "$work" "$work/grant2.new.toml" "$role_change" <<'PY'
import base64, datetime, hashlib, subprocess, sys, tempfile
source, node_pem, work, path, dropped = sys.argv[1:6]
lines = open(source).read().split("\n")
body = lines[1:] if lines[0].startswith("# ryeos:signed:") else lines
# Drop the one [[capabilities]] table naming the capability, with its subtables.
out, block, blocks = [], None, []
for line in body:
    if line.startswith("[[capabilities]]"):
        block = [line]
        blocks.append(block)
        out.append(block)
    elif block is not None and (line.startswith("[capabilities.") or line.startswith("[[capabilities.") or not line.startswith("[")):
        block.append(line)
    else:
        block = None
        out.append(line)
kept, removed = [], 0
for item in out:
    if isinstance(item, list):
        if any(part.strip() == f'name = "{dropped}"' for part in item):
            removed += 1
            continue
        kept.extend(item)
    else:
        kept.append(item)
if removed != 1:
    sys.exit(f"the grant names {dropped} {removed} times, want once")
text = "\n".join(kept)
der = base64.b64decode("".join(l for l in open(node_pem).read().splitlines() if not l.startswith("-----")))
at = der.find(bytes.fromhex("04220420"))
if at < 0:
    sys.exit("the node key is not an Ed25519 PKCS#8 key")
v1 = bytes.fromhex("302e020100300506032b657004220420") + der[at + 4:at + 36]
pem = f"{work}/node2-v1.pem"
with open(pem, "w") as handle:
    handle.write("-----BEGIN PRIVATE KEY-----\n" + base64.b64encode(v1).decode() + "\n-----END PRIVATE KEY-----\n")
public = subprocess.run(["openssl", "pkey", "-in", pem, "-pubout", "-outform", "DER"],
                        capture_output=True, check=True).stdout[-32:]
node_fp = hashlib.sha256(public).hexdigest()
digest = hashlib.sha256(text.encode()).hexdigest()
stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
signed = hashlib.sha256(f"ryeos-item-line-v1\n{stamp}\n{digest}\n{node_fp}\ned25519\n".encode()).hexdigest()
with tempfile.NamedTemporaryFile(dir=work) as message:
    message.write(signed.encode())
    message.flush()
    signature = subprocess.run(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", pem, "-in", message.name],
                               capture_output=True, check=True).stdout
with open(path, "w") as handle:
    handle.write(f"# ryeos:signed:{stamp}:{digest}:ed25519.{base64.b64encode(signature).decode()}:{node_fp}\n" + text)
PY
rm -f "$work/node2.pem" "$work/node2-v1.pem"
write_root "$work/grant2.new.toml" "$grant2"
grant_after="$(digest_of "$grant2")"
note "node 2 operator grant digest before $grant_before, after $grant_after"
grep -q "$role_change" <(read_root "$grant2") \
    && fail_check "1: node 2's operator grant still names $role_change" \
    || pass "1: node 2's operator grant no longer names $role_change"

# ---------------------------------------------------------------------------
# 2. Still stopped, node 2 refuses the role-changing update, and nothing changes.
# A start refuses an operator grant the log does not hold (node_upgrade_required),
# and recording the rewrite would be a logged act, so the update is tried on the
# stopped node under the rewritten grant, and the grant as the log holds it is
# put back before the node starts again.
# ---------------------------------------------------------------------------
status2="$(timeout 30 "$ryeos" node status --json --app-root "$root2" 2>/dev/null | python3 -I -c '
import json, sys
try:
    doc = json.loads(sys.stdin.read())
except Exception:
    print("unreadable")
    sys.exit(0)
print(next(iter(doc)) if isinstance(doc, dict) and len(doc) == 1 else "unknown")
' || true)"
[[ "$(digest_of "$grant2")" == "$grant_after" ]] || die "node 2's grant file is not the rewritten grant before the update"
on "$root2" bundle install "$bundle" "$v2" --replace
refusal="$(cat "$work/out" "$work/err")"
if [[ "$status2" != Running ]]; then
    note "node 2 is stopped (status $status2): the update is judged by the stopped-node service gate (standalone_authority), which read the rewritten grant file on disk, digest $grant_after"
else
    fail_check "2: node 2 was running when the update was tried, so the refusal is not the stopped-node service gate's"
fi
write_root "$work/grant2.toml" "$grant2"
restored="$(digest_of "$grant2")"
start_node "$root2"
if [[ "$restored" == "$grant_before" ]]; then
    pass "2: the grant put back before the start, digest $restored, equals the logged grant, digest $grant_before"
else
    fail_check "2: the grant put back, digest $restored, is not the logged grant, digest $grant_before"
fi
after_entries="$(log_entries "$root2" | wc -l)"
if log_entries "$root2" | grep -q -e "$grant_after"; then
    fail_check "1: node 2's log records the rewritten grant"
else
    pass "1: node 2's log holds no entry recording the rewrite (no product act narrows an operator's own grant; entries $before_entries before, $after_entries after)"
fi
if ((rc != 0)) && [[ "$refusal" == *completion_root_grant_unrecorded* ]]; then
    pass "2: node 2 refuses the update completion_root_grant_unrecorded: its completion is sealed by the operator's key, whose grant in force the log does not hold"
else
    fail_check "2: node 2's install exited $rc: $(printf '%s' "$refusal" | tail -c 800)"
fi
[[ "$refusal" == *"$grant_after"* ]] \
    && pass "2: the refusal names the rewritten grant's digest $grant_after" \
    || fail_check "2: the refusal does not name the rewritten grant's digest: $(printf '%s' "$refusal" | tail -c 600)"
[[ "$(digest_of "$(installed_role "$root2")")" == "$v1_digest" ]] \
    && pass "2: node 2's installed role file is still the 1.0.0 file" \
    || fail_check "2: node 2's installed role file changed"
acts_after="$(install_acts "$root2" | wc -l)"
((acts_after == acts_before)) \
    && pass "2: node 2's log has no bundle_install entry for the update ($acts_after for $bundle, as before)" \
    || fail_check "2: node 2's log gained $((acts_after - acts_before)) bundle_install entries for $bundle"

# ---------------------------------------------------------------------------
# 3. Node 1 installs the same update, and the logged digests match the files.
# ---------------------------------------------------------------------------
stop_node "$root1"
on "$root1" bundle install "$bundle" "$v2" --replace
((rc == 0)) && pass "3: node 1 installs the update" \
    || fail_check "3: node 1 refused the update (exit $rc): $(tail -c 800 "$work/err")"
start_node "$root1"
installed_digest="$(digest_of "$(installed_role "$root1")")"
[[ "$installed_digest" == "$v2_digest" ]] \
    && pass "3: node 1's installed role file is the 2.0.0 file" \
    || fail_check "3: node 1's installed role file is $installed_digest, not the 2.0.0 file"
logged="$(install_acts "$root1" | tail -n 1)"
note "node 1's last bundle_install act for $bundle: ${logged:0:1200}"
python3 -I - "$logged" "$role_file" "$v1_digest" "$installed_digest" <<'PY' \
    && pass "3: the entry lists $role_file changed, before = the 1.0.0 file's digest, after = the installed file's digest" \
    || fail_check "3: the entry's role digests do not match the files"
import json, sys
act, role, before, after = json.loads(sys.argv[1] or "{}"), sys.argv[2], sys.argv[3], sys.argv[4]
roles = act.get("roles") or []
match = [r for r in roles if r.get("role") == role]
ok = len(match) == 1 and match[0].get("change") == "changed" and match[0].get("before") == before and match[0].get("after") == after
sys.exit(0 if ok else 1)
PY

note "result: $([[ $failed == 0 ]] && echo all claims passed || echo a claim failed)"
exit "$failed"
