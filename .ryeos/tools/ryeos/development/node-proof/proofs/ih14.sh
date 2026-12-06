#!/usr/bin/env bash
# ryeos:signed:2026-12-04T11:58:33Z:c5f23b7a443e43383fb731786f4ff7d0703c172f0a367ae6f9163bef8bd4b1e8:Ah5HSDTw6KAl+Kx/juEYrfSu9G6NPd5V7DAws3qdKzza5OmbdDi9XihNnK9kh4F0lVs3dALwvfLFKhqEgKArAg==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# A member on a real hosted node (IH-14 (4), which also carries IH-15's node
# proof). Node 1 runs the member profile on the hosted host class. The proof
# shows, in order:
#
#   (f) the run: commit, run id, and the sha256 of every binary used;
#   (b) member init refuses an ephemeral (tmpfs) app root and creates no key,
#       while node 1's own root passed the same durable-root check at init;
#   (d) the operator installs a `member` class with the signed, stopped-node
#       `ryeos node policy-apply membership`; its receipt and signer are
#       printed, and after the restart the capability report's policy
#       generation has changed;
#   (a) the capability report names the hosted host class and member profile;
#   (c) a key the proof makes is admitted by an operator-minted token and the
#       real `ryeos admission claim`, into class `member`, with no launch
#       capability among the scopes the node granted;
#   (e) that member's launch of a tool is refused 403 with the code the node
#       sends, `missing_required_capability`, and the operator's launch of the
#       same tool on the same node succeeds.
#
# Reads NODE_PROOF_1_BIND, NODE_PROOF_1_APP_ROOT, NODE_PROOF_RYEOS and
# NODE_PROOF_LOGS. Writes its transcript to $NODE_PROOF_LOGS/ih14.txt.

set -euo pipefail
export LC_ALL=C

bind="${NODE_PROOF_1_BIND:?NODE_PROOF_1_BIND is not set}"
app_root="${NODE_PROOF_1_APP_ROOT:?NODE_PROOF_1_APP_ROOT is not set}"
ryeos="${NODE_PROOF_RYEOS:?NODE_PROOF_RYEOS is not set}"
logs="${NODE_PROOF_LOGS:?NODE_PROOF_LOGS is not set}"
[[ -x "$ryeos" ]] || { printf 'no ryeos binary at %s\n' "$ryeos" >&2; exit 2; }
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(git -C "$here" rev-parse --show-toplevel)"
transcript="$logs/ih14.txt"
: >"$transcript"

note() { printf '%s\n' "$*" | tee -a "$transcript"; }

failed=0
pass() { note "PASS $*"; }
fail_check() { note "FAIL $*"; failed=1; }

work="$(mktemp -d)"
ephemeral=""
# Cleanup never decides the outcome. The ephemeral init ran as the node's
# user (root under the hosted shim), so its tree may need sudo to remove.
cleanup() {
    rm -rf "$work" 2>/dev/null || true
    if [[ -n "$ephemeral" ]]; then
        rm -rf "$ephemeral" 2>/dev/null || sudo -n rm -rf "$ephemeral" 2>/dev/null || true
    fi
}
trap cleanup EXIT

# The operator's CLI: the node's own app root, the operator key it holds.
op() { RYEOS_APP_ROOT="$app_root" timeout 300 "$ryeos" "$@" </dev/null; }

# The signed capability report the node wrote at its last start.
report_field() {
    local report
    report="$(find "$app_root" -name node-capability-report.json -type f | head -n 1)"
    [[ -n "$report" ]] || { printf 'no capability report under %s\n' "$app_root" >&2; return 1; }
    python3 -I - "$report" "$1" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1]))
for key in ("report", "body", "payload"):
    if isinstance(doc, dict) and "composition" not in doc and isinstance(doc.get(key), dict):
        doc = doc[key]
value = doc
for part in sys.argv[2].split("."):
    value = value[part]
print(value if isinstance(value, str) else json.dumps(value, sort_keys=True))
PY
}

note "IH-14 (4) member proof (carries IH-15's node proof)"

# (f) What ran.
note "(f) commit: $(git -C "$repo" rev-parse HEAD)"
note "(f) run: ${GITHUB_RUN_ID:-local}/${GITHUB_RUN_ATTEMPT:-1} ${GITHUB_REPOSITORY:-}"
for bin in "${NODE_PROOF_RYEOS_BIN:-$ryeos}" "${NODE_PROOF_RYEOSD_BIN:-$(dirname "$ryeos")/ryeosd}"; do
    [[ -x "$bin" ]] && note "(f) sha256 $(sha256sum -- "$bin" | awk '{print $1}') $(basename "$bin")"
done
note "(f) ryeos: $("$ryeos" --version 2>&1 | head -n 1)"
note "node: $bind ($app_root)"

# (b) The durable-root check, both ways. Node 1 was initialised on its root
# by node-up with --node-profile member, which init refuses unless the root
# is proven durable; its substrate identity records what it was given.
note "(b) node 1 app root filesystem: $(stat -f -c %T "$app_root")"
note "(b) node 1 substrate identity: $(python3 -I -c '
import json, sys
d = json.load(open(sys.argv[1]))
print(json.dumps({k: d.get(k) for k in ("node_profile", "host_class")}, sort_keys=True))
' "$app_root/.ryeos/node/substrate-identity.json" 2>/dev/null || echo unreadable)"
[[ -d /dev/shm ]] || { fail_check "(b) no /dev/shm on this runner for the ephemeral root"; }
if [[ -d /dev/shm ]]; then
    ephemeral="$(mktemp -d /dev/shm/ih14-ephemeral.XXXXXX)"
    note "(b) ephemeral root: $ephemeral on $(stat -f -c %T "$ephemeral")"
    rc=0
    # A platform unlock source outside the ephemeral root: init refuses to
    # start without one, and this check is about the storage refusal after it.
    ephemeral_unlock="$work/ephemeral-unlock"
    (umask 077 && head -c 48 /dev/urandom | od -An -tx1 | tr -d ' \n' >"$ephemeral_unlock")
    timeout 300 "$ryeos" init --non-interactive --app-root "$ephemeral/node" \
        --platform-unlock-file "$ephemeral_unlock" \
        --source "$repo/bundles" --trust-file "$repo/bundles/.ryeos/PUBLISHER_TRUST.toml" \
        --substrate-image-digest "sha256:$(sha256sum -- "$ryeos" | awk '{print $1}')" \
        --substrate-protocol 1 --node-profile member --host-class hosted \
        --bind 127.0.0.1:1 >"$work/ephemeral-init.log" 2>&1 </dev/null || rc=$?
    sed 's/^/    /' "$work/ephemeral-init.log" >>"$transcript"
    if ((rc != 0)) && grep -q "profile member requires storage:durable_root" "$work/ephemeral-init.log"; then
        pass "(b) member init on tmpfs refused: profile member requires storage:durable_root (exit $rc)"
    else
        fail_check "(b) member init on tmpfs was not refused for storage:durable_root (exit $rc)"
    fi
    if find "$ephemeral" -name private_key.pem | grep -q .; then
        fail_check "(b) the refused init left a private key behind"
    else
        pass "(b) the refused init created no key"
    fi
fi

# (d) The class, installed by the operator's signed policy-apply.
generation_before="$(report_field composition.policy_generation)"
note "(d) policy generation before: $generation_before"
member_scopes="ryeos.execute.service.threads/list,ryeos.execute.service.threads/get,ryeos.execute.service.projects/list"
python3 -I - "$member_scopes" >"$work/membership.json" <<'PY'
import json, sys
scopes = sys.argv[1].split(",")
print(json.dumps({"schema": 2, "classes": {"member": {
    "admitted_through": ["admission_token"],
    "scope_ceiling": scopes,
    "surfaces": ["surface:ryeos/ui/member-home"],
    "execute_allowlist": [],
    "runtime_cap_bundles_reviewed": [],
    "interpreter_products": [],
    "quotas": {"sessions": 2, "requests_per_minute": 60, "max_request_bytes": 1048576,
               "max_response_bytes": 1048576, "enrolled_keys": 3, "storage_bytes": None,
               "live_threads": 0, "schedules": 0, "provider_contacts_per_day": 0},
    "lifetime": {"session_sliding_days": 7, "retention_days_after_last_renewal": 90,
                 "purge_after_retention": True},
    "directory_listed_by_default": False,
    "self_enrolment": {"enabled": False},
    "owner_head_statements": "not_required",
    "record_self_extension": "not_allowed",
}}}, sort_keys=True))
PY
note "(d) membership policy: $(cat "$work/membership.json")"
"$here/../lib/policy-restart.sh" --ryeos "$ryeos" --app-root "$app_root" \
    --work "${NODE_PROOF_1_WORK:-$(cd "$app_root/.." && pwd)}" \
    --section membership --source "$work/membership.json" >"$work/apply.json"
note "(d) applied: $(cat "$work/apply.json")"
note "(d) receipt $(python3 -I -c 'import json,sys; d=json.load(sys.stdin); print(d["receipt"], "signer", d["signer_fingerprint"])' <"$work/apply.json")"
generation_after="$(report_field composition.policy_generation)"
note "(d) policy generation after: $generation_after"
if [[ -n "$generation_after" && "$generation_after" != "$generation_before" ]]; then
    pass "(d) the policy generation changed across the apply"
else
    fail_check "(d) the policy generation did not change across the apply"
fi

# (a) The host class and profile the node records.
host_class="$(report_field composition.host_class)"
profile="$(report_field composition.profile)"
note "(a) capability report composition: host_class=$host_class profile=$profile"
[[ "$host_class" == hosted ]] && pass "(a) host class hosted" || fail_check "(a) host class is '$host_class', not hosted"
[[ "$profile" == member ]] && pass "(a) profile member" || fail_check "(a) profile is '$profile', not member"

# (c) A key the proof makes, admitted by the real claim verb.
openssl genpkey -algorithm ed25519 -out "$work/person.pem" 2>/dev/null
chmod 600 "$work/person.pem"
op admission-token --class local_client --membership-class member \
    --scopes "$member_scopes" --label ih14-person --ttl-secs 600 >"$work/token.json"
note "(c) token minted for class $(python3 -I -c 'import json,sys; d=json.load(sys.stdin); print(d["class"], "membership", d["membership_class"])' <"$work/token.json")"
RYEOS_APP_ROOT="$app_root" RYEOS_CLIENT_KEY="$work/person.pem" timeout 120 \
    "$ryeos" admission claim --token-file "$work/token.json" >"$work/claim.json" </dev/null
note "(c) claim answer: $(cat "$work/claim.json")"
python3 -I - "$work/claim.json" >"$work/claim-check.txt" <<'PY' || true
import json, sys
claim = json.load(open(sys.argv[1]))
launch = [s for s in claim.get("scopes", []) if s.split(".")[:3] in (
    ["ryeos", "execute", "tool"], ["ryeos", "execute", "directive"], ["ryeos", "execute", "graph"])
    or s in ("*", "ryeos.*", "ryeos.execute.*")]
print("admitted" if claim.get("admitted") is True else "not-admitted")
print("class", claim.get("principal_class"))
print("launch-scopes", ",".join(launch) or "none")
PY
cat "$work/claim-check.txt" >>"$transcript"
grep -qx admitted "$work/claim-check.txt" && pass "(c) the person's key was admitted" \
    || fail_check "(c) the claim did not admit the key"
grep -qx "launch-scopes none" "$work/claim-check.txt" \
    && pass "(c) the granted scopes hold no launch capability" \
    || fail_check "(c) the granted scopes hold a launch capability"

# (e) The member's launch is refused, typed; the operator's succeeds.
tool="tool:ryeos/core/identity/public_key"
rc=0
RYEOS_APP_ROOT="$app_root" RYEOS_CLIENT_KEY="$work/person.pem" timeout 120 \
    "$ryeos" execute "$tool" --no-project >"$work/member-launch.out" 2>"$work/member-launch.err" </dev/null || rc=$?
sed 's/^/    /' "$work/member-launch.err" >>"$transcript"
code="$(python3 -I - "$work/member-launch.err" <<'PY'
import json, re, sys
text = open(sys.argv[1]).read()
match = re.search(r"HTTP (\d{3}): (\{.*\})", text)
if not match:
    print("- -")
else:
    body = json.loads(match.group(2))
    print(match.group(1), body.get("error_code", "-"))
PY
)"
if [[ "$code" == "403 missing_required_capability" ]] && ((rc != 0)); then
    pass "(e) the member's launch of $tool was refused: $code (exit $rc)"
else
    fail_check "(e) the member's launch: got '$code' (exit $rc), want '403 missing_required_capability'"
fi
rc=0
op execute "$tool" --no-project >"$work/operator-launch.out" 2>"$work/operator-launch.err" || rc=$?
if ((rc == 0)); then
    pass "(e) the operator's launch of $tool succeeded"
else
    sed 's/^/    /' "$work/operator-launch.err" >>"$transcript"
    fail_check "(e) the operator's launch of $tool failed (exit $rc)"
fi

if ((failed)); then
    note "IH-14 (4) proof FAILED"
    exit 1
fi
note "IH-14 (4) proof passed"
