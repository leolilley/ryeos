#!/usr/bin/env bash
# ryeos:signed:2026-12-25T12:34:45Z:755dd2a82ddc7b0e2aed79c031a33d31b219d5e8f34b207550d30fc45d1adb90:ed25519.tmCaqgXB+iXF9GwbmcpTWcyE9nNWS56V2hjcztSqlJP9c5scxxozCCPd5abcHTvGH3jEgB+YTZOzNuJfJFRDAQ==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no ryeos authority.
#
# The `launch_trust` node policy admission for directives, on a real node. A
# project directive carries a well-formed signature line under a fingerprint
# no store holds, random signature bytes and the correct hash of its body. The
# proof launches it five times and quotes each answer:
#   1. under the shipped policy (admits nothing): refused effective_trust_refused;
#   2. after `ryeos node policy-apply launch_trust` admits directives: the
#      launch passes the trust gate and reaches the later refusal
#      required_secret_missing (the node holds no model key, so nothing is
#      spent), and the doctor row launch_trust_admit is OK and says a second writer of
#      the project tree is not checked;
#   3. after another key is authorized: refused with
#      launch_trust_admit_ended_foreign_grant, and the doctor row FAILS naming
#      `admit: {}` as the restore;
#   4. after the section is restored to `admit: {}`: refused effective_trust_refused
#      again, and the doctor row is not applicable.
# Item 2's evidence for the recording node (the operator is the only party that
# has acted on it) is read from the node's own records at each step.
#
# Runs against node 1 of the node-proof workflow. Reads NODE_PROOF_1_APP_ROOT,
# NODE_PROOF_1_WORK, NODE_PROOF_RYEOS and NODE_PROOF_LOGS. Writes its transcript
# to $NODE_PROOF_LOGS/d39-launch-trust.txt.

set -euo pipefail
export LC_ALL=C

app_root="${NODE_PROOF_1_APP_ROOT:?NODE_PROOF_1_APP_ROOT is not set}"
work="${NODE_PROOF_1_WORK:?NODE_PROOF_1_WORK is not set}"
ryeos="${NODE_PROOF_RYEOS:?NODE_PROOF_RYEOS is not set}"
logs="${NODE_PROOF_LOGS:?NODE_PROOF_LOGS is not set}"
[[ -x "$ryeos" ]] || { printf 'no ryeos binary at %s\n' "$ryeos" >&2; exit 2; }
here="$(cd "$(dirname "$0")" && pwd)"
transcript="$logs/d39-launch-trust.txt"
: >"$transcript"

failed=0
note() { printf '%s\n' "$*" | tee -a "$transcript"; }
pass() { note "PASS $*"; }
fail_check() { note "FAIL $*"; failed=1; }
op() { RYEOS_APP_ROOT="$app_root" timeout 300 "$ryeos" "$@" </dev/null; }

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

note "D-39 launch_trust admission proof"
note "ryeos: $("$ryeos" --version 2>&1 | head -n 1)"

# The project and its forged-header directive.
project="$work/proof-project"
mkdir -p "$project/.ryeos/directives/proof"
python3 -I - "$project/.ryeos/directives/proof/draft.md" <<'PY'
import base64, hashlib, sys
body = (
    "---\nname: draft\ncategory: \"proof\"\ndescription: \"launch trust proof draft\"\n"
    "model:\n  tier: general\n---\nSay done.\n"
)
digest = hashlib.sha256(body.encode()).hexdigest()
signature = "ed25519." + base64.b64encode(bytes([0xA7]) * 64).decode()
fingerprint = "ab" * 32
header = f"<!-- ryeos:signed:2026-12-05T00:00:00Z:{digest}:{signature}:{fingerprint} -->\n"
open(sys.argv[1], "w").write(header + body)
PY
note "planted $project/.ryeos/directives/proof/draft.md (header fingerprint ab x32, signature bytes 0xA7 x64, correct body hash)"

# The doctor row, as JSON the row's status and detail, or the text line.
doctor_row() {
    op node doctor --app-root "$app_root" --json >"$tmp/doctor.out" 2>"$tmp/doctor.err" || true
    python3 -I - "$tmp/doctor.out" "$tmp/doctor.err" <<'PY'
import json, sys

def find(node):
    if isinstance(node, dict):
        if node.get("name") == "launch_trust_admit":
            return node
        for value in node.values():
            found = find(value)
            if found is not None:
                return found
    elif isinstance(node, list):
        for value in node:
            found = find(value)
            if found is not None:
                return found
    return None

for path in sys.argv[1:]:
    text = open(path).read()
    try:
        row = find(json.loads(text))
    except ValueError:
        row = None
    if row is not None:
        print(json.dumps(row, sort_keys=True))
        raise SystemExit(0)
    for line in text.splitlines():
        if "launch_trust_admit" in line:
            print(line.strip())
            raise SystemExit(0)
print("no launch_trust_admit row in the doctor output")
PY
}

launch() {
    local label="$1" out="$tmp/launch-$1.txt" rc=0
    op execute directive:proof/draft --project "$project" >"$out" 2>&1 || rc=$?
    note "launch ($label): exit $rc" >&2
    sed 's/^/    /' "$out" | cut -c1-600 | head -n 12 | tee -a "$transcript" >/dev/null
    printf '%s' "$out"
}

# Evidence for the premise, read from the node's own records.
premise() {
    local tokens principals grants
    tokens="$({ find "$app_root/.ryeos/node/admission/tokens" -maxdepth 1 -type f 2>/dev/null || true; } | wc -l)"
    principals="$({ find "$app_root/.ryeos/node/trust/principals" -type f 2>/dev/null || true; } | wc -l)"
    grants="$({ find "$app_root/.ryeos/node/auth/authorized_keys" -maxdepth 1 -name '*.toml' -type f 2>/dev/null || true; } | wc -l)"
    note "premise ($1): admission token files $tokens; principal files $principals; authorized-key grants $grants (the operator's own is expected); second writer of the project tree: not checked"
}

# 1. The shipped policy.
premise "shipped policy"
row="$(doctor_row)"
note "doctor row (shipped policy): $row"
out="$(launch shipped)"
if grep -q 'effective_trust_refused' "$out"; then
    pass "1. under the shipped policy the forged-header directive is refused effective_trust_refused"
else
    fail_check "1. the forged-header directive was not refused effective_trust_refused under the shipped policy"
fi

# 2. The operator admits directives.
printf '{"schema": 1, "admit": {"directive": ["untrusted_project"]}}\n' >"$tmp/admit.json"
"$here/../lib/policy-restart.sh" --ryeos "$ryeos" --app-root "$app_root" --section launch_trust \
    --source "$tmp/admit.json" --work "$work" >"$tmp/apply-admit.json"
note "policy-apply launch_trust (admit directive): $(tr -d '\n' <"$tmp/apply-admit.json" | cut -c1-400)"
premise "admit applied"
row="$(doctor_row)"
note "doctor row (admit applied): $row"
if printf '%s' "$row" | grep -q '"status": "ok"\|"status":"ok"' && printf '%s' "$row" | grep -q 'second writer'; then
    pass "2. the doctor row is OK and says a second writer of the project tree is not checked"
else
    fail_check "2. the doctor row is not OK or does not name the unchecked second writer"
fi
out="$(launch admitted)"
if grep -q 'effective_trust' "$out"; then
    fail_check "2. the admitted forged-header directive was still refused by the trust gate"
elif grep -q '"code":"required_secret_missing"' "$out" && grep -q "required secret missing for 'directive:proof/draft'" "$out"; then
    pass "2. the trust gate lets the forged-header directive through: the launch reaches required_secret_missing for it"
else
    fail_check "2. the admitted launch did not reach required_secret_missing, so passing the trust gate is not shown"
fi

# 3. A grant for another key exists: the admission ends.
openssl genpkey -algorithm ed25519 -out "$tmp/other.pem" 2>/dev/null
other_pub="$(openssl pkey -in "$tmp/other.pem" -pubout -outform DER 2>/dev/null | tail -c 32 | base64 -w0)"
op authorize-key --custody file --public-key "ed25519:$other_pub" --label d39-end \
    --scopes ryeos.execute.service.threads/list >"$tmp/grant.json"
note "authorize-key for another key: $(tr -d '\n' <"$tmp/grant.json" | cut -c1-300)"
premise "another key granted"
row="$(doctor_row)"
note "doctor row (another key granted): $row"
if printf '%s' "$row" | grep -q 'launch_trust_admit_ended_foreign' && printf '%s' "$row" | grep -q 'admit: {}'; then
    pass "3. the doctor row fails with launch_trust_admit_ended_foreign_grant and names admit: {} as the restore"
else
    fail_check "3. the doctor row does not name the ended admission and its restore"
fi
out="$(launch ended)"
if grep -q 'launch_trust_admit_ended_foreign' "$out" && grep -q 'effective_trust_refused' "$out"; then
    pass "3. the launch is refused effective_trust_refused naming launch_trust_admit_ended_foreign_grant"
else
    fail_check "3. the launch after the grant was not refused with the end reason"
fi

# 4. Restore the section.
printf '{"schema": 1, "admit": {}}\n' >"$tmp/restore.json"
"$here/../lib/policy-restart.sh" --ryeos "$ryeos" --app-root "$app_root" --section launch_trust \
    --source "$tmp/restore.json" --work "$work" >"$tmp/apply-restore.json"
note "policy-apply launch_trust (admit {}): $(tr -d '\n' <"$tmp/apply-restore.json" | cut -c1-400)"
row="$(doctor_row)"
note "doctor row (restored): $row"
if printf '%s' "$row" | grep -q '"status": "n/a"'; then
    pass "4. the doctor row is not applicable once admit is {}"
else
    fail_check "4. the doctor row is not NA after restoring admit {}"
fi
out="$(launch restored)"
if grep -q 'effective_trust_refused' "$out"; then
    pass "4. after the restore the forged-header directive is refused effective_trust_refused"
else
    fail_check "4. the forged-header directive was not refused after the restore"
fi

if ((failed)); then
    note "D-39 proof FAILED"
    exit 1
fi
note "D-39 proof passed"
