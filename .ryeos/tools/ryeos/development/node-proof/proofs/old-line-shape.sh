#!/usr/bin/env bash
# ryeos:signed:2026-12-21T10:44:34Z:3a7c2d4e5bdcd189625762cb8873f5e264c459159c777f441d825a6b44946290:ed25519.Qriz8Qr5wOT0p04/zgD49GsSlgsZemVNu1gzI2kwgu7Vo9Nl7gN28kgn1h46+S5yfNwAJv2Xpv7BVmj5Neo5BQ==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no ryeos authority.
#
# A node installed from the branch loads its shipped bundles and refuses an
# item whose signature line is in the shape before the domain-framed
# envelope. The proof runs `ryeos node doctor` (it must pass), plants a project
# directive whose line carries a bare base64 signature with no algorithm tag,
# launches it and quotes the answer: refused with `signature_malformed`,
# naming the item. It does so under the shipped policy and again under a
# policy that admits unverifiable project directives, because the old shape is
# not a header the node can read at all, so the admit does not reach it.
#
# Runs against node 1 of the node-proof workflow. Reads NODE_PROOF_1_APP_ROOT,
# NODE_PROOF_1_WORK, NODE_PROOF_RYEOS and NODE_PROOF_LOGS. Writes its transcript
# to $NODE_PROOF_LOGS/old-line-shape.txt.

set -euo pipefail
export LC_ALL=C

app_root="${NODE_PROOF_1_APP_ROOT:?NODE_PROOF_1_APP_ROOT is not set}"
work="${NODE_PROOF_1_WORK:?NODE_PROOF_1_WORK is not set}"
ryeos="${NODE_PROOF_RYEOS:?NODE_PROOF_RYEOS is not set}"
logs="${NODE_PROOF_LOGS:?NODE_PROOF_LOGS is not set}"
[[ -x "$ryeos" ]] || { printf 'no ryeos binary at %s\n' "$ryeos" >&2; exit 2; }
here="$(cd "$(dirname "$0")" && pwd)"
transcript="$logs/old-line-shape.txt"
: >"$transcript"

failed=0
note() { printf '%s\n' "$*" | tee -a "$transcript"; }
pass() { note "PASS $*"; }
fail_check() { note "FAIL $*"; failed=1; }
op() { RYEOS_APP_ROOT="$app_root" timeout 300 "$ryeos" "$@" </dev/null; }

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

note "old line shape proof"
note "ryeos: $("$ryeos" --version 2>&1 | head -n 1)"

# 1. The node loads every shipped bundle: the doctor reports no failed check.
if op node doctor --app-root "$app_root" >"$tmp/doctor.out" 2>&1; then
    pass "1. ryeos node doctor passes: every shipped bundle loads, no failed signature check"
else
    sed 's/^/    /' "$tmp/doctor.out" | cut -c1-400 | head -n 20 | tee -a "$transcript" >/dev/null
    fail_check "1. ryeos node doctor failed"
fi

# 2. A directive whose line is in the old shape.
project="$work/proof-project"
mkdir -p "$project/.ryeos/directives/proof"
python3 -I - "$project/.ryeos/directives/proof/old.md" <<'PY'
import base64, hashlib, sys
body = (
    "---\nname: old\ncategory: \"proof\"\ndescription: \"old line shape proof\"\n"
    "model:\n  tier: general\n---\nSay done.\n"
)
digest = hashlib.sha256(body.encode()).hexdigest()
signature = base64.b64encode(bytes([0xA7]) * 64).decode()
fingerprint = "ab" * 32
header = f"<!-- ryeos:signed:2026-12-05T00:00:00Z:{digest}:{signature}:{fingerprint} -->\n"
open(sys.argv[1], "w").write(header + body)
PY
note "planted $project/.ryeos/directives/proof/old.md (signature field is bare base64, no algorithm tag)"

launch() {
    local label="$1" out="$tmp/launch-$1.txt" rc=0
    op execute directive:proof/old --project "$project" >"$out" 2>&1 || rc=$?
    note "launch ($label): exit $rc" >&2
    sed 's/^/    /' "$out" | cut -c1-600 | head -n 12 | tee -a "$transcript" >/dev/null
    printf '%s' "$out"
}

check_refused() {
    local label="$1" out="$2"
    if grep -q 'signature_malformed' "$out" && grep -q 'proof/old' "$out"; then
        pass "$label the old-shape directive is refused signature_malformed, naming proof/old"
    else
        fail_check "$label the old-shape directive was not refused signature_malformed naming proof/old"
    fi
}

out="$(launch shipped)"
check_refused "2." "$out"

# 3. Under a policy that admits unverifiable project directives it is refused the same.
printf '{"schema": 1, "admit": {"directive": ["untrusted_project"]}}\n' >"$tmp/admit.json"
"$here/../lib/policy-restart.sh" --ryeos "$ryeos" --app-root "$app_root" --section launch_trust \
    --source "$tmp/admit.json" --work "$work" >"$tmp/apply-admit.json"
note "policy-apply launch_trust (admit directive): $(tr -d '\n' <"$tmp/apply-admit.json" | cut -c1-400)"
out="$(launch admitted)"
check_refused "3." "$out"

printf '{"schema": 1, "admit": {}}\n' >"$tmp/restore.json"
"$here/../lib/policy-restart.sh" --ryeos "$ryeos" --app-root "$app_root" --section launch_trust \
    --source "$tmp/restore.json" --work "$work" >"$tmp/apply-restore.json"
note "policy-apply launch_trust (admit {}): $(tr -d '\n' <"$tmp/apply-restore.json" | cut -c1-400)"

if ((failed)); then
    note "old line shape proof FAILED"
    exit 1
fi
note "old line shape proof passed"
