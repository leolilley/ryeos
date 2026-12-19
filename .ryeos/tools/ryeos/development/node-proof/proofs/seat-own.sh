#!/usr/bin/env bash
# ryeos:signed:2026-12-18T16:24:20Z:e204b53afce33c5a5a02f98f869a990ffbabd2f839d862828e8a4cb94f95b35a:ed25519.9m9IQa+ldY9ld7Bo0W4ymInzFI3Efkx6lbh8RjwD2WGEz5GEJMhKcmnJvA+2wpQRPV6uneu3wW8bN0oNRyJMCg==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# The UI's project list, called directly on a real node, is judged by the
# one check with its owner, not by being the node's operator:
#   1. a person identity whose role gives the list's capability at scope own
#      (admitted by token, role `member`) is admitted and sees the projects
#      of its own seat registry, and none of the operator's;
#   2. the operator sees its own project and not the person's;
#   3. an identity whose grant lacks the capability is refused with the code
#      that names the missing capability.
# A person's seat registry is planted as a file in its hosted space: adding a
# project root to a seat stays the operator's act.
#
# Reads NODE_PROOF_1_BIND, NODE_PROOF_1_APP_ROOT, NODE_PROOF_RYEOS and
# NODE_PROOF_LOGS. Writes its transcript to $NODE_PROOF_LOGS/seat-own.txt.

set -euo pipefail
export LC_ALL=C

bind="${NODE_PROOF_1_BIND:?NODE_PROOF_1_BIND is not set}"
app_root="${NODE_PROOF_1_APP_ROOT:?NODE_PROOF_1_APP_ROOT is not set}"
ryeos="${NODE_PROOF_RYEOS:?NODE_PROOF_RYEOS is not set}"
logs="${NODE_PROOF_LOGS:?NODE_PROOF_LOGS is not set}"
[[ -x "$ryeos" ]] || { printf 'no ryeos binary at %s\n' "$ryeos" >&2; exit 2; }
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(git -C "$here" rev-parse --show-toplevel)"
transcript="$logs/seat-own.txt"
: >"$transcript"

note() { printf '%s\n' "$*" | tee -a "$transcript"; }
failed=0

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
# shellcheck source=../lib/member.sh
. "$here/../lib/member.sh"

list="ui/ryeos-ui/projects/list"
add="ui/ryeos-ui/projects/add"
direct="ryeos.execute.service.node/locality"

note "seat own: the UI project list judged by capability and owner on a real node"
note "commit: $(git -C "$repo" rev-parse HEAD); run: ${GITHUB_RUN_ID:-local}/${GITHUB_RUN_ATTEMPT:-1}"
note "node: $bind ($app_root)"

op() { RYEOS_APP_ROOT="$app_root" timeout 120 "$ryeos" "$@" </dev/null; }

# The hosted space of the identity a freshly admitted key acts for: its solo
# principal, whose id is the SHA-256 of the key's inception record.
space_of() {
    local fp
    fp="$(openssl pkey -in "$work/$1.pem" -pubout -outform DER 2>/dev/null | tail -c 32 | sha256sum | cut -c1-64)"
    python3 -I - "$fp" "$app_root" <<'PY'
import hashlib, sys
fp, app_root = sys.argv[1:3]
inception = f'{{"key_fingerprint":"{fp}","kind":"key","schema":"ryeos/principal-inception/v1"}}'
print(f"{app_root}/.ryeos/principals/pid-v1-{hashlib.sha256(inception.encode()).hexdigest()}/space")
PY
}

# roots_of ANSWER: the roots a project list answer names, one per line.
roots_of() {
    python3 -I -c '
import json, sys
status, _, body = sys.stdin.read().partition(" ")
for project in json.loads(body).get("projects", []) if status == "200" else []:
    print(project.get("root", ""))
' <<<"$1"
}

check() {
    if [[ "$2" == yes ]]; then note "PASS $1"; else note "FAIL $1"; failed=1; fi
}

mkdir -p "$work/operator-project" "$work/person-project"
operator_root="$(cd "$work/operator-project" && pwd -P)"
person_root="$(cd "$work/person-project" && pwd -P)"

member_role "$direct,ryeos.execute.service.$list@own"
make_key person
admit_member person "$direct"
make_key other
op authorize-client --custody file --public-key "$(public_key_b64 other)" \
    --scopes "$direct" --label seat-own-other \
    >"$work/other.grant.json" 2>"$work/other.grant.err" \
    || { note "FAIL authorizing the other key: $(tail -c 400 "$work/other.grant.err")"; exit 1; }

added="$(as_key operator "$add" "{\"root\":\"$operator_root\",\"name\":\"operator-project\"}")"
check "the operator adds its project (${added:0:200})" "$([[ "${added%% *}" == 200 ]] && echo yes || echo no)"

space="$(space_of person)"
mkdir -p "$space/.ryeos/config"
cat >"$space/.ryeos/config/projects.yaml" <<YAML
version: 1
projects:
  - local_id: prj_person
    name: person-project
    root: $person_root
    added_at: "2026-12-18T00:00:00Z"
    tags: []
YAML
note "the person's seat registry planted at $space"

person="$(as_key person "$list" '{}')"
note "person: ${person:0:400}"
person_roots="$(roots_of "$person")"
check "the person (scope own) is admitted" "$([[ "${person%% *}" == 200 ]] && echo yes || echo no)"
check "the person sees its own project" "$(grep -qxF "$person_root" <<<"$person_roots" && echo yes || echo no)"
check "the person does not see the operator's project" "$(grep -qxF "$operator_root" <<<"$person_roots" && echo no || echo yes)"

operator="$(as_key operator "$list" '{}')"
note "operator: ${operator:0:400}"
operator_roots="$(roots_of "$operator")"
check "the operator sees its own project" "$(grep -qxF "$operator_root" <<<"$operator_roots" && echo yes || echo no)"
check "the operator does not see the person's project" "$(grep -qxF "$person_root" <<<"$operator_roots" && echo no || echo yes)"

other="$(as_key other "$list" '{}')"
note "other: ${other:0:400}"
check "a key without the capability is refused, naming it" \
    "$([[ "${other%% *}" == 403 && "$other" == *"$list"* ]] && echo yes || echo no)"

if ((failed)); then
    note "seat own: FAILED"
    exit 1
fi
note "seat own: all checks passed"
