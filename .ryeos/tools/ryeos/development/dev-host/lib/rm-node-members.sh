#!/usr/bin/env bash
# ryeos:signed:2026-12-18T16:24:18Z:385928ddce020c0a41257536ec661f6025f4c447fe02bb9d4d346158904bae1e:ed25519.ZJtsx7y4DG3w2bUIh/8bRiMOl2GOGhOSZIj48fiXa4kTqNS6mSAo6LtlFmPd3Qj13pKUxYwD+j9OtVFyfYAxBA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked host helper in the development bundle; lib/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# rm-node-members.sh: the registered-test-key check for rm-node-down.sh,
# sourced by it.
#
#   registry_fingerprints <registry>
#     Reads the registered test keys: the first Markdown table in <registry>
#     whose header is exactly `| Role | Fingerprint | Admitting node track |`.
#     Prints one fingerprint per row; a row that does not parse, a role other
#     than roadmap-operator, test-person or test-stranger, or a fingerprint
#     that is not 64 lowercase hex characters is refused naming the line
#     (exit 4); no such table returns 3.
#
#   members_check <authorized-keys-dir> <registry>
#     For every grant in the node's authorized-keys directory whose
#     `[issued] evidence` is `admission:<hash>` (a key an admission token
#     admitted), prints one
#     line `token <hash> principal_class <class> key <fingerprint>` and checks
#     the key against the registry. Returns 0 when every admitted key is
#     registered (a node with no token-admitted key passes), 5 and names each
#     unregistered key when any is not, 4 for a grant file that does not parse.
#     Grants not issued by a token (the operator's own) are never judged here.

registry_fingerprints() {
    python3 -I -c '
import re, sys
registry = sys.argv[1]
header = ["Role", "Fingerprint", "Admitting node track"]
roles = {"roadmap-operator", "test-person", "test-stranger"}
lines = open(registry, encoding="utf-8").read().split("\n")
def cells(line):
    return [c.strip() for c in line.strip().strip("|").split("|")]
start = next((i for i, l in enumerate(lines) if l.strip().startswith("|") and cells(l) == header), None)
if start is None:
    sys.exit(3)
for number in range(start + 3, len(lines) + 1):
    line = lines[number - 1]
    if not line.strip().startswith("|"):
        break
    row = cells(line)
    if len(row) != 3 or row[0] not in roles or not re.fullmatch(r"[0-9a-f]{64}", row[1]):
        print(f"{registry}:{number}: not a registered test key row", file=sys.stderr)
        sys.exit(4)
    print(row[1])
' "$1"
}

members_check() {
    local known rc=0
    known="$(registry_fingerprints "$2")" || rc=$?
    if (( rc != 0 )); then
        echo "rm-node-members: the key registry $2 is unusable (exit $rc)" >&2
        return "$rc"
    fi
    python3 -I -c '
import re, sys, tomllib
from pathlib import Path
auth, registry = Path(sys.argv[1]), sys.argv[2]
known = set(sys.argv[3].split())
bad = []
for path in sorted(auth.glob("*.toml")):
    try:
        grant = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        print(f"{path}: grant does not parse: {error}", file=sys.stderr)
        sys.exit(4)
    issued = grant.get("issued", {})
    by = issued.get("evidence", "") if isinstance(issued, dict) else ""
    if not isinstance(by, str) or not by.startswith("admission:"):
        continue
    key = grant.get("fingerprint", "")
    token = by.split(":", 1)[1]
    klass = grant.get("principal_class", "?")
    print(f"token {token} principal_class {klass} key {key}")
    if key not in known:
        bad.append(key)
if bad:
    for key in bad:
        print(f"unregistered key {key}: not in {registry}", file=sys.stderr)
    sys.exit(5)
' "$1" "$2" "$known"
}

# record_test_key REGISTRY ROLE FINGERPRINT TRACK: one registry row per key and
# admitting node; a row already present is left as it is.
record_test_key() {
    local registry=$1 role=$2 fingerprint=$3 track=$4
    grep -qxF -- "| $role | $fingerprint | $track |" "$registry" && return 0
    python3 -I -c '
import os, sys, tempfile
path, role, fingerprint, track = sys.argv[1:5]
lines = open(path, encoding="utf-8").read().split("\n")
header = ["Role", "Fingerprint", "Admitting node track"]
cells = lambda l: [c.strip() for c in l.strip().strip("|").split("|")]
end = next(i for i, l in enumerate(lines) if l.strip().startswith("|") and cells(l) == header) + 2
while end < len(lines) and lines[end].strip().startswith("|"):
    end += 1
lines.insert(end, f"| {role} | {fingerprint} | {track} |")
handle, temporary = tempfile.mkstemp(dir=os.path.dirname(path))
with os.fdopen(handle, "w", encoding="utf-8") as out:
    out.write("\n".join(lines))
os.chmod(temporary, os.stat(path).st_mode & 0o777)
os.replace(temporary, path)
' "$registry" "$role" "$fingerprint" "$track"
}
