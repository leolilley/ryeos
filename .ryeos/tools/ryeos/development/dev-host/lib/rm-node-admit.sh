#!/usr/bin/env bash
# ryeos:signed:2026-12-03T21:43:59Z:386cf355686bc3eb2d1c2cdd7fcd6a00d373680acf852291928039804f178213:4cPNDYVn0/Cr6P4VYVREkASARavGaLpIk1qnTvi8yCVY1hpjyrGeeD5fjoty1lhOdu7xPDnoCuH0DgRzxMlEAg==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked host helper in the development bundle; lib/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority: the node's operator mints the token and the node
# decides the claim.
#
# rm-node-admit.sh <track> <role> --node-root DIR --node-table PATH --keys-dir DIR
#                  --registry PATH --membership-class ID --scopes S[,S...]
#
#   Admit a standing test key to a running roadmap node. <role> is test-person
#   or test-stranger; the roadmap operator key is linked at init, never admitted
#   by token. Creates the role's key if absent (rm-node-keys.sh). On a node that
#   holds no grant for it: mints one local_client token with the node's
#   operator key, claims it with the role's key (`ryeos admission claim`), and
#   only then adds the key to the registry. On a node that already holds the
#   grant it changes nothing on the node and says so.
#
#   Only a test node: the track's node-table row must say discard-test-members in
#   its Removal cell and yes in its Throwaway cell, and neither the node root nor
#   the track's app root may resolve under an operator's own node state
#   (~/.local/share/ryeos*, /var/lib/ryeos*) or overlap the RYEOS_APP_ROOT the
#   calling shell exported. These are refused before a key is created or a token
#   is minted.
#
#   There is no classless or operator-key fallback: a node that cannot mint a
#   token with a membership class refuses, and its refusal is shown as it is.
#   RM_NODE_RYEOS names another ryeos than /opt/ryeos-rm-<track>/bin/ryeos; it
#   must be an absolute path to a file you own that group and others cannot
#   write.
set -euo pipefail

usage() { sed -n '/^# rm-node-admit.sh <track>/,/^#                  --membership-class/p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
fail() { echo "rm-node-admit: $2" >&2; exit "$1"; }

[[ $# -ge 2 ]] || usage
track=$1 role=$2; shift 2
started_app_root="${RYEOS_APP_ROOT:-}"
node_root= node_table= keys_dir= registry= class= scopes=
while [[ $# -gt 0 ]]; do
    case $1 in
        --node-root) node_root=${2:?}; shift 2 ;;
        --node-table) node_table=${2:?}; shift 2 ;;
        --keys-dir) keys_dir=${2:?}; shift 2 ;;
        --registry) registry=${2:?}; shift 2 ;;
        --membership-class) class=${2:?}; shift 2 ;;
        --scopes) scopes=${2:?}; shift 2 ;;
        *) usage ;;
    esac
done
[[ $track =~ ^[a-z][a-z0-9-]{0,30}[a-z0-9]$ ]] || fail 2 "bad track name: $track"
case $role in
    test-person|test-stranger) ;;
    roadmap-operator) fail 2 "the roadmap operator key is linked into the node at init, not admitted by token" ;;
    *) fail 2 "unknown role: $role" ;;
esac
[[ -n $node_root && -n $node_table && -n $keys_dir && -n $registry && -n $class && -n $scopes ]] || usage
[[ $node_root == /* && $node_root != / && -d $node_root && -O $node_root ]] || fail 2 "--node-root must be an existing absolute directory owned by you: $node_root"

here="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=rm-node-table.sh
. "$here/rm-node-table.sh"
# shellcheck source=rm-node-members.sh
. "$here/rm-node-members.sh"
refuse_operator_root "$node_root" || exit 3
refuse_operator_root "${node_root%/}/$track/app" yes || exit 3
private_file "rm-node-admit: --node-table" "$node_table" || exit 2
removal="$(node_table_cell "$node_table" "$track" "Removal (rulings 1.37, 1.39)")" || fail 3 "no usable row for track $track in the node table $node_table"
throwaway="$(node_table_cell "$node_table" "$track" "Throwaway")" || fail 3 "no usable row for track $track in the node table $node_table"
[[ $removal == discard-test-members && $throwaway == yes ]] \
    || fail 3 "track $track is not a test node: its row says Removal '$removal' and Throwaway '$throwaway', not discard-test-members and yes"
private_file "rm-node-admit: --registry" "$registry" || exit 2
# Refused before anything is minted: the key could not be recorded afterwards.
registry_fingerprints "$registry" >/dev/null || fail 4 "the key registry $registry is unusable"
app_root="${node_root%/}/$track/app"
auth="$app_root/.ryeos/node/auth/authorized_keys"
[[ -d $auth ]] || fail 3 "$track has no initialised node at $app_root"
ryeos="${RM_NODE_RYEOS:-/opt/ryeos-rm-$track/bin/ryeos}"
[[ -z ${RM_NODE_RYEOS:-} ]] || private_file "rm-node-admit: RM_NODE_RYEOS" "$ryeos" || exit 2
[[ -x $ryeos ]] || fail 3 "no ryeos at $ryeos"

line="$(bash "$here/rm-node-keys.sh" "$role" --keys-dir "$keys_dir")"
fingerprint="$(awk '{print $4}' <<<"$line")"
[[ $fingerprint =~ ^[0-9a-f]{64}$ ]] || fail 4 "no fingerprint for the $role key"

# Every ryeos call sees this node and no other.
export RYEOS_APP_ROOT="$app_root"
unset RYEOS_CLIENT_KEY RYEOSD_URL || true

granted() {
    python3 -I -c '
import sys, tomllib
from pathlib import Path
for path in sorted(Path(sys.argv[1]).glob("*.toml")):
    try:
        grant = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        print(f"{path}: grant does not parse: {error}", file=sys.stderr)
        sys.exit(4)
    if grant.get("fingerprint") == sys.argv[2]:
        sys.exit(0)
sys.exit(1)
' "$auth" "$fingerprint"
}

# One row per key and admitting node.
record() {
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

rc=0; granted || rc=$?
if (( rc == 0 )); then
    # A grant this helper did not record (an interrupted run) is recorded now:
    # the key is one of ours, and the node holds its grant.
    record
    echo "role $role fingerprint $fingerprint node $track already admitted"
    exit 0
fi
(( rc == 1 )) || exit "$rc"

token="$(mktemp "${keys_dir%/}/.token.XXXXXX")"
trap 'rm -f -- "$token"' EXIT
"$ryeos" admission-token --class local_client --membership-class "$class" --scopes "$scopes" --label "rm-$role" >"$token" \
    || fail 5 "the node did not mint a token for membership class $class"
RYEOS_CLIENT_KEY="${keys_dir%/}/$role.pem" "$ryeos" admission claim --token-file "$token" >/dev/null \
    || fail 6 "the node did not admit the $role key"
granted || fail 6 "the claim returned but the node holds no grant for $fingerprint"
record
echo "role $role fingerprint $fingerprint node $track admitted"
