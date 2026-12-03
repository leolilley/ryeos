#!/usr/bin/env bash
# ryeos:signed:2026-12-01T06:56:17Z:3b4bbbb04e7dbb41b174a4b41fcc048fafc7559a585d780df24fb31cdd694262:DDHhSuhIgL8xndyk9KTLZMR+i2BfdwAYnGjUXGIymrbs/sY5DwhGp+hFf7c82gsu05FreloWNPLgv8AtQNVPAQ==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked host helper in the development bundle; lib/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# rm-node-down.sh: stop, retire and remove one roadmap node in the only safe
# order. Removing first deletes the daemon image `host retire` needs and
# strands the node's runit service, which no sudo rule can clear.
#
#   rm-node-down.sh <track> --own-history-only --node-root DIR --node-table PATH [--scopes yes|no]
#
# --node-root DIR is the directory that holds each track's folder (required);
# the node's app root is DIR/<track>/app. --node-table PATH is the node table
# (required): an absolute path to a file you own that group and others cannot write.
#
# Removal is a cut for any node that holds another principal's history
# (rulings 1.37 and 1.39): until the per-principal export exists, such a node
# is removed only as a blow-out. So this refuses unless the track's row in
# the node table says `own-history-only`; a missing row, a repeated track or a
# row that does not parse is refused. `--own-history-only` is a second confirmation, never the
# only one. Once the owner column exists on a node the stored owner ids are
# read instead (not built yet).
#
# --scopes yes (the default when the lifecycle log shows a provisioned node)
# runs `host retire`; `no` skips it for a node that was never provisioned. After
# a removal the app root is deleted and the lifecycle log archived, so the track
# can only be brought up fresh.
set -euo pipefail

usage() { sed -n '/^#   rm-node-down.sh/,/^# --scopes/p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
[[ $# -ge 2 ]] || usage
track=$1; shift
confirm=0 scopes=auto node_root= node_table=
while [[ $# -gt 0 ]]; do
    case $1 in
        --own-history-only) confirm=1; shift ;;
        --scopes) scopes=${2:?}; shift 2 ;;
        --node-root) node_root=${2:?}; shift 2 ;;
        --node-table) node_table=${2:?}; shift 2 ;;
        *) usage ;;
    esac
done
[[ $confirm == 1 ]] || usage
[[ $track =~ ^[a-z][a-z0-9-]{0,30}[a-z0-9]$ && $track != stage ]] || { echo "rm-node-down: bad track name: $track" >&2; exit 2; }
[[ -n $node_root ]] || { echo "rm-node-down: --node-root DIR is required: the directory that holds each track's folder" >&2; exit 2; }
[[ $node_root == /* && $node_root != / && -d $node_root && -O $node_root ]] || { echo "rm-node-down: --node-root must be an existing absolute directory owned by you, got $node_root" >&2; exit 2; }
node_root="${node_root%/}"
root_mode="$(stat -c %a -- "$node_root")"
(( (8#$root_mode & 8#022) == 0 )) || { echo "rm-node-down: --node-root must not be writable by group or others (mode $root_mode): $node_root" >&2; exit 2; }

here="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=rm-node-table.sh
. "$here/rm-node-table.sh"
[[ -n $node_table ]] || { echo "rm-node-down: --node-table PATH is required: the node table that records each track" >&2; exit 2; }
private_file "rm-node-down: --node-table" "$node_table" || exit 2
removal="$(node_table_cell "$node_table" "$track" "Removal (rulings 1.37, 1.39)")" || { echo "rm-node-down: refusing: no usable row for track $track in the node table ($node_table)" >&2; exit 3; }
[[ $removal == own-history-only ]] || { echo "rm-node-down: refusing: the Removal cell of the node table row for $track is '$removal', not own-history-only; removal needs the per-principal export first" >&2; exit 3; }

prefix="/opt/ryeos-rm-$track"
base="$node_root/$track"
app_root="$base/app"
log="$base/lifecycle.log"
ryeos="$prefix/bin/ryeos"
[[ -x $ryeos ]] || { echo "rm-node-down: $ryeos is missing: nothing installed, or already removed" >&2; exit 2; }
mark() { printf '%s %s\n' "$(date -u +%FT%TZ)" "$1" >> "$log"; echo "rm-node-down[$track]: $1"; }

export RYEOS_APP_ROOT="$app_root"
unset RYEOS_CLIENT_KEY || true
if [[ $scopes == auto ]]; then
    if grep -q ' provisioned$' "$log" 2>/dev/null; then
        scopes=yes
    elif grep -q ' provision-skipped$' "$log" 2>/dev/null; then
        scopes=no
    else
        echo "rm-node-down: the lifecycle log records neither provisioned nor provision-skipped; pass --scopes yes or no" >&2
        exit 2
    fi
fi

"$ryeos" stop --app-root "$app_root" </dev/null || echo "rm-node-down[$track]: stop reported a failure (already stopped?); continuing only if the node is down" >&2
status_first_line="$("$ryeos" node status --app-root "$app_root" </dev/null 2>&1 | head -1 || true)"
if [[ $status_first_line != "initialized, stopped"* ]]; then
    echo "rm-node-down: the node's status line is '$status_first_line', not 'initialized, stopped'; not retiring or removing" >&2
    exit 1
fi
mark stopped
if [[ $scopes == yes ]]; then
    timeout 120 "$ryeos" node host retire --confirm --app-root "$app_root" </dev/null
    mark retired
fi
sudo -n /usr/local/sbin/ryeos-rm-node remove "$track" </dev/null
mark removed
# The next up is a fresh install: archive the log and delete the app root (the node table
# row says this node holds only our own history), so nothing of this life is resumed.
rm -rf -- "$app_root"
mv -- "$log" "$base/lifecycle-$(date -u +%Y%m%dT%H%M%SZ).archived"
[[ ! -e $base/doctor.log ]] || mv -- "$base/doctor.log" "$base/doctor-$(date -u +%Y%m%dT%H%M%SZ).archived"
echo "rm-node-down[$track]: app root deleted, log archived"
