#!/usr/bin/env bash
# ryeos:signed:2026-12-18T16:24:18Z:64e9f83d6fbd829d98078c1b1f607c42e07286fc0b9fb8c0486bfdd2d734a221:ed25519.P3qUij/tav9h7bYZIsr9Eq/pu1dOVZQlUSaJuXfbNhGHCl+VcqTdil6ccBFaLY+PeFFxQ7pAAg5rC4n1GFSwBg==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked host helper in the development bundle; lib/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# rm-node-table.sh: checks shared by the roadmap node helpers, sourced by
# rm-node-up.sh and rm-node-down.sh.
#
#   private_file <name> <path>
#     Returns 0 when <path> is absolute, an existing regular file (not a
#     symlink), owned by the caller, and not writable by group or others;
#     otherwise prints why, naming <name>, and returns 2.
#
#   node_table_cell <table> <track> <column header>
#     Reads one cell of one track's row in the node table, by column header.
#     The table is the first Markdown table in the file whose header is exactly
#     the documented columns (NODE_TABLE_COLUMNS below); it ends at the first
#     line that is not a table row. Every row must have one cell per column,
#     and no track (a backticked Track name cell) may appear twice: a row that
#     does not parse or a repeated track is refused, naming the line (exit 4).
#     Prints the cell, trimmed, and returns 0; returns 3 when there is no such
#     table, the column is not documented, or no row's Track name cell is
#     exactly `<track>` (backticked). A word elsewhere in a row never counts.

NODE_TABLE_COLUMNS='Node|Track name|Owning thread|Init profile|Host class|Bind|Needs root-provisioned scopes|Removal (rulings 1.37, 1.39)|Throwaway|Build profile|Mock model'

private_file() {
    local name=$1 path=$2 mode
    [[ $path == /* ]] || { echo "$name must be an absolute path, got '$path'" >&2; return 2; }
    [[ -f $path && ! -L $path ]] || { echo "$name must be an existing regular file (not a symlink): $path" >&2; return 2; }
    [[ -O $path ]] || { echo "$name must be owned by you: $path" >&2; return 2; }
    mode="$(stat -c %a -- "$path")" || return 2
    (( (8#$mode & 8#022) == 0 )) || { echo "$name must not be writable by group or others (mode $mode): $path" >&2; return 2; }
}

node_table_cell() {
    python3 -I -c '
import sys
table, track, column, documented = sys.argv[1:5]
documented = documented.split("|")
if column not in documented:
    sys.exit(3)
lines = open(table, encoding="utf-8").read().split("\n")
def cells(line):
    return [c.strip() for c in line.strip().strip("|").split("|")]
start = next((i for i, line in enumerate(lines) if line.strip().startswith("|") and cells(line) == documented), None)
if start is None:
    sys.exit(3)
found, seen = None, {}
for number in range(start + 2, len(lines) + 1):
    line = lines[number - 1]
    if not line.strip().startswith("|"):
        break
    row = cells(line)
    if len(row) != len(documented):
        print(f"{table}:{number}: a node table row with {len(row)} cells, not {len(documented)}", file=sys.stderr)
        sys.exit(4)
    name = row[documented.index("Track name")]
    if name.startswith("`") and name.endswith("`") and len(name) > 2:
        if name in seen:
            print(f"{table}:{number}: track {name} is named twice (also line {seen[name]})", file=sys.stderr)
            sys.exit(4)
        seen[name] = number
    if name == "`" + track + "`":
        found = row[documented.index(column)]
if found is None:
    sys.exit(3)
print(found)
' "$1" "$2" "$3" "$NODE_TABLE_COLUMNS"
}

# refuse_operator_root <path> [holds]: refuse a path that resolves under an
# operator's own node state, or that equals, lies inside, or (with `holds` =
# yes) contains the RYEOS_APP_ROOT the calling shell exported. Callers record
# that value in started_app_root before they export their own. Returns 3 after
# printing the reason.
refuse_operator_root() {
    local r holds=${2:-no} a
    r="$(realpath -m -- "$1")"
    case $r in
        "$HOME"/.local/share/ryeos*|/var/lib/ryeos*)
            echo "refused: $1 resolves under an operator's own node state ($r)" >&2; return 3 ;;
    esac
    if [[ -n ${started_app_root:-} ]]; then
        a="$(realpath -m -- "$started_app_root")"
        if [[ $r == "$a" || $r == "$a"/* ]] || [[ $holds == yes && $a == "$r"/* ]]; then
            echo "refused: $1 ($r) overlaps the RYEOS_APP_ROOT this shell exported ($a)" >&2; return 3
        fi
    fi
    return 0
}
