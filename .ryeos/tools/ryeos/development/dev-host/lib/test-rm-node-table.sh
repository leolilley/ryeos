#!/usr/bin/env bash
# ryeos:signed:2026-12-18T16:24:18Z:b16b87865ca01ed1c940a2dfe2a41b8c502f7bc43cef3c66810b01a9d098ba84:ed25519.5RCkitGQIRyhE3IomnS+S1Ml3I44LGU2dTienPtkNeJvZB+uHWjtwJjMXhbx5twrAPdrvLZE7U9aUd5zSFI1DQ==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked host helper in the development bundle; lib/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# test-rm-node-table.sh: offline tests of the node table reader and of the node
# helpers' refusals, against fixture tables whose notes say "not throwaway" and
# "not own-history-only" in cells other than the designated ones. Needs no node:
# every helper case here is refused before anything is read or touched.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
. "$here/rm-node-table.sh"
w="$(mktemp -d)"; trap 'rm -rf "$w"' EXIT
r="$w/root"; mkdir -m 0755 "$r"
head='| Node | Track name | Owning thread | Init profile | Host class | Bind | Needs root-provisioned scopes | Removal (rulings 1.37, 1.39) | Throwaway | Build profile | Mock model |
|---|---|---|---|---|---|---|---|---|---|---|'
t="$w/table.md"
cat > "$t" <<T
Some prose before the table.

$head
| proof | \`t-ok\` | x | standard | local | 127.0.0.1:1 | yes | own-history-only | yes | test | no |
| standing, not throwaway, not own-history-only | \`t-word\` | x | standard | local | 127.0.0.1:2 | yes | export first | no | test | no |
| wrong profile | \`t-rel\` | x | standard | local | 127.0.0.1:3 | yes | own-history-only | yes | release | no |

| Node | Track name | Throwaway |
|---|---|---|
| a later table never counts | \`t-late\` | yes |
T
chmod 0644 "$t"
fail=0
check() { [[ $2 == "$3" ]] || { echo "FAIL $1: got [$2] want [$3]"; fail=1; }; }
rc_of() { local rc=0; "$@" >/dev/null 2>&1 || rc=$?; echo "$rc"; }

check "throwaway cell" "$(node_table_cell "$t" t-ok Throwaway)" yes
check "word in the notes cell does not count" "$(node_table_cell "$t" t-word Throwaway)" no
check "mock model cell" "$(node_table_cell "$t" t-ok 'Mock model')" no
check "removal cell" "$(node_table_cell "$t" t-word 'Removal (rulings 1.37, 1.39)')" "export first"
check "no row" "$(rc_of node_table_cell "$t" t-none Throwaway)" 3
check "undocumented column" "$(rc_of node_table_cell "$t" t-ok Colour)" 3
check "a row in a later table" "$(rc_of node_table_cell "$t" t-late Throwaway)" 3

# A row that does not parse, or a track named twice, is refused naming the line.
bad="$w/bad.md"; printf '%s\n| short | `t-ok` | x |\n' "$head" > "$bad"; chmod 0644 "$bad"
check "short row exit" "$(rc_of node_table_cell "$bad" t-ok Throwaway)" 4
[[ $(node_table_cell "$bad" t-ok Throwaway 2>&1) == *"bad.md:3:"* ]] || { echo "FAIL short row: line not named"; fail=1; }
twice="$w/twice.md"
printf '%s\n| a | `t-ok` | x | s | l | b | yes | own-history-only | yes | test | no |\n| b | `t-ok` | x | s | l | b | yes | export first | no | test | no |\n' "$head" > "$twice"; chmod 0644 "$twice"
check "track named twice exit" "$(rc_of node_table_cell "$twice" t-ok Throwaway)" 4
[[ $(node_table_cell "$twice" t-ok Throwaway 2>&1) == *"twice.md:4:"*"named twice"* ]] || { echo "FAIL twice: line not named"; fail=1; }

# rm-node-down refuses (exit 3, from the table) a row whose notes say the words
# but whose Removal cell does not, a track with no row, and a track named twice.
for case in "t-word $t" "t-none $t" "t-ok $twice"; do
    set -- $case
    rc=0; err="$("$here/rm-node-down.sh" "$1" --own-history-only --node-root "$r" --node-table "$2" 2>&1 >/dev/null)" || rc=$?
    check "down $1 exit" "$rc" 3
    [[ $err == *"node table"* ]] || { echo "FAIL down $1: refusal did not come from the table: $err"; fail=1; }
done

# Each helper refuses, with exit 2 naming the flag, a missing or unusable root
# or table, and rm-node-up an unusable RM_NODE_FETCH.
refused() {
    local name=$1 flag=$2; shift 2
    rc=0; err="$("$@" 2>&1 >/dev/null)" || rc=$?
    check "$name exit" "$rc" 2
    [[ $err == *"$flag"* ]] || { echo "FAIL $name: refusal did not name $flag: $err"; fail=1; }
}
# A stub stands in for the fetch helper, so a check that regressed fails here
# instead of reaching the network or the checkout.
stub="$w/fetch-stub.sh"; printf '#!/bin/sh\necho "fetch stub reached" >&2\nexit 97\n' > "$stub"; chmod 0700 "$stub"
up_base=("$here/rm-node-up.sh" t-ok standard local 1 127.0.0.1:7499 --scopes yes)
up=(env RM_NODE_FETCH="$stub" "${up_base[@]}")
down=("$here/rm-node-down.sh" t-ok --own-history-only)
ln -s "$t" "$w/link.md"
gw="$w/group-writable.md"; cp "$t" "$gw"; chmod 0664 "$gw"
ow="$w/other-writable.md"; cp "$t" "$ow"; chmod 0646 "$ow"
refused "up without a root" --node-root "${up[@]}" --node-table "$t"
refused "up with a relative root" --node-root "${up[@]}" --node-root rel --node-table "$t"
refused "down without a root" --node-root "${down[@]}" --node-table "$t"
refused "capacity without a root" --node-root "$here/rm-node-capacity.sh" t-ok
refused "capacity with a missing root" --node-root "$here/rm-node-capacity.sh" t-ok --node-root "$r/absent"
for helper in up down; do
    if [[ $helper == up ]]; then cmd=("${up[@]}"); else cmd=("${down[@]}"); fi
    refused "$helper without a table" --node-table "${cmd[@]}" --node-root "$r"
    refused "$helper with a relative table" --node-table "${cmd[@]}" --node-root "$r" --node-table table.md
    refused "$helper with a missing table" --node-table "${cmd[@]}" --node-root "$r" --node-table "$w/absent.md"
    refused "$helper with a symlinked table" --node-table "${cmd[@]}" --node-root "$r" --node-table "$w/link.md"
    refused "$helper with a group-writable table" --node-table "${cmd[@]}" --node-root "$r" --node-table "$gw"
    refused "$helper with an other-writable table" --node-table "${cmd[@]}" --node-root "$r" --node-table "$ow"
    refused "$helper with a table not yours" --node-table "${cmd[@]}" --node-root "$r" --node-table /etc/passwd
done
refused "up with a relative fetch" RM_NODE_FETCH env RM_NODE_FETCH=fetch.sh "${up_base[@]}" --node-root "$r" --node-table "$t"
refused "up with a group-writable fetch" RM_NODE_FETCH env RM_NODE_FETCH="$gw" "${up_base[@]}" --node-root "$r" --node-table "$t"
refused "up with a fetch not yours" RM_NODE_FETCH env RM_NODE_FETCH=/bin/true "${up_base[@]}" --node-root "$r" --node-table "$t"
# The roadmap operator key options go together, and an unusable registry is
# refused before anything runs.
keys="$w/keys"; mkdir -m 0700 "$keys"
refused "up with operator keys but no registry" --registry "${up[@]}" --node-root "$r" --node-table "$t" --operator-keys-dir "$keys"
refused "up with a registry but no operator keys" --operator-keys-dir "${up[@]}" --node-root "$r" --node-table "$t" --registry "$t"
refused "up with a group-writable registry" --registry "${up[@]}" --node-root "$r" --node-table "$t" --operator-keys-dir "$keys" --registry "$gw"
[[ -z "$(ls -A "$keys")" ]] || { echo "FAIL a refused rm-node-up created an operator key"; fail=1; }
# The keys directory may not lie inside the node root or an operator's own node state.
registry="$w/registry.md"
printf '| Role | Fingerprint | Admitting node track |\n|---|---|---|\n' > "$registry"; chmod 0600 "$registry"
# A registry that is private but malformed is refused before any key is made.
bad_registry="$w/bad-registry.md"; printf 'not a registry table\n' > "$bad_registry"; chmod 0600 "$bad_registry"
rc=0; err="$("${up[@]}" --node-root "$r" --node-table "$t" --operator-keys-dir "$keys" --registry "$bad_registry" 2>&1 >/dev/null)" || rc=$?
check "up with a malformed private registry exit" "$rc" 4
[[ $err == *"is unusable"* ]] || { echo "FAIL malformed registry: $err"; fail=1; }
[[ -z "$(ls -A "$keys")" ]] || { echo "FAIL a malformed registry let rm-node-up create an operator key"; fail=1; }
inside="$r/keys-inside"; mkdir -m 0700 "$inside" "$inside/app"
rc=0; err="$("${up[@]}" --node-root "$r" --node-table "$t" --operator-keys-dir "$inside" --registry "$registry" 2>&1 >/dev/null)" || rc=$?
check "up with operator keys inside a node track exit" "$rc" 3
[[ $err == *"inside the node track"* ]] || { echo "FAIL keys inside a node track: $err"; fail=1; }
rc=0; err="$("${up[@]}" --node-root "$r" --node-table "$t" --operator-keys-dir "$r" --registry "$registry" 2>&1 >/dev/null)" || rc=$?
check "up with operator keys as the node root exit" "$rc" 3
rmdir "$inside/app"
rc=0; err="$("${up[@]}" --node-root "$r" --node-table "$t" --operator-keys-dir "$HOME/.local/share/ryeos/keys" --registry "$registry" 2>&1 >/dev/null)" || rc=$?
check "up with operator keys under an operator's node exit" "$rc" 3
[[ $err == *"operator's own node state"* ]] || { echo "FAIL keys under an operator's node: $err"; fail=1; }
[[ -z "$(ls -A "$inside")" ]] || { echo "FAIL a refused rm-node-up created a key inside the node root"; fail=1; }
rmdir "$inside"
gr="$w/group-root"; mkdir -m 0775 "$gr"; chmod 0775 "$gr"
refused "up with a group-writable root" --node-root "${up[@]}" --node-root "$gr" --node-table "$t"
refused "down with a group-writable root" --node-root "${down[@]}" --node-root "$gr" --node-table "$t"
refused "capacity with a group-writable root" --node-root "$here/rm-node-capacity.sh" t-ok --node-root "$gr"
[[ -z "$(ls -A "$gr")" ]] || { echo "FAIL a refused helper touched the group-writable root"; fail=1; }
[[ -z "$(ls -A "$r")" ]] || { echo "FAIL a refused helper touched the node root"; fail=1; }

[[ $fail == 0 ]] && echo "test-rm-node-table: ok" || exit 1
