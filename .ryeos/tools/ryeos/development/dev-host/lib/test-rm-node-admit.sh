#!/usr/bin/env bash
# ryeos:signed:2026-12-18T16:24:18Z:bf12ed9834b4d510abce92265c73d549eea3ac221c546213f6c8ed8392f8884d:ed25519.R0Tz56Jrv3+J0H9pd6G6iFJvT+7BAkipr+UeUMUCWJ8SmHwJTxGtbnCvHhdRGGooh3Qd8WjRnRT3s9BUcXlIAg==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Offline cases for rm-node-admit.sh against a stand-in ryeos. The stand-in
# only shows what the helper calls and when it records; the claim itself is
# proven on a real node.
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"; trap 'rm -rf -- "$work"' EXIT
fails=0
check() { if [[ $2 == "$3" ]]; then echo "ok   $1"; else echo "FAIL $1: got [$2] want [$3]"; fails=1; fi; }

keys="$work/keys"; mkdir -m 700 "$keys"
auth="$work/nodes/alpha/app/.ryeos/node/auth/authorized_keys"; mkdir -p "$auth"
reg="$work/registry.md"
printf '# keys\n\n| Role | Fingerprint | Admitting node track |\n|---|---|---|\n\nAfter the table.\n' >"$reg"
chmod 600 "$reg"
cat >"$work/ryeos" <<'F'
#!/usr/bin/env bash
echo "app=$RYEOS_APP_ROOT key=${RYEOS_CLIENT_KEY:-none} $*" >>"$CALLS"
if [[ $1 == admission-token ]]; then
    [[ ${MINT_FAILS:-} ]] && { echo "admission_role_unknown" >&2; exit 1; }
    echo '{"token":"t"}'
else
    [[ ${CLAIM_FAILS:-} ]] && exit 1
    fp="$(openssl pkey -in "$RYEOS_CLIENT_KEY" -pubout -outform DER | tail -c 32 | sha256sum | cut -d' ' -f1)"
    printf 'fingerprint = "%s"\n[issued]\nkind = "admission"\nevidence = "admission:abc"\n' "$fp" >"$RYEOS_APP_ROOT/.ryeos/node/auth/authorized_keys/$fp.toml"
fi
F
chmod 700 "$work/ryeos"
cat >"$work/table.md" <<'T'
| Node | Track name | Owning thread | Init profile | Host class | Bind | Needs root-provisioned scopes | Removal (rulings 1.37, 1.39) | Throwaway | Build profile | Mock model |
|---|---|---|---|---|---|---|---|---|---|---|
| test node | `alpha` | x | standard | local | 127.0.0.1:1 | yes | discard-test-members | yes | release | no |
| test node, second | `beta` | x | standard | local | 127.0.0.1:2 | yes | discard-test-members | yes | release | no |
| standing release node | `stand` | x | release-authority | local | 127.0.0.1:3 | yes | own-history-only | no | release | no |
| standing but marked removable | `halfway` | x | standard | local | 127.0.0.1:4 | yes | discard-test-members | no | release | no |
T
chmod 600 "$work/table.md"
export CALLS="$work/calls" RM_NODE_RYEOS="$work/ryeos"
run() { bash "$here/rm-node-admit.sh" alpha "$1" --node-root "$work/nodes" --node-table "$work/table.md" --keys-dir "$keys" --registry "$reg" --grant-role member --scopes a,b >"$work/out" 2>"$work/err"; echo $?; }
rows() { grep -c '^| test-' "$reg"; }

: >"$CALLS"
check "a refused mint fails" "$(MINT_FAILS=1 run test-person)" 5
check "the node's refusal is shown" "$(grep -c admission_role_unknown "$work/err")" 1
check "nothing recorded after a refused mint" "$(rows)" 0
check "no claim after a refused mint" "$(grep -c 'admission claim' "$CALLS")" 0
check "a refused claim fails" "$(CLAIM_FAILS=1 run test-person)" 6
check "nothing recorded after a refused claim" "$(rows)" 0
check "no token file left" "$(ls -A "$keys")" test-person.pem

: >"$CALLS"
check "admits" "$(run test-person)" 0
check "says admitted" "$(awk '{print $NF}' "$work/out")" admitted
check "mints with the operator key and the role" "$(sed -n 1p "$CALLS" | grep -c 'key=none admission-token --class local_client --role member --scopes a,b')" 1
check "claims with the role key" "$(sed -n 2p "$CALLS" | grep -c "key=$keys/test-person.pem admission claim --token-file")" 1
check "states the key's custody" "$(sed -n 2p "$CALLS" | grep -c -- '--custody file')" 1
check "one registry row" "$(rows)" 1
check "the row is in the table" "$(sed -n 5p "$reg" | grep -c '^| test-person | [0-9a-f]\{64\} | alpha |$')" 1
check "text after the table is kept" "$(grep -c '^After the table.$' "$reg")" 1
check "registry mode kept" "$(stat -c %a "$reg")" 600

: >"$CALLS"; cp -f -- "$reg" "$work/before"
check "second run succeeds" "$(run test-person)" 0
check "says already admitted" "$(grep -c 'already admitted' "$work/out")" 1
check "second run calls nothing" "$(wc -l <"$CALLS")" 0
check "second run changes nothing" "$(cmp -s "$reg" "$work/before" && echo same)" same

check "stranger admits to its own row" "$(run test-stranger)" 0
check "two registry rows" "$(rows)" 2
mkdir -p "$work/nodes/beta/app/.ryeos/node/auth/authorized_keys"
bash "$here/rm-node-admit.sh" beta test-person --node-root "$work/nodes" --node-table "$work/table.md" --keys-dir "$keys" --registry "$reg" --grant-role member --scopes a,b >/dev/null 2>"$work/err"
check "the same key on a second node is admitted" "$?" 0
check "and has its own row there" "$(grep -c '| beta |$' "$reg")" 1
check "three registry rows" "$(rows)" 3
check "operator role is not token-admitted" "$(run roadmap-operator)" 2
for tr in stand halfway; do mkdir -p "$work/nodes/$tr/app/.ryeos/node/auth/authorized_keys"; done
: >"$CALLS"; before="$(ls "$keys" | tr '\n' ' ')"
check "a standing node is refused" "$(bash "$here/rm-node-admit.sh" stand test-person --node-root "$work/nodes" --node-table "$work/table.md" --keys-dir "$keys" --registry "$reg" --grant-role member --scopes a,b >/dev/null 2>"$work/err"; echo $?)" 3
check "naming why" "$(grep -c 'not a test node' "$work/err")" 1
check "a row marked removable but not throwaway is refused" "$(bash "$here/rm-node-admit.sh" halfway test-person --node-root "$work/nodes" --node-table "$work/table.md" --keys-dir "$keys" --registry "$reg" --grant-role member --scopes a,b >/dev/null 2>&1; echo $?)" 3
check "a track with no row is refused" "$(bash "$here/rm-node-admit.sh" ghost test-person --node-root "$work/nodes" --node-table "$work/table.md" --keys-dir "$keys" --registry "$reg" --grant-role member --scopes a,b >/dev/null 2>&1; echo $?)" 3
check "nothing is minted for any of them" "$(wc -l <"$CALLS")" 0
check "and no key is created" "$(ls "$keys" | tr '\n' ' ')" "$before"
mkdir -p "$work/home/.local/share/ryeos-main/app"
check "a root under an operator's own state is refused" "$(HOME="$work/home" bash "$here/rm-node-admit.sh" alpha test-person --node-root "$work/home/.local/share/ryeos-main" --node-table "$work/table.md" --keys-dir "$keys" --registry "$reg" --grant-role member --scopes a,b >/dev/null 2>"$work/err"; echo $?)" 3
check "naming the operator state" "$(grep -c "operator's own node state" "$work/err")" 1
check "a track whose app root is the exported one is refused" "$(RYEOS_APP_ROOT="$work/nodes/alpha/app" bash "$here/rm-node-admit.sh" alpha test-person --node-root "$work/nodes" --node-table "$work/table.md" --keys-dir "$keys" --registry "$reg" --grant-role member --scopes a,b >/dev/null 2>"$work/err"; echo $?)" 3
check "naming the exported root" "$(grep -c "RYEOS_APP_ROOT this shell exported" "$work/err")" 1
check "an exported root held by the node root is refused" "$(RYEOS_APP_ROOT="$work/nodes/alpha/app/sub" bash "$here/rm-node-admit.sh" alpha test-person --node-root "$work/nodes" --node-table "$work/table.md" --keys-dir "$keys" --registry "$reg" --grant-role member --scopes a,b >/dev/null 2>&1; echo $?)" 3
check "an unrelated exported root does not refuse" "$(RYEOS_APP_ROOT="$work/elsewhere" bash "$here/rm-node-admit.sh" alpha test-person --node-root "$work/nodes" --node-table "$work/table.md" --keys-dir "$keys" --registry "$reg" --grant-role member --scopes a,b >/dev/null 2>&1; echo $?)" 0
check "bad registry refused before minting" "$(: >"$CALLS"; printf 'no table\n' >"$reg"; run test-person)" 4
check "nothing called for a bad registry" "$(wc -l <"$CALLS")" 0
exit $fails
