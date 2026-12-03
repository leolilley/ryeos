#!/usr/bin/env bash
# ryeos:signed:2026-12-03T17:49:23Z:667cf3c4f64f31a3b7b2e3e0892d103397855fa4e4e00b001e9beffea58fcb9e:6F642abJS0MbxsVR4Qhm2Alt655XGpuD/lHy5doEbd1GGhryWGViKE20pR8UaZjbhdEO170M1Qihy1RjX6jADA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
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
    [[ ${MINT_FAILS:-} ]] && { echo "membership_class_unknown" >&2; exit 1; }
    echo '{"token":"t"}'
else
    [[ ${CLAIM_FAILS:-} ]] && exit 1
    fp="$(openssl pkey -in "$RYEOS_CLIENT_KEY" -pubout -outform DER | tail -c 32 | sha256sum | cut -d' ' -f1)"
    printf 'fingerprint = "%s"\ngranted_by = "admission:abc"\n' "$fp" >"$RYEOS_APP_ROOT/.ryeos/node/auth/authorized_keys/$fp.toml"
fi
F
chmod 700 "$work/ryeos"
export CALLS="$work/calls" RM_NODE_RYEOS="$work/ryeos"
run() { bash "$here/rm-node-admit.sh" alpha "$1" --node-root "$work/nodes" --keys-dir "$keys" --registry "$reg" --membership-class member --scopes a,b >"$work/out" 2>"$work/err"; echo $?; }
rows() { grep -c '^| test-' "$reg"; }

: >"$CALLS"
check "a refused mint fails" "$(MINT_FAILS=1 run test-person)" 5
check "the node's refusal is shown" "$(grep -c membership_class_unknown "$work/err")" 1
check "nothing recorded after a refused mint" "$(rows)" 0
check "no claim after a refused mint" "$(grep -c 'admission claim' "$CALLS")" 0
check "a refused claim fails" "$(CLAIM_FAILS=1 run test-person)" 6
check "nothing recorded after a refused claim" "$(rows)" 0
check "no token file left" "$(ls -A "$keys")" test-person.pem

: >"$CALLS"
check "admits" "$(run test-person)" 0
check "says admitted" "$(awk '{print $NF}' "$work/out")" admitted
check "mints with the operator key and the class" "$(sed -n 1p "$CALLS" | grep -c 'key=none admission-token --class local_client --membership-class member --scopes a,b')" 1
check "claims with the role key" "$(sed -n 2p "$CALLS" | grep -c "key=$keys/test-person.pem admission claim --token-file")" 1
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
bash "$here/rm-node-admit.sh" beta test-person --node-root "$work/nodes" --keys-dir "$keys" --registry "$reg" --membership-class member --scopes a,b >/dev/null 2>"$work/err"
check "the same key on a second node is admitted" "$?" 0
check "and has its own row there" "$(grep -c '| beta |$' "$reg")" 1
check "three registry rows" "$(rows)" 3
check "operator role takes no class" "$(run roadmap-operator)" 2
op() { bash "$here/rm-node-admit.sh" alpha roadmap-operator --node-root "$work/nodes" --keys-dir "$keys" --registry "$reg" >"$work/out" 2>"$work/err"; echo $?; }
: >"$CALLS"
check "an unlinked operator key is refused" "$(op)" 6
ofp="$(openssl pkey -in "$keys/roadmap-operator.pem" -pubout -outform DER | tail -c 32 | sha256sum | cut -d' ' -f1)"
printf 'fingerprint = "%s"\ngranted_by = "init"\n' "$ofp" >"$auth/$ofp.toml"
check "a linked operator key is recorded" "$(op)" 0
check "its row is there" "$(grep -c "| roadmap-operator | $ofp | alpha |" "$reg")" 1
check "no token is minted or claimed for it" "$(wc -l <"$CALLS")" 0
check "bad registry refused before minting" "$(: >"$CALLS"; printf 'no table\n' >"$reg"; run test-person)" 4
check "nothing called for a bad registry" "$(wc -l <"$CALLS")" 0
exit $fails
