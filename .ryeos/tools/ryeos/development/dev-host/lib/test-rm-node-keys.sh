#!/usr/bin/env bash
# ryeos:signed:2026-12-18T16:24:18Z:e1923a6832b015a71b4cf2a72cda75810c5e4972b73df6a5b0c866b68a1b327f:ed25519.NGT0WEmAHwJWTrth7Nt2yWqF8PPOzDCvpcIvLyu+E55PNAhDZ2ftJzRUoHaPJfsxiFQF+YStWIettHWpKImiCw==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Offline cases for rm-node-keys.sh. Needs openssl; touches only a temp directory.
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"; trap 'rm -rf -- "$work"' EXIT
fails=0
check() { if [[ $2 == "$3" ]]; then echo "ok   $1"; else echo "FAIL $1: got [$2] want [$3]"; fails=1; fi; }
run() { bash "$here/rm-node-keys.sh" "$@" >"$work/out" 2>"$work/err"; echo $?; }

keys="$work/keys"; mkdir -m 700 "$keys"
check "creates a key" "$(run test-person --keys-dir "$keys")" 0
first="$(cat "$work/out")"
check "says it created it" "${first##* }" yes
check "key is private" "$(stat -c %a "$keys/test-person.pem")" 600
fp="$(awk '{print $4}' <<<"$first")"
want="$(openssl pkey -in "$keys/test-person.pem" -pubout -outform DER | tail -c 32 | sha256sum | cut -d' ' -f1)"
check "fingerprint is sha256 of the raw public key" "$fp" "$want"
check "second run succeeds" "$(run test-person --keys-dir "$keys")" 0
check "second run changes nothing" "$(cat "$work/out")" "${first% yes} no"
check "no temporary file left" "$(ls -A "$keys")" test-person.pem

check "unknown role" "$(run admin --keys-dir "$keys")" 2
chmod 755 "$keys"; check "open directory refused" "$(run test-stranger --keys-dir "$keys")" 3; chmod 700 "$keys"
chmod 644 "$keys/test-person.pem"; check "open key refused" "$(run test-person --keys-dir "$keys")" 3; chmod 600 "$keys/test-person.pem"
git init -q "$work/repo"; mkdir -m 700 "$work/repo/keys"
check "inside a work tree refused" "$(run test-stranger --keys-dir "$work/repo/keys")" 3
check "nothing written there" "$(ls -A "$work/repo/keys")" ""
ln -s "$keys" "$work/link"; check "linked directory refused" "$(run test-stranger --keys-dir "$work/link")" 3
ln -s "$keys/test-person.pem" "$keys/test-stranger.pem"
check "linked key refused" "$(run test-stranger --keys-dir "$keys")" 3
exit $fails
