#!/usr/bin/env bash
# ryeos:signed:2026-12-18T19:30:06Z:07cb79f93f4ca520b423ea4bbef32a6e4aff91a3180cda91b1e16bbd513346ba:ed25519.zQdrKunXt4TJrBKlImPYzLeAGyYohitqFVMQPtRBjbdBNZ+1tbCMvp0K94dBsOJY8AD2SHeyD9S5DB9n6chtDA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked host helper in the development bundle; lib/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# test-mock-model-provider.sh: offline tests of mock-model-provider.sh's
# --bundle-only mode and its refusals. Needs no node and starts no process.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
w="$(mktemp -d)"; trap 'rm -rf "$w"' EXIT
mkdir -p "$w/root/t-ok" "$w/root/t-standing" "$w/root/t-mock"
cat > "$w/table.md" <<'T'
| Node | Track name | Owning thread | Init profile | Host class | Bind | Needs root-provisioned scopes | Removal (rulings 1.37, 1.39) | Throwaway | Build profile | Mock model |
|---|---|---|---|---|---|---|---|---|---|---|
| proof | `t-ok` | x | standard | local | 127.0.0.1:1 | no | own-history-only | yes | release | no |
| standing, not a throwaway | `t-standing` | x | standard | local | 127.0.0.1:2 | no | export first | no | release | no |
| standing, mock model named | `t-mock` | x | standard | local | 127.0.0.1:3 | no | export first | no | release | yes |
T
chmod 600 "$w/table.md"
echo 'steps: []' > "$w/script.yaml"
fail=0
repo="$(cd "$here/../../../../../.." && pwd)"
key="$repo/.dev-keys/PUBLISHER_DEV.pem"
pub="$w/dev-public.pem"
openssl pkey -in "$key" -pubout -out "$pub" 2>/dev/null
dev_fp="$(openssl pkey -in "$key" -pubout -outform DER 2>/dev/null | tail -c 32 | sha256sum | cut -d' ' -f1)"
# verify_signed FILE: the signature line must carry the dev key's fingerprint,
# the hash of the rest of the file, and an ed25519 signature of the digest of
# the domain-framed payload (kind, signed time, hash, fingerprint, algorithm)
# that the dev public key verifies (the scheme sign-dev.sh writes).
verify_signed() {
    local file=$1 line signed_at hash sig fp body
    line="$(grep -m1 '^# ryeos:signed:' "$file")" || { echo "FAIL: $file has no signature line" >&2; fail=1; return; }
    line="${line#\# ryeos:signed:}"
    signed_at="$(cut -d: -f1-3 <<<"$line")"
    hash="$(cut -d: -f4 <<<"$line")"; sig="$(cut -d: -f5 <<<"$line")"; fp="$(cut -d: -f6 <<<"$line")"
    [[ $sig == ed25519.* ]] || { echo "FAIL: $file's signature field names no ed25519 algorithm" >&2; fail=1; return; }
    sig="${sig#ed25519.}"
    [[ $fp == "$dev_fp" ]] || { echo "FAIL: $file is signed by $fp, not the dev key $dev_fp" >&2; fail=1; return; }
    body="$w/body.$$"; grep -v '^# ryeos:signed:' "$file" > "$body"
    [[ "$(sha256sum "$body" | cut -d' ' -f1)" == "$hash" ]] || { echo "FAIL: $file's hash does not match its content" >&2; fail=1; return; }
    printf 'ryeos-item-line-v1\n%s\n%s\n%s\ned25519\n' "$signed_at" "$hash" "$fp" | sha256sum | cut -d' ' -f1 | tr -d '\n' > "$w/hash.$$"
    printf '%s' "$sig" | base64 -d > "$w/sig.$$"
    openssl pkeyutl -verify -pubin -inkey "$pub" -rawin -in "$w/hash.$$" -sigfile "$w/sig.$$" >/dev/null 2>&1 || { echo "FAIL: $file's signature does not verify against the dev key" >&2; fail=1; }
}
check() { if [[ $2 == "$3" ]]; then :; else echo "FAIL: $1: got '$2', want '$3'" >&2; fail=1; fi; }
run() { local rc=0; "$here/mock-model-provider.sh" "$@" --node-root "$w/root" --node-table "$w/table.md" --script "$w/script.yaml" --record "$w/rec.jsonl" >"$w/out" 2>"$w/err" || rc=$?; echo "$rc"; }

check "bundle-only on a throwaway" "$(run t-ok --bundle-only)" 0
state="$w/root/t-ok/mock-provider/state.json"
port="$(python3 -I -c "import json,sys; print(json.load(open(sys.argv[1]))['port'])" "$state")"
[[ $port != 8000 && $port -ge 1024 ]] || { echo "FAIL: the picked port is $port" >&2; fail=1; }
provider="$w/root/t-ok/mock-provider/bundle/.ryeos/config/ryeos-runtime/model-providers/mock-tariff.yaml"
grep -q "base_url: \"http://127.0.0.1:$port/v1\"" "$provider" || { echo "FAIL: provider base_url does not name the port" >&2; fail=1; }
grep -q "tariff:" "$provider" && grep -q "setup_tiers:" "$provider" || { echo "FAIL: provider has no tariff or setup_tiers" >&2; fail=1; }
verify_signed "$provider"
verify_signed "$w/root/t-ok/mock-provider/bundle/.ryeos/manifest.source.yaml"
verify_signed "$here/mock-model-provider.sh"
verify_signed "$here/test-mock-model-provider.sh"
check "a second run succeeds" "$(run t-ok --bundle-only)" 0
port2="$(python3 -I -c "import json,sys; print(json.load(open(sys.argv[1]))['port'])" "$state")"
[[ $port2 != "$port" ]] || { echo "FAIL: the second run reused port $port" >&2; fail=1; }
check "a standing node is refused" "$(run t-standing --bundle-only)" 3
[[ "$(cat "$w/err")" == *"Throwaway cell"*"Mock model cell"* ]] || { echo "FAIL: the refusal does not name both cells: $(cat "$w/err")" >&2; fail=1; }
check "a standing node whose Mock model cell says yes is allowed" "$(run t-mock --bundle-only)" 0
[[ -f "$w/root/t-mock/mock-provider/state.json" ]] || { echo "FAIL: the Mock model cell run wrote no state" >&2; fail=1; }
check "an unknown track is refused" "$(run t-nope --bundle-only)" 3
check "port 8000 is refused" "$(run t-ok --bundle-only --port 8000)" 2
check "a bad provider id is refused" "$(run t-ok --bundle-only --name Bad_Name)" 2
[[ ! -e "$w/root/t-standing/mock-provider" ]] || { echo "FAIL: a refused run wrote under the standing node" >&2; fail=1; }
[[ $fail == 0 ]] && echo "test-mock-model-provider: ok" || exit 1
