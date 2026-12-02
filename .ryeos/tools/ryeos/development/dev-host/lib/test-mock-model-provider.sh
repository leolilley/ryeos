#!/usr/bin/env bash
# ryeos:signed:2026-12-02T13:39:51Z:4f69fa29ef44571d8e1301218b9945c6bdabb27f105a064cefa7a96ef183075c:GWW2iM+oaMhbT7W9Rk2zX1XGL46JKD7ZTA8jjODI60fr9lk82tuSMCD2bvTZrREW2jpUow0whir8vHQx+WArBw==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked host helper in the development bundle; lib/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# test-mock-model-provider.sh: offline tests of mock-model-provider.sh's
# --bundle-only mode and its refusals. Needs no node and starts no process.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
w="$(mktemp -d)"; trap 'rm -rf "$w"' EXIT
mkdir -p "$w/root/t-ok" "$w/root/t-standing"
cat > "$w/table.md" <<'T'
| Node | Track name | Owning thread | Init profile | Host class | Bind | Needs root-provisioned scopes | Removal (rulings 1.37, 1.39) | Throwaway | Build profile |
|---|---|---|---|---|---|---|---|---|---|
| proof | `t-ok` | x | standard | local | 127.0.0.1:1 | no | own-history-only | yes | release |
| standing, not a throwaway | `t-standing` | x | standard | local | 127.0.0.1:2 | no | export first | no | release |
T
chmod 600 "$w/table.md"
echo 'steps: []' > "$w/script.yaml"
fail=0
check() { if [[ $2 == "$3" ]]; then :; else echo "FAIL: $1: got '$2', want '$3'" >&2; fail=1; fi; }
run() { local rc=0; "$here/mock-model-provider.sh" "$@" --node-root "$w/root" --node-table "$w/table.md" --script "$w/script.yaml" --record "$w/rec.jsonl" >"$w/out" 2>"$w/err" || rc=$?; echo "$rc"; }

check "bundle-only on a throwaway" "$(run t-ok --bundle-only)" 0
state="$w/root/t-ok/mock-provider/state.json"
port="$(python3 -I -c "import json,sys; print(json.load(open(sys.argv[1]))['port'])" "$state")"
[[ $port != 8000 && $port -ge 1024 ]] || { echo "FAIL: the picked port is $port" >&2; fail=1; }
provider="$w/root/t-ok/mock-provider/bundle/.ryeos/config/ryeos-runtime/model-providers/mock-tariff.yaml"
grep -q "base_url: \"http://127.0.0.1:$port/v1\"" "$provider" || { echo "FAIL: provider base_url does not name the port" >&2; fail=1; }
grep -q "tariff:" "$provider" && grep -q "setup_tiers:" "$provider" || { echo "FAIL: provider has no tariff or setup_tiers" >&2; fail=1; }
head -1 "$provider" | grep -q '^# ryeos:signed:' || { echo "FAIL: provider is not signed" >&2; fail=1; }
head -1 "$w/root/t-ok/mock-provider/bundle/.ryeos/manifest.source.yaml" | grep -q '^# ryeos:signed:' || { echo "FAIL: manifest source is not signed" >&2; fail=1; }
check "a second run picks a free port again" "$(run t-ok --bundle-only)" 0
check "a standing node is refused" "$(run t-standing --bundle-only)" 3
check "an unknown track is refused" "$(run t-nope --bundle-only)" 3
check "port 8000 is refused" "$(run t-ok --bundle-only --port 8000)" 2
check "a bad provider id is refused" "$(run t-ok --bundle-only --name Bad_Name)" 2
[[ ! -e "$w/root/t-standing/mock-provider" ]] || { echo "FAIL: a refused run wrote under the standing node" >&2; fail=1; }
[[ $fail == 0 ]] && echo "test-mock-model-provider: ok" || exit 1
