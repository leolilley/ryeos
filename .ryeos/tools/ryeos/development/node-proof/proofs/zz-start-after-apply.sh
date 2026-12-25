#!/usr/bin/env bash
# ryeos:signed:2026-12-25T00:20:24Z:4e28f13b9941f453e03cd674a3a943dd3937235620ef7f9b7f221f58874a04db:ed25519.WbbPFlGGVdUusLeIutYJebi5+EAiQYsEhLCSUeyaLS9J213y+CsRrAGixNULkb3GsDrg2CKPUuwpT8L6fJuSAw==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Throwaway probe: what a start does when the queue holds an applied
# authority-bearing node.policy-apply. Prints facts; asserts nothing.
set -uo pipefail
export LC_ALL=C
app_root="${NODE_PROOF_1_APP_ROOT:?}"
ryeos="${NODE_PROOF_RYEOS_BIN:?}"
work="${NODE_PROOF_1_WORK:?}"
here="$(cd "$(dirname "$0")" && pwd)"
say() { printf 'PROBE %s\n' "$*"; }
export RYEOS_APP_ROOT="$app_root"
say "node before: $(timeout 30 "$ryeos" node status --json --app-root "$app_root" 2>&1 | head -c 300)"
"$here/../lib/node-stop.sh" --work "$work" >&2 || say "stop failed"
say "daemons after stop: $(pgrep -a ryeosd | head -n 3)"
role="$app_root/.ryeos/node/roles/full.yaml"
ls "$app_root/.ryeos/node/roles" | head -n 5 | sed 's/^/PROBE role file: /'
cp "$role" "$work/full.bak"
# sign-edit signs the file as it stands after an edit
printf '\n# probe edit\n' >> "$role"
timeout 120 "$ryeos" node sign-edit "$role" --app-root "$app_root" --json </dev/null >"$work/sign-edit.json" 2>&1
say "sign-edit rc=$? $(head -c 400 "$work/sign-edit.json")"
ls -R "$app_root/.ryeos/state" 2>/dev/null | grep -i -E "offline|queue|operation" | head -n 5 | sed 's/^/PROBE queue path: /'
: >"$work/start.log"
( RYEOS_APP_ROOT="$app_root" timeout 120 "$ryeos" start >>"$work/start.log" 2>&1; echo "start rc=$?" >>"$work/start.log" ) &
spid=$!
for t in 5 15 30 60 100; do
    sleep $(( t - ${prev:-0} )); prev=$t
    say "t=${t}s ryeosd: $(pgrep -a ryeosd | head -n 3 | cut -c1-160)"
    for p in $(pgrep ryeosd | head -n 2); do
        say "  pid $p state: $(grep -E 'State|Threads' /proc/$p/status | tr '\n' ' ') wchan=$(cat /proc/$p/wchan 2>/dev/null)"
        for th in /proc/$p/task/*; do printf 'PROBE   thread %s %s %s\n' "$(basename $th)" "$(cat $th/comm 2>/dev/null)" "$(cat $th/wchan 2>/dev/null)"; done | head -n 25
    done
    say "node status: $(timeout 30 "$ryeos" node status --json --app-root "$app_root" 2>&1 | head -c 400)"
done
wait $spid 2>/dev/null
say "start.log:"; sed 's/^/PROBE | /' "$work/start.log" | tail -n 60
say "daemon log tail:"; ls "$work" | head -n 20 | sed 's/^/PROBE file: /'
tail -n 60 "$work/node.log" 2>/dev/null | sed 's/^/PROBE nodelog | /'
dmesg 2>/dev/null | tail -n 5 | sed 's/^/PROBE dmesg | /'
cp "$work/full.bak" "$role" 2>/dev/null
exit 0
