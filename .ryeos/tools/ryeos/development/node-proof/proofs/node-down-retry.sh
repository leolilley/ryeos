#!/usr/bin/env bash
# ryeos:signed:2026-12-26T10:15:55Z:6d2315ad56b8e25cd7964fdffd0d4438905817cb86761a8d4c2eb65cd72e4ca8:ed25519.WcytPnphNYasC7BQ7evN37DXiuoHK7j8LRXzjeXE7HLNnbtlRZnRhO3pkRJqpHMlhPwv82g9goHmIsbSWOhQDA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# A node under its host service whose start is refused after it came up once is
# restarted by its supervisor, and node-down's teardown then stops and retires
# it again. This proof plants that: it stops the node, takes the node's bind
# with another listener, and asks for a start. It leaves the node in that state
# for the workflow's teardown, whose log shows node-down's retry
# ("was restarted by its supervisor; stopping it again") or says why the
# supervisor did not restart the node.
#
# Reads NODE_PROOF_1_APP_ROOT, NODE_PROOF_RYEOS, NODE_PROOF_LOGS. One node, host
# class local. Writes its transcript to $NODE_PROOF_LOGS/node-down-retry.txt.

set -euo pipefail
export LC_ALL=C

app_root="${NODE_PROOF_1_APP_ROOT:?NODE_PROOF_1_APP_ROOT is not set}"
ryeos="${NODE_PROOF_RYEOS:?NODE_PROOF_RYEOS is not set}"
logs="${NODE_PROOF_LOGS:?NODE_PROOF_LOGS is not set}"
here="$(cd "$(dirname "$0")" && pwd)"
transcript="$logs/node-down-retry.txt"
: >"$transcript"
note() { printf '%s\n' "$*" | tee -a "$transcript"; }

node_work="${NODE_PROOF_1_WORK:-$(cd "$app_root/.." && pwd)}"
[[ -f "$node_work/node-up.state" ]] || { note "FAIL no node-up.state under $node_work"; exit 1; }
# shellcheck disable=SC1091
source "$node_work/node-up.state"
[[ "${mode:-local}" != hosted ]] || { note "FAIL this proof needs a node under a host service"; exit 1; }
installed="${ryeos_bin:-${NODE_PROOF_RYEOS_BIN:-$ryeos}}"
host="${bind%:*}"
port="${bind##*:}"
service_log() { { cat "${service_log_dir}/current" 2>/dev/null || sudo -n cat "${service_log_dir}/current" 2>/dev/null || true; }; }

note "node-down retry: a node whose start is refused is restarted by its supervisor, and teardown meets it"
note "node: $app_root; bind: $bind; host service log: ${service_log_dir:-unknown}"

"$here/../lib/node-stop.sh" --work "$node_work" >&2 || { note "FAIL the node did not stop"; exit 1; }
note "the node is stopped"

# Another listener on the node's bind, held until this proof ends.
python3 -I -c '
import socket, sys, time
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((sys.argv[1], int(sys.argv[2])))
s.listen(1)
time.sleep(600)
' "$host" "$port" &
holder=$!
trap 'kill "$holder" 2>/dev/null || true' EXIT
sleep 2
note "the bind $bind is held by another listener (pid $holder)"

rc=0
RYEOS_APP_ROOT="$app_root" timeout 120 "$installed" start >"$logs/node-down-retry-start.out" 2>&1 </dev/null || rc=$?
note "ryeos start exited $rc: $(tr '\n' ' ' <"$logs/node-down-retry-start.out" | cut -c1-400)"
sleep 15
note "host service log after 15s (last lines):"
service_log | tail -n 12 | while IFS= read -r line; do note "  $line"; done
note "the node is left in this state; the workflow's teardown stops and retires it, and its log is the evidence"
