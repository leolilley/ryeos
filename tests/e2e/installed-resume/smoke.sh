#!/usr/bin/env bash
# Golden-path smoke for an installed RyeOS distribution. Exercises durable
# thread recovery across a graceful daemon restart using a deterministic,
# long-running subprocess fixture.

set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib/ryeos-terminal.sh
source "$script_dir/../../../scripts/lib/ryeos-terminal.sh"
ryeos_term_init

APP_ROOT="${RYEOS_SMOKE_APP_ROOT:-}"
BUNDLE_SOURCE="${RYEOS_SMOKE_BUNDLE_SOURCE:-/usr/share/ryeos}"
READY_TIMEOUT="${RYEOS_SMOKE_READY_TIMEOUT:-60}"
STATE_TIMEOUT="${RYEOS_SMOKE_STATE_TIMEOUT:-30}"
CHECKPOINT_TIMEOUT="${RYEOS_SMOKE_CHECKPOINT_TIMEOUT:-30}"
COMMAND_TIMEOUT="${RYEOS_SMOKE_COMMAND_TIMEOUT:-45}"
INIT_TIMEOUT="${RYEOS_SMOKE_INIT_TIMEOUT:-120}"
KEEP="${RYEOS_SMOKE_KEEP:-0}"
TRUST_FILE="${RYEOS_SMOKE_TRUST_FILE:-}"

for command in ryeos python3 timeout; do
  command -v "$command" >/dev/null 2>&1 || {
    ryeos_term_fail "required command not found: $command"
    exit 2
  }
done

WORK_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/ryeos-resume-smoke.XXXXXX")"
PROJECT_ROOT="$WORK_ROOT/project"
if [[ -z "$APP_ROOT" ]]; then
  APP_ROOT="$WORK_ROOT/app"
fi
export RYEOS_APP_ROOT="$APP_ROOT"

# A directly spawned daemon has no host-backed process-scope delegation, so the
# standard profile refuses to start it. On a disposable CI VM the operator
# runs the product's own one-time host setup (`ryeos node host setup`), which
# provisions a native runit service with a delegated cgroup subtree; start,
# stop and status then go through that service. Off by default.
HOST_SERVICE="${RYEOS_SMOKE_HOST_SERVICE:-0}"
HOST_NODE_MEMORY_BYTES="${RYEOS_SMOKE_NODE_MEMORY_BYTES:-8589934592}"
HOST_NODE_PROCESSES="${RYEOS_SMOKE_NODE_PROCESSES:-8192}"

host_service_setup() {
  [[ "$HOST_SERVICE" == "1" ]] || return 0
  ryeos_term_info "provisioning the host service association"
  timeout 120 ryeos node host setup --confirm \
    --node-memory-bytes "$HOST_NODE_MEMORY_BYTES" --node-processes "$HOST_NODE_PROCESSES"
}

host_service_retire() {
  [[ "$HOST_SERVICE" == "1" ]] || return 0
  timeout 60 ryeos node host retire --confirm >/dev/null 2>&1 || true
}

host_service_diagnostics() {
  [[ "$HOST_SERVICE" == "1" ]] || return 0
  echo "--- ryeos node doctor" >&2
  timeout 60 ryeos node doctor 2>&1 | head -n 120 >&2 || true
  echo "--- host service logs" >&2
  sudo -n sh -c 'for f in /var/log/lillux-host-service/*/current; do echo "== $f"; tail -n 80 "$f"; done' >&2 2>&1 || true
}

thread_diagnostics() {
  [[ -n "${THREAD_ID:-}" ]] || return 0
  echo "--- thread chain and each thread's tail" >&2
  local chain id
  chain="$(timeout 30 ryeos thread chain --thread-id "$THREAD_ID" 2>&1 || true)"
  printf '%s\n' "$chain" | head -n 200 >&2
  for id in $(grep -Eo 'T-[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}' <<<"$chain" | sort -u); do
    echo "== thread tail $id" >&2
    timeout 30 ryeos thread tail "$id" 2>&1 | head -n 120 >&2 || true
  done
}

cleanup() {
  timeout 15 ryeos stop --force >/dev/null 2>&1 || true
  host_service_retire
  if [[ "$KEEP" == "1" ]]; then
    ryeos_term_note "retained smoke artifacts at $WORK_ROOT"
  else
    rm -rf "$WORK_ROOT"
  fi
}
smoke_exit() {
  local status="$1"
  if [[ "$status" != "0" ]]; then
    thread_diagnostics
    host_service_diagnostics
  fi
  ryeos_term_handle_exit "$status"
  cleanup
  return "$status"
}
trap 'smoke_exit "$?"' EXIT

bounded_for() {
  local seconds="$1"
  shift
  local status
  if timeout "$seconds" "$@"; then
    return 0
  else
    status="$?"
  fi
  if [[ "$status" == "124" ]]; then
    ryeos_term_fail "command timed out after ${seconds}s: $*"
  fi
  return "$status"
}

bounded() {
  bounded_for "$COMMAND_TIMEOUT" "$@"
}

# Under the host service, a start whose daemon fails to bind is refused with
# that failure, and a second start against the same held port is refused as
# promptly: the readiness timeout is never what ends it. Run before any thread
# exists, so the stop is clean; the node's own endpoint is restored after.
held_port_starts() {
  [[ "$HOST_SERVICE" == "1" ]] || return 0
  ryeos_term_begin VERIFY "repeated supervised start against a held port"
  local original_bind port_file holder_pid held_port attempt output status
  original_bind="$(timeout 5 ryeos node status --json | python3 -c '
import json, sys
def find(node):
    if isinstance(node, dict):
        if isinstance(node.get("bind"), str):
            return node["bind"]
        for value in node.values():
            found = find(value)
            if found:
                return found
    elif isinstance(node, list):
        for value in node:
            found = find(value)
            if found:
                return found
    return None
print(find(json.load(sys.stdin)) or "")
')"
  [[ -n "$original_bind" ]] || {
    ryeos_term_fail "the running node reports no bind address"
    return 1
  }
  bounded ryeos stop
  port_file="$WORK_ROOT/held-port"
  python3 -c '
import socket, sys, time
held = socket.socket()
held.bind(("127.0.0.1", 0))
held.listen()
with open(sys.argv[1], "w") as port_file:
    port_file.write(str(held.getsockname()[1]))
time.sleep(600)
' "$port_file" &
  holder_pid=$!
  for _ in $(seq 1 50); do
    [[ -s "$port_file" ]] && break
    sleep 0.1
  done
  held_port="$(cat "$port_file")"
  for attempt in first second; do
    start_log="$WORK_ROOT/held-port-start-$attempt.log"
    set +e
    trace_prefix=()
    if [[ "$attempt" == "second" ]] && command -v strace >/dev/null 2>&1; then
      trace_prefix=(strace -f -tt -e trace=execve,flock,openat,write -s 80 -o "$WORK_ROOT/held-port-start-second.trace")
    fi
    poll_log="$WORK_ROOT/held-port-service-$attempt.log"
    : >"$poll_log"
    (
      for _ in $(seq 1 40); do
        printf '%s ' "$(date -u +%T.%N)" >>"$poll_log"
        sudo -n sh -c 'for d in /etc/runit/sv/ryeos-*; do sv status "$d"; done' 2>&1 | sed 's#/etc/runit/sv/ryeos-[0-9a-f]*#svc#' >>"$poll_log"
        sleep 0.2
      done
    ) &
    timeout 120 "${trace_prefix[@]}" ryeos start --bind "127.0.0.1:$held_port" >"$start_log" 2>&1 &
    start_pid=$!
    for _ in $(seq 1 150); do
      kill -0 "$start_pid" 2>/dev/null || break
      sleep 0.1
    done
    if kill -0 "$start_pid" 2>/dev/null; then
      echo "--- the $attempt start is still running after 15 s; process and lock snapshot" >&2
      ps -eo pid,ppid,stat,wchan:20,etime,args 2>/dev/null | grep -E "ryeos|runsv|runit|sv " | grep -v grep >&2 || true
      for pid in $(pgrep -f "ryeos start --bind" || true); do
        echo "-- pid $pid wchan: $(cat /proc/$pid/wchan 2>/dev/null)" >&2
        ls -l "/proc/$pid/fd" 2>&1 | head -n 20 >&2 || true
      done
      echo "-- file locks (inode holders)" >&2
      cat /proc/locks >&2 || true
      echo "-- service state" >&2
      sudo -n sh -c 'for d in /etc/runit/sv/ryeos-*; do echo "$d"; ls -la --time-style=full-iso "$d" "$d/supervise" 2>&1; sv status "$d" 2>&1; done' >&2 2>&1 || true
      echo "-- service log (full, since this step began)" >&2
      sudo -n sh -c 'for f in /var/log/lillux-host-service/*/current; do tail -n 400 "$f" | grep -v "ryeos.metrics" | cut -c1-220; done' >&2 2>&1 || true
      if [[ -s "$WORK_ROOT/held-port-start-second.trace" ]]; then
        echo "-- trace of the second start (execve, flock, writes)" >&2
        grep -v "ENOENT" "$WORK_ROOT/held-port-start-second.trace" | grep -E "execve|flock|runit|/sv|control|desired|lock" | tail -n 80 | cut -c1-260 >&2
      else
        echo "-- no strace on this runner" >&2
      fi
      echo "-- service state sampled every 0.2 s from this start's launch" >&2
      cat "$poll_log" >&2
      echo "-- diagnostic: ask the supervisor up directly, then look again" >&2
      sudo -n sh -c 'for d in /etc/runit/sv/ryeos-*; do sv up "$d" 2>&1; sleep 3; sv status "$d" 2>&1; done' >&2 2>&1 || true
      date -u +%T.%N >&2
    fi
    wait "$start_pid"
    status=$?
    set -e
    output="$(cat "$start_log")"
    if [[ "$status" != "0" ]] && ! grep -Fq "failed to bind" <<<"$output"; then
      echo "--- the $attempt start's own output ($status)" >&2
      cat "$start_log" >&2
      echo "--- node status after the $attempt start" >&2
      timeout 20 ryeos node status --json 2>&1 | head -c 1500 >&2 || true
      echo "--- host service log tail" >&2
      sudo -n sh -c 'for f in /var/log/lillux-host-service/*/current; do tail -n 25 "$f"; done' >&2 2>&1 || true
    fi
    if [[ "$status" == "0" ]]; then
      ryeos_term_fail "the $attempt supervised start against a held port succeeded"
      printf '%s\n' "$output" >&2
      kill "$holder_pid" 2>/dev/null || true
      return 1
    fi
    if [[ "$status" == "124" ]] || grep -Fq "timed out waiting for RyeOS daemon lifecycle readiness" <<<"$output"; then
      ryeos_term_fail "the $attempt supervised start waited instead of reporting the bind failure"
      printf '%s\n' "$output" >&2
      kill "$holder_pid" 2>/dev/null || true
      return 1
    fi
    if ! grep -Fq "failed to bind" <<<"$output"; then
      ryeos_term_fail "the $attempt supervised start did not name the bind failure"
      printf '%s\n' "$output" >&2
      kill "$holder_pid" 2>/dev/null || true
      return 1
    fi
  done
  kill "$holder_pid" 2>/dev/null || true
  bounded ryeos start --bind "$original_bind"
  wait_ready
  ryeos_term_end success VERIFY "both supervised starts were refused with the bind failure"
}

mkdir -p "$PROJECT_ROOT/.ryeos/tools/smoke" "$PROJECT_ROOT/.ryeos/graphs/smoke"
# The tool's wrapper runtime declares native_resume, so a daemon restart
# respawns the process under the resumed graph instead of failing it.
cat >"$PROJECT_ROOT/.ryeos/tools/smoke/resume_runtime.yaml" <<'YAML'
category: smoke
version: "1.0.0"
executor_id: "@subprocess"
execution_protocol: "protocol:ryeos/core/opaque"
description: Native-resume runtime for the installed resume smoke fixture
native_resume: true
config:
  command: /bin/sh
  args: ["-c", "sleep 120; printf ryeos-resume-smoke-ok"]
  timeout_secs: 180
YAML
cat >"$PROJECT_ROOT/.ryeos/tools/smoke/resume.yaml" <<'YAML'
category: smoke
version: "1.0.0"
executor_id: "tool:smoke/resume_runtime"
execution_protocol: "protocol:ryeos/core/opaque"
description: Deterministic long-running fixture for installed resume smoke tests
YAML
cat >"$PROJECT_ROOT/.ryeos/graphs/smoke/resume.yaml" <<'YAML'
version: "1.0.0"
category: smoke
description: Native-resume graph wrapping the deterministic long-running fixture
requires:
  capabilities:
    declared:
      - ryeos.execute.tool.smoke/resume
config:
  start: checkpoint
  nodes:
    checkpoint:
      node_type: gate
      next:
        type: conditional
        branches:
          - to: wait
    wait:
      action: {item_id: "tool:smoke/resume", ref_bindings: {}}
      next: {type: unconditional, to: done}
    done:
      node_type: return
YAML

json_value() {
  local expression="$1"
  python3 -c '
import json, sys
needle, mode = sys.argv[1].split(":", 1)
value = json.load(sys.stdin)
def walk(node):
    if isinstance(node, dict):
        if needle in node and isinstance(node[needle], str):
            yield node[needle]
        for child in node.values():
            yield from walk(child)
    elif isinstance(node, list):
        for child in node:
            yield from walk(child)
values = list(walk(value))
if mode == "first" and values:
    print(values[0])
elif mode == "all":
    print("\n".join(values))
' "$expression"
}

wait_ready() {
  local deadline=$((SECONDS + READY_TIMEOUT))
  local status
  while true; do
    status="$(timeout 5 ryeos node status --json 2>/dev/null || true)"
    if grep -Fq '"Running"' <<<"$status"; then
      return 0
    fi
    if (( SECONDS >= deadline )); then
      ryeos_term_fail "node did not become ready in ${READY_TIMEOUT}s"
      printf '%s\n' "$status" >&2
      return 1
    fi
    sleep 1
  done
}

thread_json() {
  bounded ryeos thread get --thread-id "$1"
}

wait_thread_active() {
  local thread_id="$1"
  local deadline=$((SECONDS + STATE_TIMEOUT))
  local detail states
  while (( SECONDS < deadline )); do
    if detail="$(thread_json "$thread_id" 2>/dev/null)"; then
      states="$(printf '%s' "$detail" | json_value status:all)"
      if grep -Eq '^(created|launching|running|resuming)$' <<<"$states"; then
        printf '%s' "$detail"
        return 0
      fi
    fi
    sleep 1
  done
  ryeos_term_fail "thread $thread_id did not reach an active state"
  thread_json "$thread_id" >&2 || true
  return 1
}

wait_checkpoint_ready() {
  local thread_id="$1"
  local checkpoint_file="$APP_ROOT/threads/$thread_id/checkpoints/latest.json"
  local deadline=$((SECONDS + CHECKPOINT_TIMEOUT))
  while (( SECONDS < deadline )); do
    if [[ -s "$checkpoint_file" ]] && python3 - "$checkpoint_file" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as checkpoint:
    value = json.load(checkpoint)

expected = {
    "definition_ref": "graph:smoke/resume",
    "expression_language": "rye-expr/1",
    "current_node": "wait",
}
if any(value.get(key) != expected_value for key, expected_value in expected.items()):
    raise SystemExit(1)
PY
    then
      return 0
    fi
    sleep 1
  done
  ryeos_term_fail "thread $thread_id did not produce a resumable checkpoint in ${CHECKPOINT_TIMEOUT}s"
  if [[ -f "$checkpoint_file" ]]; then
    printf '%s\n' "checkpoint: $checkpoint_file" >&2
    sed -n '1,160p' "$checkpoint_file" >&2
  fi
  thread_json "$thread_id" >&2 || true
  return 1
}

ryeos_term_info "initializing isolated node"
# The profile and host class an installed package's post-install message
# names: the standard profile on a host the operator runs.
init_args=(init --non-interactive --source "$BUNDLE_SOURCE" --node-profile standard --host-class local)
# A fresh node binds to an explicit substrate identity. This isolated node runs
# the installed binaries directly, so name the installed ryeos executable.
substrate_digest="$(sha256sum -- "$(command -v ryeos)")"
init_args+=(--substrate-image-digest "sha256:${substrate_digest%% *}" --substrate-protocol 1)
if [[ -n "$TRUST_FILE" ]]; then
  [[ -f "$TRUST_FILE" ]] || {
    ryeos_term_fail "RYEOS_SMOKE_TRUST_FILE does not exist: $TRUST_FILE"
    exit 2
  }
  init_args+=(--trust-file "$TRUST_FILE")
fi
bounded_for "$INIT_TIMEOUT" ryeos "${init_args[@]}"
host_service_setup
ryeos_term_info "signing resumable fixture"
bounded ryeos --project "$PROJECT_ROOT" sign tool:smoke/resume_runtime tool:smoke/resume graph:smoke/resume
bounded ryeos start
wait_ready
held_port_starts

ryeos_term_begin VERIFY "launching resumable fixture"
LAUNCH_JSON="$(bounded ryeos --project "$PROJECT_ROOT" execute --async graph:smoke/resume --json)"
THREAD_ID="$(printf '%s' "$LAUNCH_JSON" | json_value thread_id:first)"
if [[ -z "$THREAD_ID" ]]; then
  ryeos_term_fail "launch response contained no thread ID"
  printf '%s\n' "$LAUNCH_JSON" >&2
  exit 1
fi

BEFORE_JSON="$(wait_thread_active "$THREAD_ID")"
CHAIN_ROOT="$(printf '%s' "$BEFORE_JSON" | json_value chain_root_id:first)"
[[ -n "$CHAIN_ROOT" ]] || {
  ryeos_term_fail "thread detail contained no chain root ID"
  exit 1
}

wait_checkpoint_ready "$THREAD_ID"
ryeos_term_update "restarting active thread" "$THREAD_ID"
ryeos_term_suspend
bounded ryeos stop
bounded ryeos start
wait_ready
ryeos_term_end success VERIFY "daemon restarted"
ryeos_term_begin VERIFY "checking resumed thread"

AFTER_JSON="$(wait_thread_active "$THREAD_ID")"
AFTER_THREAD="$(printf '%s' "$AFTER_JSON" | json_value thread_id:first)"
AFTER_CHAIN="$(printf '%s' "$AFTER_JSON" | json_value chain_root_id:first)"
[[ "$AFTER_THREAD" == "$THREAD_ID" ]] || {
  ryeos_term_fail "durable thread identity changed after restart"
  exit 1
}
[[ "$AFTER_CHAIN" == "$CHAIN_ROOT" ]] || {
  ryeos_term_fail "durable chain identity changed after restart"
  exit 1
}

PROOF_JSON="$(bounded ryeos thread chain --thread-id "$THREAD_ID")"
if ! grep -Fq "$THREAD_ID" <<<"$PROOF_JSON" || ! grep -Fq "$CHAIN_ROOT" <<<"$PROOF_JSON"; then
  ryeos_term_fail "chain proof does not contain durable identities"
  printf '%s\n' "$PROOF_JSON" >&2
  exit 1
fi

ryeos_term_end success "VERIFY COMPLETE" "thread $THREAD_ID resumed in chain $CHAIN_ROOT"
printf '%s\n' "$PROOF_JSON"
