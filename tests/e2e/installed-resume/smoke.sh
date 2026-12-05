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
HOST_CONTROLLER_RESERVE_BYTES="${RYEOS_SMOKE_CONTROLLER_RESERVE_BYTES:-1073741824}"
HOST_CONTROLLER_OOM_SCORE_ADJ="${RYEOS_SMOKE_CONTROLLER_OOM_SCORE_ADJ:--500}"

# The service manager host setup must choose (runit or systemd); empty skips
# the check. RED inverts one systemd control assertion so the check is seen
# failing for its own reason.
EXPECT_MANAGER="${RYEOS_SMOKE_SERVICE_MANAGER:-}"
RED="${RYEOS_SMOKE_RED:-0}"

host_service_setup() {
  [[ "$HOST_SERVICE" == "1" ]] || return 0
  ryeos_term_info "provisioning the host service association"
  local output
  output="$(timeout 120 ryeos node host setup --confirm \
    --node-memory-bytes "$HOST_NODE_MEMORY_BYTES" --node-processes "$HOST_NODE_PROCESSES" \
    --controller-reserve-bytes "$HOST_CONTROLLER_RESERVE_BYTES" --controller-oom-score-adj "$HOST_CONTROLLER_OOM_SCORE_ADJ" 2>&1)" || {
    printf '%s\n' "$output" >&2
    return 1
  }
  printf '%s\n' "$output"
  if [[ -n "$EXPECT_MANAGER" ]] && ! grep -q "^service manager: $EXPECT_MANAGER (" <<<"$output"; then
    ryeos_term_fail "host setup did not choose $EXPECT_MANAGER"
    return 1
  fi
}

# The node's delegated cgroup: Lillux's own namespace under runit, the unit's
# delegated cgroup under systemd.
node_delegation() {
  local candidate
  for candidate in /sys/fs/cgroup/lillux-host-services/ryeos-* /sys/fs/cgroup/system.slice/ryeos-*.service/ryeos-*; do
    [[ -d "$candidate" ]] && { printf '%s\n' "$candidate"; return 0; }
  done
  return 1
}

# Informational, printed on every adapter before the workload check: the
# unit's (or enclosure's) cgroups with their events, and every process whose
# cgroup names a ryeos unit, so layouts can be compared between adapters.
dump_cgroups() {
  local delegation="$1" parent
  parent="$(dirname "$delegation")"
  echo "--- cgroups below $parent" >&2
  sudo -n find "$parent" -mindepth 1 -maxdepth 4 -type d -print \
    -exec sh -c 'cat "$1/cgroup.events" 2>/dev/null' _ {} \; >&2 || true
  echo "--- processes in ryeos cgroups" >&2
  sudo -n sh -c 'for p in /proc/[0-9]*; do c=$(cat "$p/cgroup" 2>/dev/null); case "$c" in *ryeos-*) printf "%s %s :: %s\n" "$p" "$(tr "\0" " " <"$p/cmdline" | cut -c1-90)" "$c";; esac; done' >&2 || true
}

# A process's identity is its pid and its start time (field 22 of
# /proc/<pid>/stat, the 20th after the closing parenthesis of the name), so a
# reused pid is never taken for the original. A zombie counts as gone.
proc_identity() {
  local stat
  stat="$(sed 's/^.*) //' "/proc/$1/stat" 2>/dev/null)" || return 1
  [[ -n "$stat" ]] || return 1
  [[ "$(awk '{print $1}' <<<"$stat")" == Z ]] && return 1
  printf '%s:%s\n' "$1" "$(awk '{print $20}' <<<"$stat")"
}

# The workload this test launched: the one process in the node's controller
# cgroup whose command line carries the fixture's own mark, as a
# pid:start-time identity. The launch shims the daemon spawned sit in the same
# cgroup and may end with the daemon, so they are never taken for the job.
workload_identity() {
  local delegation="$1" pid
  while read -r pid; do
    [[ -n "$pid" ]] || continue
    if tr '\0' ' ' <"/proc/$pid/cmdline" 2>/dev/null | grep -Fq -- "$WORKLOAD_MARK"; then
      proc_identity "$pid" || true
    fi
  done < <(sudo -n cat "$delegation/controller/cgroup.procs")
}

# Under systemd: the account runs exactly start, stop and kill on its own unit
# and nothing else, and cannot raise the node's ceilings.
systemd_control_checks() {
  [[ "$EXPECT_MANAGER" == systemd ]] || return 0
  local unit_path unit delegation enclosure
  unit_path="$(ls /etc/systemd/system/ryeos-*.service)"
  unit="$(basename "$unit_path")"
  delegation="$(node_delegation)"
  enclosure="$(dirname "$delegation")"
  systemctl --no-ask-password kill --kill-whom=main --signal=SIGCONT "$unit" || {
    ryeos_term_fail "the account could not run an allowed verb (kill) on $unit"
    return 1
  }
  if [[ "$RED" == "1" ]]; then
    systemctl --no-ask-password restart "$unit" || {
      echo "SYSTEMD-CONTROL FAILED: red twin: restart is refused" >&2
      return 1
    }
  elif systemctl --no-ask-password restart "$unit" 2>/dev/null; then
    ryeos_term_fail "the account could restart $unit"
    return 1
  fi
  if systemctl --no-ask-password set-property --runtime "$unit" TasksMax=1 2>/dev/null; then
    ryeos_term_fail "the account could set a property on $unit"
    return 1
  fi
  if systemctl --no-ask-password kill --signal=SIGCONT cron.service 2>/dev/null; then
    ryeos_term_fail "the account could control another unit"
    return 1
  fi
  local control
  for control in "$enclosure/memory.max" "$enclosure/pids.max" "$delegation/memory.max" "$delegation/pids.max"; do
    if ( printf 'max\n' >"$control" ) 2>/dev/null; then
      ryeos_term_fail "the account could write $control"
      return 1
    fi
  done
  echo "systemd control: kill allowed; restart, set-property, another unit and the ceilings refused"
}

systemd_retire_checks() {
  [[ "$EXPECT_MANAGER" == systemd ]] || return 0
  local unit_path name
  unit_path="$(ls /etc/systemd/system/ryeos-*.service)"
  name="$(basename "$unit_path" .service)"
  bounded ryeos stop
  timeout 60 ryeos node host retire --confirm
  local leftover
  for leftover in "$unit_path" "/etc/polkit-1/rules.d/50-lillux-$name.rules" "/var/lib/lillux-host-service/$name"; do
    if sudo -n test -e "$leftover"; then
      ryeos_term_fail "retire left $leftover"
      return 1
    fi
  done
  sudo -n journalctl --no-pager -u "$name.service" | grep -q . || {
    ryeos_term_fail "the service's journal lines did not remain after retire"
    return 1
  }
  echo "systemd retire: unit, rule and records removed; journal lines remain"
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
    timeout 120 ryeos start --bind "127.0.0.1:$held_port" >"$start_log" 2>&1 &
    start_pid=$!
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
WORKLOAD_MARK="ryeos-smoke-workload-$$-$RANDOM"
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
  args: ["-c", "sleep 120; printf ryeos-resume-smoke-ok # @WORKLOAD_MARK@"]
  timeout_secs: 180
YAML
sed -i "s/@WORKLOAD_MARK@/$WORKLOAD_MARK/" "$PROJECT_ROOT/.ryeos/tools/smoke/resume_runtime.yaml"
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
# The installed binaries need no glibc newer than the node's floor, so the
# floor named to a stranger is the floor the build really has.
glibc_floor_check() {
  local floor_file glibc_floor binary needed bin_dir
  floor_file="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)/crates/kernel/lillux/src/host_floor.rs"
  glibc_floor="$(sed -n '/^pub const GLIBC_FLOOR/,/^};/p' "$floor_file" | tr -d ' \n' | sed 's/.*major:\([0-9]*\),minor:\([0-9]*\),.*/\1.\2/')"
  [[ "$glibc_floor" =~ ^[0-9]+\.[0-9]+$ ]] || {
    ryeos_term_fail "cannot read the glibc floor from $floor_file"
    return 1
  }
  bin_dir="$(dirname "$(readlink -f "$(command -v ryeos)")")"
  for binary in "$bin_dir"/ryeos "$bin_dir"/ryeosd; do
    needed="$(objdump -T "$binary" | grep -o 'GLIBC_[0-9.]*' | sed 's/GLIBC_//' | sort -uV | tail -n1)"
    [[ -n "$needed" && "$(printf '%s\n%s\n' "$needed" "$glibc_floor" | sort -V | tail -n1)" == "$glibc_floor" ]] || {
      ryeos_term_fail "$binary needs glibc ${needed:-unknown}, newer than the floor $glibc_floor"
      return 1
    }
    ryeos_term_info "$(basename "$binary") needs glibc $needed (floor $glibc_floor)"
  done
}
glibc_floor_check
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
WORKLOADS=""
if [[ "$HOST_SERVICE" == "1" ]]; then
  DELEGATION="$(node_delegation)"
  dump_cgroups "$DELEGATION"
  STATUS_JSON="$(timeout 5 ryeos node status --json 2>/dev/null || true)"
  DAEMON_PID="$(python3 -c '
import json, sys
def find(value):
    if isinstance(value, dict):
        if isinstance(value.get("pid"), int):
            return value["pid"]
        for item in value.values():
            found = find(item)
            if found is not None:
                return found
    elif isinstance(value, list):
        for item in value:
            found = find(item)
            if found is not None:
                return found
    return None
try:
    pid = find(json.load(sys.stdin))
except ValueError:
    pid = None
print("" if pid is None else pid)' <<<"$STATUS_JSON")"
  [[ -n "$DAEMON_PID" ]] || {
    ryeos_term_fail "ryeos node status named no daemon pid"
    printf '%s\n' "$STATUS_JSON" >&2
    exit 1
  }
  WORKLOADS="$(workload_identity "$DELEGATION")"
  echo "--- daemon pid $DAEMON_PID; controller cgroup.procs: $(sudo -n cat "$DELEGATION/controller/cgroup.procs" | tr '\n' ' '); the workload (mark $WORKLOAD_MARK): $WORKLOADS" >&2
  [[ "$(wc -w <<<"$WORKLOADS")" == 1 ]] || {
    ryeos_term_fail "expected exactly one workload carrying the mark $WORKLOAD_MARK in $DELEGATION/controller, found: ${WORKLOADS:-none}"
    exit 1
  }
fi
bounded ryeos stop
if [[ "$HOST_SERVICE" == "1" ]]; then
  # Stopping signals the daemon only: the running job outlives it until the
  # next start's recovery ends it, under either service manager.
  # The launch shims the daemon spawned may end with it, and the diagnostic
  # below says so; the exact workload recorded before the stop must still be
  # the same process (same pid and start time).
  [[ "$(proc_identity "${WORKLOADS%%:*}")" == "$WORKLOADS" ]] || {
    echo "--- after the stop: the unit, its cgroup and the marked processes" >&2
    systemctl show -p ActiveState,SubState,ControlGroup,KillMode,MainPID "$(basename "$(ls /etc/systemd/system/ryeos-*.service 2>/dev/null | head -1)")" >&2 || true
    sudo -n ls -la "$(dirname "$DELEGATION")" >&2 || true
    sudo -n sh -c 'for p in /proc/[0-9]*; do tr "\0" " " <"$p/cmdline" 2>/dev/null | grep -F -- "$1" >/dev/null && echo "$p $(cat "$p/cgroup" 2>/dev/null)"; done' _ "$WORKLOAD_MARK" >&2 || true
    sudo -n journalctl --no-pager -n 40 -u "$(basename "$(ls /etc/systemd/system/ryeos-*.service 2>/dev/null | head -1)")" >&2 || true
    ryeos_term_fail "the workload $WORKLOADS did not outlive the daemon stop (the launch shims in the cgroup may end with the daemon; the workload may not). Now in the cgroup: $(sudo -n cat "$DELEGATION/controller/cgroup.procs" | tr '\n' ' ')"
    exit 1
  }
fi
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

if [[ "$HOST_SERVICE" == "1" ]]; then
  # The next start's reconcile ends what the stopped daemon left running.
  deadline=$((SECONDS + 60))
  while :; do
    remaining=""
    [[ "$(proc_identity "${WORKLOADS%%:*}")" == "$WORKLOADS" ]] && remaining="$WORKLOADS"
    [[ -z "$remaining" ]] && break
    if ((SECONDS > deadline)); then
      ryeos_term_fail "workloads from before the stop still run after the next start:$remaining"
      exit 1
    fi
    sleep 1
  done
fi
systemd_control_checks
systemd_retire_checks

ryeos_term_end success "VERIFY COMPLETE" "thread $THREAD_ID resumed in chain $CHAIN_ROOT"
printf '%s\n' "$PROOF_JSON"
