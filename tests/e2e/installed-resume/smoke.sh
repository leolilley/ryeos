#!/usr/bin/env bash
# Golden-path smoke for an installed ryeos distribution. Exercises durable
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

# The workload this test launched: the one process in the node's delegation
# (the controller leaf or a job's own scope) whose command line carries the
# fixture's own mark, as a pid:start-time identity. The launch shims the
# daemon spawned may end with the daemon, so they are never taken for the job.
workload_identity() {
  local delegation="$1" pid
  while read -r pid; do
    [[ -n "$pid" ]] || continue
    if tr '\0' ' ' <"/proc/$pid/cmdline" 2>/dev/null | grep -Fq -- "$WORKLOAD_MARK"; then
      proc_identity "$pid" || true
    fi
  done < <(sudo -n sh -c 'cat "$1"/*/cgroup.procs' _ "$delegation")
}

# The daemon's own environment as the service manager started it: exactly the
# variables the unit lists plus the ones the manager itself adds to every
# service (documented in systemd.exec). A variable outside both sets means the
# unit leaks the manager's or the caller's environment into the node.
daemon_environment_check() {
  [[ "$EXPECT_MANAGER" == systemd ]] || return 0
  local pid="$1" unit listed allowed environ name unexpected="" missing=""
  unit="$(ls /etc/systemd/system/ryeos-*.service)"
  listed="$(sed -n 's/^Environment="\{0,1\}\([A-Za-z_][A-Za-z0-9_]*\)=.*/\1/p' "$unit" | tr '\n' ' ')"
  # systemd.exec(5), "Environment Variables in Spawned Processes", for the
  # floor version (254): PATH, LANG, the invocation and journal variables,
  # and the memory-pressure pair set for a unit with memory accounting.
  # The one list of what systemd adds, shared with the unit test in Lillux.
  local fixed_file fixed
  fixed_file="$(dirname "${BASH_SOURCE[0]}")/../../../crates/kernel/lillux/src/host_service/systemd-fixed-variables.txt"
  [[ -r "$fixed_file" ]] || {
    ryeos_term_fail "the shared list of systemd's own variables is missing: $fixed_file"
    return 1
  }
  fixed="$(grep -v '^#' "$fixed_file" | grep -v '^$' | tr '\n' ' ')"
  [[ -n "$fixed" ]] || {
    ryeos_term_fail "the shared list of systemd's own variables is empty"
    return 1
  }
  allowed="$listed $fixed"
  # Read as root: the daemon runs as root, and the redirection of a plain
  # `sudo cmd </proc/...` would be opened by this unprivileged shell.
  environ="$(sudo -n cat "/proc/$pid/environ" | tr '\0' '\n')" || {
    ryeos_term_fail "could not read the daemon's environment as root"
    return 1
  }
  # The environment twin: one variable no unit names and systemd never adds is
  # appended to what was read, so the comparison below is seen refusing it.
  if [[ "$RED" == "environment" ]]; then
    environ="$environ"$'\n'"SMOKE_PLANTED_EXTRA=1"
  fi
  # A successful read of an empty environment is the daemon having been
  # started with none (it re-executes with exactly the listed variables); it
  # fails only when the unit lists variables the daemon does not have.
  echo "--- the daemon $pid ($(sudo -n cat "/proc/$pid/cmdline" | tr '\0' ' ' | cut -c1-80)) environment as started (names only): $(cut -d= -f1 <<<"$environ" | tr '\n' ' ')" >&2
  local main_pid main_environ
  main_pid="$(systemctl show -p MainPID --value "$(basename "$unit")")"
  main_environ="$(sudo -n cat "/proc/$main_pid/environ" | tr '\0' '\n')" || {
    ryeos_term_fail "could not read the unit's main process environment as root"
    return 1
  }
  echo "--- the unit's main process $main_pid environment names: $(cut -d= -f1 <<<"$main_environ" | tr '\n' ' ')" >&2
  # An empty read is believed only when the same root read mechanism returns
  # a non-empty environment for a control process (the sudo shell itself), so
  # an empty daemon environment is the daemon holding nothing, not a read that
  # proves nothing.
  if [[ -z "$environ" ]]; then
    local control
    control="$(sudo -n sh -c 'cat /proc/$$/environ' | tr '\0' '\n')" || {
      ryeos_term_fail "the control read of a root process environment failed"
      return 1
    }
    [[ -n "$control" ]] || {
      ryeos_term_fail "the control root read returned an empty environment, so an empty daemon read proves nothing"
      return 1
    }
  fi
  while read -r name; do
    [[ -n "$name" ]] || continue
    case " $allowed " in
      *" $name "*) ;;
      *) unexpected="$unexpected $name" ;;
    esac
  done < <(cut -d= -f1 <<<"$environ")
  for name in $listed; do
    grep -q "^$name=" <<<"$environ" || missing="$missing $name"
  done
  [[ -z "$unexpected" ]] || {
    if [[ "$RED" == "environment" ]]; then
      echo "SYSTEMD-ENVIRONMENT FAILED: red twin: planted variable is refused:$unexpected" >&2
    fi
    ryeos_term_fail "the daemon started with variables the unit does not name and systemd does not add:$unexpected"
    return 1
  }
  [[ -z "$missing" ]] || {
    ryeos_term_fail "variables the unit lists are missing from the daemon's environment:$missing"
    return 1
  }
  # The unit's main process is held to the same rule, so a launcher between
  # systemd and the daemon cannot carry other variables unchecked.
  unexpected=""
  while read -r name; do
    [[ -n "$name" ]] || continue
    case " $allowed " in
      *" $name "*) ;;
      *) unexpected="$unexpected $name" ;;
    esac
  done < <(cut -d= -f1 <<<"$main_environ")
  [[ -z "$unexpected" ]] || {
    ryeos_term_fail "the unit's main process $main_pid started with variables the unit does not name and systemd does not add:$unexpected"
    return 1
  }
}

# A daemon that is killed instead of stopped leaves its jobs where they ran:
# the service manager must not sweep them, and the next start settles them.
# The resumed thread has a fresh marked workload by now; kill the daemon
# with no graceful drain and no restart, through each manager's own force path
# (systemd: kill the main process, then stop, so Restart=on-failure does not
# fire; runit: run once, then kill, so the supervisor does not restart it).
force_kill_daemon() {
  if [[ "$EXPECT_MANAGER" == systemd ]]; then
    local unit
    unit="$(basename "$(ls /etc/systemd/system/ryeos-*.service)")"
    systemctl --no-ask-password kill --kill-whom=main --signal=SIGKILL "$unit"
    systemctl --no-ask-password stop --no-block "$unit"
  else
    local service
    service="$(ls -d /etc/runit/runsvdir/default/ryeos-* | head -1)"
    sudo -n sv o "$service"
    sudo -n sv k "$service"
  fi
}

# The daemon's pid as the node itself reports it.
node_daemon_pid() {
  timeout 5 ryeos node status --json 2>/dev/null | python3 -c '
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
print("" if pid is None else pid)'
}

killed_daemon_check() {
  local delegation workload deadline daemon_pid restarts_before="" unit=""
  delegation="$(node_delegation)"
  deadline=$((SECONDS + 60))
  workload=""
  while [[ -z "$workload" ]] && ((SECONDS < deadline)); do
    workload="$(workload_identity "$delegation")"
    [[ -n "$workload" ]] || sleep 1
  done
  [[ "$(wc -w <<<"$workload")" == 1 ]] || {
    ryeos_term_fail "expected one resumed workload carrying the mark $WORKLOAD_MARK, found: ${workload:-none}"
    return 1
  }
  daemon_pid="$(node_daemon_pid)"
  [[ -n "$daemon_pid" ]] || {
    ryeos_term_fail "ryeos node status named no daemon pid after the restart"
    return 1
  }
  if [[ "$EXPECT_MANAGER" == systemd ]]; then
    unit="$(basename "$(ls /etc/systemd/system/ryeos-*.service)")"
    restarts_before="$(systemctl show -p NRestarts --value "$unit")"
  fi
  force_kill_daemon
  deadline=$((SECONDS + 30))
  while [[ -n "$(proc_identity "$daemon_pid")" ]] && ((SECONDS < deadline)); do
    sleep 0.2
  done
  [[ -z "$(proc_identity "$daemon_pid")" ]] || {
    ryeos_term_fail "the daemon $daemon_pid did not end after the forced kill"
    return 1
  }
  if [[ -n "$unit" ]]; then
    # The unit must read down and must not have restarted across the kill, or
    # a fresh daemon, not the manager, would have ended the job.
    # A main process killed by a signal leaves the unit `failed`, not
    # `inactive`: both are down.
    unit_is_down() {
      case "$(systemctl show -p ActiveState --value "$unit")" in
        inactive | failed) return 0 ;;
        *) return 1 ;;
      esac
    }
    deadline=$((SECONDS + 30))
    while ! unit_is_down && ((SECONDS < deadline)); do
      sleep 0.2
    done
    unit_is_down || {
      ryeos_term_fail "$unit did not read down after the forced kill"
      return 1
    }
    [[ "$(systemctl show -p NRestarts --value "$unit")" == "$restarts_before" ]] || {
      ryeos_term_fail "$unit restarted across the forced kill, so the survival check would prove nothing"
      return 1
    }
  fi
  [[ "$(proc_identity "${workload%%:*}")" == "$workload" ]] || {
    ryeos_term_fail "the workload $workload did not survive a killed daemon; the service manager swept it"
    return 1
  }
  echo "killed daemon: the workload $workload outlived it"
  # The next start settles the survivor: the exact workload (pid and start
  # time) must be gone within a bounded wait. If the start is refused because
  # the controller leaf is still occupied, that refusal must be the one named
  # here, so a change to it is noticed; the leaf is then cleared so the smoke
  # can go on.
  local start_output start_status=0
  start_output="$(bounded ryeos start 2>&1)" || start_status=$?
  if ((start_status != 0)); then
    grep -Fq "controller leaf is occupied or frozen" <<<"$start_output" || {
      ryeos_term_fail "start after a killed daemon failed with an unexpected refusal"
      printf '%s\n' "$start_output" >&2
      return 1
    }
    echo "start after a killed daemon is refused: the controller leaf is occupied"
    sudo -n sh -c 'for leaf in "$1"/*/; do [ "$leaf" = "$1/controller/" ] || echo 1 >"$leaf/cgroup.kill"; done; echo 1 >"$1/controller/cgroup.kill"' _ "$delegation"
    deadline=$((SECONDS + 30))
    while [[ -n "$(proc_identity "${workload%%:*}")" ]] && ((SECONDS < deadline)); do
      sleep 0.5
    done
    bounded ryeos start
  else
    deadline=$((SECONDS + 30))
    while [[ -n "$(proc_identity "${workload%%:*}")" ]] && ((SECONDS < deadline)); do
      sleep 0.5
    done
    [[ -z "$(proc_identity "${workload%%:*}")" ]] || {
      ryeos_term_fail "the workload $workload survived the next start"
      return 1
    }
    echo "the next start ended the survivor $workload"
  fi
  wait_ready
}

# Under systemd: a daemon ended by a fatal signal leaves its cause. The signal
# is sent through the unit's own kill verb; the daemon's recorder writes the
# line to its cause file, systemd's journal for the unit holds how the main
# process ended, and after the restart `ryeos node doctor` shows the cause the
# stopped run left. (SIGKILL leaves no in-process line, so it does not count.)
fatal_signal_cause_check() {
  [[ "$EXPECT_MANAGER" == systemd ]] || return 0
  local unit old_pid new_pid deadline down_since=""
  unit="$(basename "$(ls /etc/systemd/system/ryeos-*.service)")"
  old_pid="$(node_daemon_pid)"
  [[ -n "$old_pid" ]] || {
    ryeos_term_fail "ryeos node status named no daemon pid before the fatal signal"
    return 1
  }
  systemctl --no-ask-password kill --kill-whom=main --signal=SIGSEGV "$unit"
  deadline=$((SECONDS + 30))
  while [[ -n "$(proc_identity "$old_pid")" ]] && ((SECONDS < deadline)); do
    sleep 0.2
  done
  [[ -z "$(proc_identity "$old_pid")" ]] || {
    ryeos_term_fail "the daemon $old_pid did not end after SIGSEGV"
    return 1
  }
  # The unit restarts on failure; if it stays down, start it as an operator
  # would.
  deadline=$((SECONDS + 90))
  while true; do
    new_pid="$(node_daemon_pid)"
    if [[ -n "$new_pid" && "$new_pid" != "$old_pid" ]]; then
      break
    fi
    case "$(systemctl show -p ActiveState --value "$unit")" in
      inactive | failed)
        down_since="${down_since:-$SECONDS}"
        if ((SECONDS - down_since >= 10)); then
          bounded ryeos start
          down_since=""
        fi
        ;;
      *) down_since="" ;;
    esac
    ((SECONDS < deadline)) || {
      ryeos_term_fail "no new daemon after SIGSEGV within 90s"
      return 1
    }
    sleep 1
  done
  wait_ready
  sudo -n journalctl --no-pager -u "$unit" | grep -Eq 'status=11/SEGV|SIGSEGV|Segmentation' || {
    ryeos_term_fail "the unit's journal does not show the main process ended by SIGSEGV"
    sudo -n journalctl --no-pager -n 60 -u "$unit" >&2 || true
    return 1
  }
  local cause=""
  deadline=$((SECONDS + 60))
  while [[ "$cause" != "fatal signal SIGSEGV (11)" ]] && ((SECONDS < deadline)); do
    cause="$(timeout 60 ryeos node doctor --no-bundles --json 2>/dev/null | python3 -c '
import json, sys
try:
    doctor = json.load(sys.stdin)
except ValueError:
    sys.exit(0)
for check in doctor.get("checks", []):
    if check.get("name") == "node_journal":
        detail = check.get("detail", check)
        stop = detail.get("last_stop") or {}
        print(stop.get("cause") or "")
' || true)"
    [[ "$cause" == "fatal signal SIGSEGV (11)" ]] || sleep 2
  done
  [[ "$cause" == "fatal signal SIGSEGV (11)" ]] || {
    ryeos_term_fail "ryeos node doctor does not show the cause of the last stop after SIGSEGV: ${cause:-none}"
    timeout 60 ryeos node doctor --no-bundles --json 2>&1 | head -n 80 >&2 || true
    return 1
  }
  echo "fatal signal: the unit's journal shows the main process ended by SIGSEGV; doctor shows last stop cause: $cause"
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

# The installed image's own mode, restored on every exit (smoke_exit calls it
# before any other cleanup). The image is the daemon, not the ryeos command the
# account runs here, so the product's status reader stays usable as the account.
IMAGE_RESTORE_PATH=""
IMAGE_RESTORE_MODE=""
restore_image_mode() {
  [[ -n "$IMAGE_RESTORE_PATH" ]] || return 0
  sudo -n chmod "$IMAGE_RESTORE_MODE" "$IMAGE_RESTORE_PATH" 2>/dev/null || true
  IMAGE_RESTORE_PATH=""
}

check_failed_status() {
  local record="$1" started="$2" failed_json
  grep -qiE 'permission denied|EACCES' <<<"$record" || {
    ryeos_term_fail "the failed launch's record does not name the exec refusal"
    return 1
  }
  failed_json="$(printf '%s' "$record" | python3 -c '
import json, sys
def find(value):
    if isinstance(value, dict):
        if "failed_at" in value and value.get("failed_at") and "started_at" in value:
            return value
        for item in value.values():
            found = find(item)
            if found:
                return found
    elif isinstance(value, list):
        for item in value:
            found = find(item)
            if found:
                return found
    return None
try:
    out = find(json.load(sys.stdin))
except ValueError:
    out = None
print(json.dumps({"started_at": out["started_at"], "failed_at": out["failed_at"]}) if out else "")')"
  [[ -n "$failed_json" ]] || {
    ryeos_term_fail "the status carries no failed_at/started_at for the launch failure"
    return 1
  }
  python3 - "$started" "$failed_json" <<'PYTHON'
import json, sys
started = sys.argv[1]
doc = json.loads(sys.argv[2])
# ISO-8601 UTC strings of one shape compare as text; the failure is after this start.
failed = doc["failed_at"]
if not failed.replace("Z", "") >= started.replace("Z", ""):
    sys.exit(f"failed_at {failed} is not after the start {started}")
print(f"failure record: started_at={doc['started_at']} failed_at={failed} (after the start at {started})")
PYTHON
}

# A host-service launch that fails AFTER the launcher dropped to the account is
# recorded, not lost. The image the association names (the unit's ExecStart) is
# made unexecutable for the account but still readable (0744, owner root; the
# account's own start reads the image to compute the substrate identity before
# it asks the unit to start, and refuses earlier if it cannot): the launcher,
# still root, opens it and the failure record, drops, and the exec is refused
# for the account. The record is read back through the product's own status
# reader; then the mode is restored and a clean start leaves no failure.
launch_failure_check() {
  [[ "$EXPECT_MANAGER" == systemd ]] || return 0
  local unit_path unit image owner mode started record start_out start_status
  unit_path="$(ls /etc/systemd/system/ryeos-*.service)"
  unit="$(basename "$unit_path")"
  image="$(sed -n 's/^ExecStart="\([^"]*\)".*/\1/p' "$unit_path" | head -n 1)"
  [[ -n "$image" ]] || {
    ryeos_term_fail "the unit names no image: $unit_path"
    return 1
  }
  owner="$(stat -c %u "$image")"
  mode="$(stat -c %a "$image")"
  [[ "$owner" == 0 ]] || {
    ryeos_term_fail "the association's image is not root-owned: $image ($owner)"
    return 1
  }
  ryeos_term_begin VERIFY "a launch that fails after the credential drop is recorded"
  echo "image (the unit's ExecStart): $image owner=$owner mode=$mode"
  bounded ryeos stop
  IMAGE_RESTORE_PATH="$image"
  IMAGE_RESTORE_MODE="$mode"
  sudo -n chmod 0744 "$image"
  started="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  # The product's own start: it asks the unit to start, finds the launcher's
  # failure record and reports it. Stopped-and-wanted-up is what makes status
  # read the record, so the start is what sets the desired state too.
  set +e
  start_out="$(timeout 120 ryeos start 2>&1)"
  start_status=$?
  set -e
  echo "--- the refused start's own output (exit $start_status)"
  printf '%s\n' "$start_out" | head -c 2000
  echo
  if [[ "$start_status" == "0" ]]; then
    ryeos_term_fail "a start whose image refuses the account succeeded"
    return 1
  fi
  # The product's start has just read the launcher's record and printed it: it
  # must name the refusal the account's exec got, and say the launch failed
  # before node lifecycle control.
  grep -qiE 'permission denied|EACCES' <<<"$start_out" || {
    ryeos_term_fail "the refused start does not name the exec refusal"
    return 1
  }
  grep -Fq "before node lifecycle control" <<<"$start_out" || {
    ryeos_term_fail "the refused start does not say the launch failed before node lifecycle control"
    return 1
  }
  record="$(timeout 20 ryeos node status --json 2>&1 || true)"
  echo "--- status read while the image refused its account (failure record)"
  printf '%s\n' "$record" | head -c 3000
  echo
  if grep -q '"Failed"' <<<"$record"; then
    check_failed_status "$record" "$started" || return 1
  else
    echo "status read: not Failed (the desired state is not up after a refused start); the start's own output above is the record read through the product"
  fi
  sudo -n systemctl stop "$unit" || true
  restore_image_mode
  echo "image mode restored: $(stat -c %a "$image")"
  bounded ryeos start
  wait_ready
  record="$(timeout 20 ryeos node status --json 2>&1 || true)"
  if grep -qiE 'permission denied|EACCES|"failed_at": *"' <<<"$record"; then
    ryeos_term_fail "a clean start still reads a launch failure"
    printf '%s\n' "$record" | head -c 2000 >&2
    return 1
  fi
  echo "--- status after the clean start (no failure)"
  printf '%s\n' "$record" | head -c 1500
  echo
  ryeos_term_end success VERIFY "a failed launch after the credential drop was recorded and a clean start left no failure"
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
  if [[ "$EXPECT_MANAGER" == systemd ]]; then
    echo "--- the unit's journal" >&2
    sudo -n journalctl --no-pager -n 150 -u 'ryeos-*.service' >&2 2>&1 || true
    sudo -n systemctl --no-pager status 'ryeos-*.service' >&2 2>&1 || true
  fi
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
  restore_image_mode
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
    if [[ "$status" == "124" ]] || grep -Fq "timed out waiting for ryeos daemon lifecycle readiness" <<<"$output"; then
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
init_args=(init --non-interactive --confirm-plan --source "$BUNDLE_SOURCE" --node-profile standard --host-class local)
# A fresh node binds to an explicit substrate identity. This isolated node runs
# the installed binaries directly, so offer their native substrate identity;
# `ryeos start` refuses a node whose binaries no longer match it.
substrate_digest="$(ryeos node substrate-digest --bin-dir "$(dirname -- "$(command -v ryeos)")")"
init_args+=(--substrate-image-digest "$substrate_digest" --substrate-protocol 1)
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
  daemon_environment_check "$DAEMON_PID"
  WORKLOADS="$(workload_identity "$DELEGATION")"
  echo "--- daemon pid $DAEMON_PID; delegation cgroup.procs: $(sudo -n sh -c 'cat "$1"/*/cgroup.procs' _ "$DELEGATION" | tr '\n' ' '); the workload (mark $WORKLOAD_MARK): $WORKLOADS" >&2
  [[ "$(wc -w <<<"$WORKLOADS")" == 1 ]] || {
    ryeos_term_fail "expected exactly one workload carrying the mark $WORKLOAD_MARK in $DELEGATION, found: ${WORKLOADS:-none}"
    exit 1
  }
fi
bounded ryeos stop
if [[ "$HOST_SERVICE" == "1" ]]; then
  # A graceful stop is the daemon's own: it drains its attached threads and
  # proves each job's process group dead before it exits, under either service
  # manager. So the exact workload recorded before the stop (same pid and
  # start time) must be gone, and nothing may be left to the service manager.
  # (A daemon that is killed instead leaves its jobs to the next start's
  # start; the unit's KillMode=process keeps that so.)
  [[ -z "$(proc_identity "${WORKLOADS%%:*}")" ]] || {
    echo "--- after the stop: the unit, its cgroup and the marked processes" >&2
    sudo -n sh -c 'for p in /proc/[0-9]*; do tr "\0" " " <"$p/cmdline" 2>/dev/null | grep -F -- "$1" >/dev/null && echo "$p $(cat "$p/cgroup" 2>/dev/null)"; done' _ "$WORKLOAD_MARK" >&2 || true
    ryeos_term_fail "the workload $WORKLOADS still runs after a graceful stop, which proves its jobs dead before the daemon exits"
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
  killed_daemon_check
fi
fatal_signal_cause_check
systemd_control_checks
launch_failure_check
systemd_retire_checks

ryeos_term_end success "VERIFY COMPLETE" "thread $THREAD_ID resumed in chain $CHAIN_ROOT"
printf '%s\n' "$PROOF_JSON"
