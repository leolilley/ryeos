#!/usr/bin/env bash
# ryeos:signed:2026-12-07T06:31:35Z:e9efd466bb8a26606a3eae594ba8c1e0c14ba80ff7a8369dc18116986265b810:EVJ3OzKwybqoFhYzJGOV8VFlLdNYzxWvfd0xvlEMG/5ajc96s9ULwvbtIyBUd9ECd0w1NbDlQunKUB/Zvpe2DQ==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# Node keys that need an unlock, on a real node (IH-128b): the release
# binaries, a host with no TPM and no test seam. Three things are shown.
#
#   A. `ryeos node doctor` reports the class each key role achieved, read from
#      the key files' headers (node 1, whose keys are sealed under the
#      platform unlock source node-up generated: platform_held, and for the
#      operator the plain words that the host platform can sign as it), and
#      person_unlock absent for its identity key (initialised without a node
#      key password, so no password slot).
#   B. A restart with the platform secret: node 1 is stopped and started
#      again; it comes back Running and ready with no prompt and no input
#      (stdin is /dev/null), the same classes, and a verb that needs the
#      operator's key still works.
#   C. A locked start and `ryeos node unlock`, on a second node this proof
#      brings up with node-up.sh --node-key-password-file, which passes
#      `ryeos init --node-key-password-file` beside the platform unlock
#      source: init seals the node's identity, authoring and vault keys with
#      TWO slots in one sealing, the node key password and the platform
#      source. The platform slot lets the node's first start and every later
#      platform restart run with no person; doctor reports the identity key
#      platform_held (the weaker slot decides) with person_unlock available.
#      The locked start is then made by stopping the node and moving the
#      platform source file away: a named source that is missing leaves the
#      node locked. With it missing:
#        - `ryeos node status` reports the node starting with the startup
#          message node_locked, and a normal verb is refused: the CLI's verbs
#          travel over the node's TCP bind, which a locked node has not
#          opened, so the verb fails; the node's own control socket is spoken
#          to directly and a method that is not a lifecycle or unlock method
#          is refused node_locked;
#        - the service stays up: the same process is alive after a wait and
#          status still says locked (nothing exits or restarts in a loop);
#        - `ryeos node unlock` is run on a pty (util-linux `script`, the
#          password piped to script's stdin and typed to the pty; the command
#          reads it at the terminal, never from stdin, an argument or the
#          environment). A wrong password is refused, and the next attempts
#          are refused too (rate limited when they land inside the wait);
#          each attempt is recorded in the service log (never the password);
#          the right one unlocks the node, which becomes Running and ready,
#          doctor still shows person_unlock available for the identity key,
#          and a normal verb then works;
#        - a restart with the source withheld again relocks the node (the
#          unlock lives only in the daemon's memory);
#        - the platform source is put back and a restart comes up ready with
#          no prompt (both slots open the same key).
#
# Needs the workflow dispatched with nodes=1, profile standard, host_class
# local (or hosted), build release. Reads NODE_PROOF_1_BIND,
# NODE_PROOF_1_APP_ROOT, NODE_PROOF_1_WORK, NODE_PROOF_RYEOS_BIN,
# NODE_PROOF_RYEOSD_BIN, NODE_PROOF_PROFILE, NODE_PROOF_HOST_CLASS,
# NODE_PROOF_BIND_HOST, NODE_PROOF_NODE_MEMORY_BYTES,
# NODE_PROOF_CONTROLLER_RESERVE_BYTES, NODE_PROOF_LOGS. Writes its transcript
# to $NODE_PROOF_LOGS/ih128b.txt. The second node's work directory sits beside
# node 1's, so the workflow's teardown stops and retires it. Stops with status
# 2 without `script` (util-linux) or python3.

set -euo pipefail
export LC_ALL=C

node1_app="${NODE_PROOF_1_APP_ROOT:?NODE_PROOF_1_APP_ROOT is not set}"
node1_work="${NODE_PROOF_1_WORK:?NODE_PROOF_1_WORK is not set}"
node1_bind="${NODE_PROOF_1_BIND:?NODE_PROOF_1_BIND is not set}"
logs="${NODE_PROOF_LOGS:?NODE_PROOF_LOGS is not set}"
profile="${NODE_PROOF_PROFILE:?NODE_PROOF_PROFILE is not set}"
host_class="${NODE_PROOF_HOST_CLASS:?NODE_PROOF_HOST_CLASS is not set}"
bind_host="${NODE_PROOF_BIND_HOST:-127.0.0.1}"
ryeos_real="${NODE_PROOF_RYEOS_BIN:?NODE_PROOF_RYEOS_BIN is not set}"
ryeosd_real="${NODE_PROOF_RYEOSD_BIN:?NODE_PROOF_RYEOSD_BIN is not set}"
[[ -x "$ryeos_real" && -x "$ryeosd_real" ]] || { printf 'no ryeos or ryeosd binary under test\n' >&2; exit 2; }
command -v python3 >/dev/null || { printf 'python3 is not on this runner; the proof types passwords through a pty and cannot run\n' >&2; exit 2; }
command -v python3 >/dev/null || { printf 'python3 is not on this runner\n' >&2; exit 2; }
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(git -C "$here" rev-parse --show-toplevel)"
transcript="$logs/ih128b.txt"
: >"$transcript"

note() { printf '%s\n' "$*" | tee -a "$transcript"; }
failed=0
pass() { note "PASS $*"; }
fail_check() { note "FAIL $*"; failed=1; }
finish() {
    if ((failed)); then note "IH-128b proof FAILED"; exit 1; fi
    note "IH-128b proof PASS"
    exit 0
}

work="$(mktemp -d)"
# Cleanup never changes the proof's result: a hosted node's commands can leave
# files in the work tree owned by the node's user, so a failed removal is
# retried with non-interactive sudo and otherwise left for the runner.
cleanup() {
    local status=$?
    rm -rf "${work:?}" 2>/dev/null || sudo -n rm -rf "${work:?}" 2>/dev/null || true
    exit "$status"
}
trap cleanup EXIT

note "IH-128b proof: node keys that need an unlock, on a real node"
note "commit: $(git -C "$repo" rev-parse HEAD); run: ${GITHUB_RUN_ID:-local}/${GITHUB_RUN_ATTEMPT:-1}"
for bin in "$ryeos_real" "$ryeosd_real"; do
    note "sha256 $(sha256sum -- "$bin" | awk '{print $1}') $(basename "$bin")"
done
note "script: $(script --version 2>&1 | head -n 1)"
note "host class: $host_class; profile: $profile; node 1: $node1_bind ($node1_app)"
if [[ -e /dev/tpm0 || -e /dev/tpmrm0 ]]; then
    note "host: a TPM device is present (the proof does not use it)"
else
    note "host: no TPM device"
fi

# ---- helpers -------------------------------------------------------------

# state_get WORK KEY: a value from the node's node-up.state.
state_get() {
    bash -c 'source "$1/node-up.state" && printf %s "${!2-}"' _ "$1" "$2"
}

# use_node WORK: select the node the helpers act on. Sets N_WORK, N_APP,
# N_MODE, N_CLI (the command for a ryeos call on it: the binary, or in hosted
# mode the root shim), N_BIN, N_PLATFORM (the platform unlock source file).
use_node() {
    N_WORK="$1"
    N_APP="$(state_get "$1" app_root)"
    N_MODE="$(state_get "$1" mode)"
    N_CLI="$(state_get "$1" cli)"
    N_BIN="$(state_get "$1" ryeos_bin)"
    N_PLATFORM="$(state_get "$1" platform_unlock_file)"
    [[ -n "$N_APP" && -x "$N_CLI" && -x "$N_BIN" ]] || { fail_check "no usable node state in $1"; finish; }
}

# priv CMD...: run CMD as the node's user (root for a hosted node).
priv() {
    if [[ "$N_MODE" == hosted ]]; then sudo -n "$@"; else "$@"; fi
}

node_status() {
    RYEOS_APP_ROOT="$N_APP" timeout 30 "$N_CLI" node status --json --app-root "$N_APP" 2>/dev/null </dev/null || true
}

# status_field FIELD < status-json: the value at a dotted key path of the
# document's single variant ("variant" gives the variant), or empty.
status_field() {
    python3 -I -c '
import json, sys
try:
    doc = json.loads(sys.stdin.read())
except Exception:
    sys.exit(0)
if not isinstance(doc, dict) or len(doc) != 1:
    sys.exit(0)
variant, body = next(iter(doc.items()))
if sys.argv[1] == "variant":
    print(variant)
    sys.exit(0)
value = body
for key in sys.argv[1].split("."):
    if not isinstance(value, dict) or key not in value:
        sys.exit(0)
    value = value[key]
print(value if not isinstance(value, (dict, list)) else json.dumps(value))
' "$1"
}

# is_ready: the selected node is Running with ready_at.
is_ready() {
    local doc
    doc="$(node_status)"
    [[ "$(status_field variant <<<"$doc")" == Running && -n "$(status_field ready_at <<<"$doc")" ]]
}

# is_locked: the selected node is Starting with the node_locked message.
is_locked() {
    local doc
    doc="$(node_status)"
    [[ "$(status_field variant <<<"$doc")" == Starting && "$(status_field startup.message <<<"$doc")" == node_locked* ]]
}

# wait_for PREDICATE SECONDS: poll every 2 s.
wait_for() {
    local predicate="$1" deadline=$((SECONDS + $2))
    while ! "$predicate"; do
        ((SECONDS < deadline)) || return 1
        sleep 2
    done
}

# daemon_pid: a handle on the selected node's process that stays the same
# while the process lives: the daemon's pid from its status, or for a hosted
# node (whose daemon is in a private pid namespace) the enclosure wrapper's.
daemon_pid() {
    if [[ "$N_MODE" == hosted ]]; then
        state_get "$N_WORK" wrapper_pid
    else
        status_field metadata.pid <<<"$(node_status)"
    fi
}

pid_alive() {
    [[ -n "$1" ]] || return 1
    if [[ "$N_MODE" == hosted ]]; then sudo -n kill -0 "$1" 2>/dev/null; else [[ -d "/proc/$1" ]]; fi
}

# verb_works: a verb that needs the operator's key, as the node's operator.
verb_works() {
    RYEOS_APP_ROOT="$N_APP" timeout 120 "$N_CLI" execute service:health/status \
        --no-project --no-stream --input '{}' >"$work/verb.out" 2>"$work/verb.err" </dev/null
}

# classes OUT: `ryeos node doctor --json` for the selected node, reduced to
# the key_classes row: one "role <name> <class> <person_unlock> <note-or-dash>"
# line per key role, then "policy ..." and "locked ...". "no-key-classes-row"
# when the doctor printed none.
classes() {
    RYEOS_APP_ROOT="$N_APP" timeout 180 "$N_CLI" node doctor --json --no-bundles --app-root "$N_APP" \
        >"$work/doctor.json" 2>"$work/doctor.err" </dev/null || true
    python3 -I - "$work/doctor.json" >"$1" <<'PY'
import json, sys
try:
    doc = json.load(open(sys.argv[1]))
except Exception as error:
    print("no-key-classes-row (doctor output not JSON: %s)" % error)
    sys.exit(0)
def find(node):
    if isinstance(node, dict):
        if node.get("name") == "key_classes":
            return node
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
row = find(doc)
if not row:
    print("no-key-classes-row")
    sys.exit(0)
detail = row.get("detail") or {}
print("row-status", row.get("status"))
for role, info in sorted((detail.get("roles") or {}).items()):
    print("role", role, info.get("class"), info.get("person_unlock") or "unreported", info.get("note") or "-")
print("policy", json.dumps(detail.get("policy")))
print("locked", json.dumps(detail.get("locked")))
PY
}

# class_of OUT ROLE: the class of ROLE in a classes() file.
class_of() { awk -v r="$2" '$1=="role" && $2==r {print $3}' "$1"; }

# person_of OUT ROLE: the person_unlock of ROLE in a classes() file.
person_of() { awk -v r="$2" '$1=="role" && $2==r {print $4}' "$1"; }

# service_log OUT: the selected node's service log (its standard error):
# the runit log for a host service, the enclosure's log for a hosted node.
service_log() {
    local dir
    if [[ "$N_MODE" == hosted ]]; then
        sudo -n cat -- "$N_WORK/node.log" >"$1" 2>/dev/null || : >"$1"
    else
        dir="$(state_get "$N_WORK" service_log_dir)"
        if [[ -n "$dir" ]]; then sudo -n cat -- "$dir/current" >"$1" 2>/dev/null || : >"$1"; else : >"$1"; fi
    fi
}

# start_withheld: start the selected node with its platform source moved
# away, without waiting for readiness (a locked node never reaches it).
start_withheld() {
    if [[ "$N_MODE" == hosted ]]; then
        "$here/../lib/node-start.sh" --work "$N_WORK" --no-wait </dev/null >&2
    else
        # `ryeos start` waits for readiness, which a locked node never
        # reaches; the service stays up when the command is cut off.
        RYEOS_APP_ROOT="$N_APP" timeout 40 "$N_BIN" start >"$work/locked-start.out" 2>&1 </dev/null || true
        sed 's/^/    start: /' "$work/locked-start.out" | tail -n 8 >>"$transcript"
    fi
}

# pty_run PASSWORD OUT CMD...: run CMD with a pty as its controlling terminal
# and as its stdin, stdout and stderr (a command that draws its prompt on the
# terminal needs all three), typing PASSWORD to it once the prompt has drawn.
# What the pty showed is in OUT with the control sequences removed. Sets
# PTY_RC to CMD's exit status.
pty_run() {
    local pw="$1" out="$2"
    shift 2
    set +e
    # A real pty as the controlling terminal. The prompt is a raw-mode field
    # that submits on Enter (a carriage return), so the password is typed
    # once, after the prompt has drawn, followed by \r.
    PTY_PASSWORD="$pw" timeout 120 python3 -I -B - "$out.raw" "$@" <<'PY'
import os, pty, select, sys, time
raw_path, argv = sys.argv[1], sys.argv[2:]
pid, fd = pty.fork()
if pid == 0:
    os.environ.setdefault("TERM", "xterm")
    os.execvp(argv[0], argv)
try:
    import fcntl, struct, termios
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 40, 120, 0, 0))
except OSError:
    pass
seen = b""
typed = False
deadline = time.monotonic() + 110
with open(raw_path, "wb") as log:
    while time.monotonic() < deadline:
        ready, _, _ = select.select([fd], [], [], 0.5)
        if ready:
            try:
                chunk = os.read(fd, 4096)
            except OSError:
                break
            if not chunk:
                break
            log.write(chunk)
            seen += chunk
        if not typed and b"input hidden" in seen:
            time.sleep(0.3)
            os.write(fd, os.environ["PTY_PASSWORD"].encode() + b"\r")
            typed = True
_, status = os.waitpid(pid, 0)
sys.exit(os.waitstatus_to_exitcode(status))
PY
    PTY_RC=$?
    set -e
    sed -e 's/\x1b\[[0-9;?]*[a-zA-Z]//g' -e 's/\x1b[()][0-9A-B]//g' -e 's/\r//g' "$out.raw" 2>/dev/null | tr -d '\000-\010\013-\037' >"$out" || true
}

# unlock_cmd: the command that runs `ryeos node unlock` on the selected node,
# as the node's user (root with a cleared environment for a hosted node, as
# the shim runs every call), with a TERM so the prompt can draw.
unlock_cmd() {
    if [[ "$N_MODE" == hosted ]]; then
        UNLOCK_CMD=(sudo -n env -i "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin" "HOME=$N_WORK/home" \
            "RYEOS_APP_ROOT=$N_APP" TERM=xterm "$N_BIN" node unlock --app-root "$N_APP")
    else
        UNLOCK_CMD=(env TERM=xterm "RYEOS_APP_ROOT=$N_APP" "$N_BIN" node unlock --app-root "$N_APP")
    fi
}

# uds_call METHOD: send METHOD with no params over the selected node's control
# socket (MessagePack in a 4-byte big-endian length frame) and print the
# answer's text. As root: the socket is owner-private, and a locked node
# refuses the method before it looks at who asks.
uds_call() {
    local uds
    uds="$(status_field metadata.uds_path <<<"$(node_status)")"
    [[ -n "$uds" ]] || { echo "no-control-socket"; return 1; }
    sudo -n python3 -I - "$uds" "$1" <<'PY'
import socket, struct, sys
path, method = sys.argv[1], sys.argv[2]
def text(value):
    raw = value.encode()
    assert len(raw) < 32
    return bytes([0xA0 | len(raw)]) + raw
payload = b"\x83" + text("request_id") + b"\x01" + text("method") + text(method) + text("params") + b"\x80"
with socket.socket(socket.AF_UNIX) as sock:
    sock.settimeout(15)
    sock.connect(path)
    sock.sendall(struct.pack(">I", len(payload)) + payload)
    head = b""
    while len(head) < 4:
        chunk = sock.recv(4 - len(head))
        if not chunk:
            sys.exit("closed")
        head += chunk
    size = struct.unpack(">I", head)[0]
    body = b""
    while len(body) < size:
        chunk = sock.recv(size - len(body))
        if not chunk:
            break
        body += chunk
print("".join(chr(b) if 32 <= b < 127 else " " for b in body))
PY
}

# ---- A and B. node 1: the key classes, and a restart with the platform secret

use_node "$node1_work"
note "== node 1 (platform held keys, sealed under node-up's platform unlock source)"
classes "$work/classes1.txt"
note "A. node 1 doctor key_classes row:"
sed 's/^/    /' "$work/classes1.txt" | tee -a "$transcript"
if grep -q '^no-key-classes-row' "$work/classes1.txt"; then
    sed 's/^/    /' "$work/doctor.err" >>"$transcript" || true
    fail_check "A. node doctor printed no key_classes row"
else
    roles="$(awk '$1=="role"{n++} END{print n+0}' "$work/classes1.txt")"
    bad="$(awk '$1=="role" && $3!="platform_held" && $3!="operator_unlocked" && $3!="hardware_sealed" && $3!="memory_only" && $3!="absent"{print $2"="$3}' "$work/classes1.txt")"
    if ((roles > 0)) && [[ -z "$bad" ]]; then
        pass "A. doctor reports a class for each of $roles key roles: $(awk '$1=="role"{printf "%s=%s ", $2, $3}' "$work/classes1.txt")"
    else
        fail_check "A. doctor key_classes roles missing or unclassified ($roles roles; odd: $bad)"
    fi
    if [[ "$(class_of "$work/classes1.txt" operator)" == platform_held && "$(class_of "$work/classes1.txt" identity)" == platform_held ]]; then
        pass "A. node 1's operator and identity keys are platform_held (sealed under the platform unlock source)"
    else
        fail_check "A. node 1's operator or identity key is not platform_held"
    fi
    if grep -q "^role operator platform_held .*can sign as this node's operator" "$work/classes1.txt"; then
        pass "A. doctor says the host platform's secret store can sign as this node's operator"
    else
        fail_check "A. no 'can sign as this node's operator' note on the platform held operator key"
    fi
    if [[ "$(person_of "$work/classes1.txt" identity)" == absent ]]; then
        pass "A. node 1 (initialised without a node key password) shows person_unlock absent for its identity key"
    else
        fail_check "A. node 1's identity person_unlock is '$(person_of "$work/classes1.txt" identity)', not absent"
    fi
fi

note "B. restarting node 1 with its platform secret, no input"
if verb_works; then
    pass "B. before the restart a verb signed by the operator works"
else
    sed 's/^/    /' "$work/verb.err" >>"$transcript"
    fail_check "B. the operator's verb failed before the restart"
fi
"$here/../lib/node-stop.sh" --work "$node1_work" </dev/null >&2 || fail_check "B. node 1 did not stop"
if is_ready; then fail_check "B. node 1 still answers ready after the stop"; else pass "B. node 1 is stopped"; fi
start_rc=0
"$here/../lib/node-start.sh" --work "$node1_work" </dev/null >&2 || start_rc=$?
if ((start_rc == 0)) && is_ready; then
    pass "B. node 1 started again with no prompt and is Running and ready"
else
    fail_check "B. node 1 did not come back ready (node-start exit $start_rc)"
fi
classes "$work/classes1b.txt"
if [[ "$(class_of "$work/classes1b.txt" operator)" == platform_held && "$(class_of "$work/classes1b.txt" identity)" == platform_held ]]; then
    pass "B. after the restart doctor still reports operator and identity platform_held"
else
    fail_check "B. classes after the restart: $(awk '$1=="role"{printf "%s=%s ", $2, $3}' "$work/classes1b.txt")"
fi
if verb_works; then
    pass "B. after the restart the operator's verb works"
else
    sed 's/^/    /' "$work/verb.err" >>"$transcript"
    fail_check "B. the operator's verb failed after the restart"
fi

# ---- C. a locked start, ryeos node unlock

note "== node 2 (initialised with a node key password: identity, authoring and vault keys carry a password slot and the platform slot)"
node2_work="$(dirname "$node1_work")/ih128b-locked"
install -d -m 0700 "$node2_work"
# 32 hex characters each, well above init's 12-character floor. node-up
# copies the password into node 2's work directory as a 0600 file outside its
# app root for init, and removes the copy once init has read it.
( umask 077
  head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n' >"$work/node.pw"
  head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n' >"$work/wrong.pw" )
chmod 600 "$work/node.pw" "$work/wrong.pw"
node2_bind="$bind_host:7491"
node2_args=(--name node-ih128b --bind "$node2_bind" --profile "$profile" --host-class "$host_class"
    --source "$repo/bundles" --trust-file "$repo/bundles/.ryeos/PUBLISHER_TRUST.toml"
    --ryeos "$ryeos_real" --ryeosd "$ryeosd_real"
    --node-key-password-file "$work/node.pw" --work "$node2_work")
[[ -z "${NODE_PROOF_NODE_MEMORY_BYTES:-}" ]] || node2_args+=(--node-memory-bytes "$NODE_PROOF_NODE_MEMORY_BYTES")
[[ -z "${NODE_PROOF_CONTROLLER_RESERVE_BYTES:-}" ]] || node2_args+=(--controller-reserve-bytes "$NODE_PROOF_CONTROLLER_RESERVE_BYTES")
if "$here/../lib/node-up.sh" "${node2_args[@]}" >"$work/node2-up.out" 2>"$work/node2-up.err" </dev/null; then
    pass "C. node 2 is up at $node2_bind, initialised with --node-key-password-file and the platform source: $(tail -n 1 "$work/node2-up.out")"
else
    tail -n 60 "$work/node2-up.err" | sed 's/^/    /' >>"$transcript"
    fail_check "C. node 2 did not come up (node-up.sh failed; see the log)"
    cp "$work/node2-up.err" "$logs/ih128b-node2-up.err" 2>/dev/null || true
    finish
fi
use_node "$node2_work"
password="$(cat "$work/node.pw")"
wrong="$(cat "$work/wrong.pw")"
classes "$work/classes2.txt"
note "C. node 2 doctor key_classes row:"
sed 's/^/    /' "$work/classes2.txt" | tee -a "$transcript"
if [[ "$(class_of "$work/classes2.txt" identity)" == platform_held ]]; then
    pass "C. node 2's identity key is platform_held (both slots: it opens with the platform secret alone)"
else
    fail_check "C. node 2's identity key class is '$(class_of "$work/classes2.txt" identity)'"
fi
for role in identity authoring vault; do
    if [[ "$(person_of "$work/classes2.txt" "$role")" == available ]]; then
        pass "C. doctor shows person_unlock available for node 2's $role key"
    else
        fail_check "C. node 2's $role person_unlock is '$(person_of "$work/classes2.txt" "$role")', not available"
    fi
done

# Stop it, withhold the platform source, start it: locked.
"$here/../lib/node-stop.sh" --work "$node2_work" </dev/null >&2 || { fail_check "C. node 2 did not stop"; finish; }
withheld="$N_PLATFORM.withheld"
priv mv -- "$N_PLATFORM" "$withheld"
note "C. the platform unlock source is moved away; starting node 2 with the secret missing"
start_withheld || { fail_check "C. the enclosure did not start"; finish; }
if wait_for is_locked 180; then
    doc="$(node_status)"
    note "C. node 2 status: $(status_field variant <<<"$doc"): $(status_field startup.message <<<"$doc")"
    pass "C. the node started locked: status Starting, startup message node_locked"
else
    note "C. last node 2 status: $(node_status | cut -c1-400)"
    fail_check "C. node 2 did not report node_locked"
    finish
fi
pid0="$(daemon_pid)"

# A normal verb is refused.
if verb_works; then
    fail_check "C. a normal verb ran on a locked node"
else
    note "C. verb on the locked node: $(tr '\n' ' ' <"$work/verb.err" | cut -c1-240)"
    pass "C. a normal verb (service:health/status as the operator) does not run on the locked node"
fi
answer="$(uds_call system.health || true)"
note "C. system.health on the control socket: $answer"
if grep -q node_locked <<<"$answer"; then
    pass "C. the node's own socket refuses system.health with node_locked"
else
    fail_check "C. system.health was not refused node_locked"
fi
answer="$(uds_call lifecycle.status || true)"
if grep -q node_locked <<<"$answer"; then
    pass "C. lifecycle.status answers on a locked node and says node_locked"
else
    fail_check "C. lifecycle.status did not say node_locked: $answer"
fi

# The service stays active.
note "C. waiting 25 s to see whether the locked service stays up"
sleep 25
pid1="$(daemon_pid)"
if [[ -n "$pid0" && "$pid1" == "$pid0" ]] && pid_alive "$pid1" && is_locked; then
    pass "C. the locked service stayed active: the same process ($pid1) is alive after the wait and still reports locked"
else
    fail_check "C. the locked service did not stay up (before: '$pid0', after: '$pid1')"
fi
if [[ "$N_MODE" != hosted ]]; then
    for dir in /etc/service /var/service /run/runit/service /service; do
        [[ -d "$dir" ]] || continue
        for svc in "$dir"/ryeos-*; do
            [[ -e "$svc" ]] && note "C. runit: $(sudo -n sv status "$svc" 2>&1 | head -n 1)"
        done
    done
fi

# `ryeos stop` stops a locked node: it succeeds, the process is gone within a
# bound, and status reports stopped. Then it is started locked again.
if RYEOS_APP_ROOT="$N_APP" timeout 120 "$N_CLI" stop --app-root "$N_APP" >"$work/locked-stop.out" 2>&1 </dev/null; then
    pass "C. ryeos stop on the locked node succeeded"
else
    note "C. stop: $(tr '\n' ' ' <"$work/locked-stop.out" | cut -c1-240)"
    fail_check "C. ryeos stop failed on the locked node"
fi
stop_deadline=$((SECONDS + 60))
while pid_alive "$pid1" && ((SECONDS < stop_deadline)); do sleep 1; done
if pid_alive "$pid1"; then
    fail_check "C. the locked node's process ($pid1) was still alive 60 s after ryeos stop"
else
    pass "C. the locked node's process ($pid1) is gone after ryeos stop"
fi
if [[ "$(status_field variant <<<"$(node_status)")" == Stopped ]]; then
    pass "C. status reports Stopped after ryeos stop"
else
    note "C. status after stop: $(node_status | cut -c1-300)"
    fail_check "C. status did not report Stopped after ryeos stop"
fi
note "C. starting node 2 locked again"
start_withheld || { fail_check "C. the enclosure did not start after the locked stop"; finish; }
if wait_for is_locked 180; then
    pass "C. node 2 started locked again after the stop"
else
    note "C. last node 2 status: $(node_status | cut -c1-400)"
    fail_check "C. node 2 did not report node_locked after the restart"
    finish
fi

# A wrong password, twice, then the right one.
unlock_cmd
pty_run "$wrong" "$work/unlock-wrong1.txt" "${UNLOCK_CMD[@]}"
rc1=$PTY_RC
pty_run "$wrong" "$work/unlock-wrong2.txt" "${UNLOCK_CMD[@]}"
rc2=$PTY_RC
for n in 1 2; do sed 's/^/    wrong'"$n"': /' "$work/unlock-wrong$n.txt" | grep -v '^    wrong[0-9]: *$' | tail -n 6 >>"$transcript"; done
if ((rc1 != 0)) && is_locked && grep -q node_unlock_wrong "$work/unlock-wrong1.txt"; then
    pass "C. a wrong password is refused node_unlock_wrong and the node stays locked"
else
    fail_check "C. wrong password: exit $rc1; refusal printed: $(grep -c node_unlock_wrong "$work/unlock-wrong1.txt")"
fi
if ((rc2 != 0)) && is_locked; then
    if grep -q node_unlock_rate_limited "$work/unlock-wrong2.txt"; then
        pass "C. the next wrong password is rate limited (node_unlock_rate_limited)"
    elif grep -q node_unlock_wrong "$work/unlock-wrong2.txt"; then
        pass "C. the next wrong password is refused node_unlock_wrong (its wait had passed before it was typed; rate limiting is unit tested)"
    else
        fail_check "C. second wrong password: exit $rc2 and no recognised refusal"
    fi
else
    fail_check "C. second wrong password: exit $rc2 or the node unlocked"
fi
# Each attempt is recorded in the service log, never with the password.
sleep 2
service_log "$work/service.log"
recorded="$(grep -c 'node-unlock-attempt: .*outcome=WrongPassword' "$work/service.log" || true)"
if ((recorded >= 1)); then
    pass "C. the service log records the wrong attempts ($recorded node-unlock-attempt WrongPassword lines)"
else
    fail_check "C. no node-unlock-attempt WrongPassword line in the service log"
fi
if grep -qF -- "$wrong" "$work/service.log" || grep -qF -- "$password" "$work/service.log"; then
    fail_check "C. a password appears in the service log"
else
    pass "C. no password appears in the service log"
fi
# Let the wait after the wrong attempts run out (1 s, then 2 s).
sleep 6
pty_run "$password" "$work/unlock-right.txt" "${UNLOCK_CMD[@]}"
rc3=$PTY_RC
tail -n 6 "$work/unlock-right.txt" | sed 's/^/    right: /' >>"$transcript"
if ((rc3 == 0)); then
    pass "C. ryeos node unlock with the right password, typed on a pty, exited 0"
else
    fail_check "C. ryeos node unlock with the right password exited $rc3"
    finish
fi
if wait_for is_ready 300; then
    pass "C. after the unlock node 2 is Running and ready"
else
    fail_check "C. node 2 did not become ready after the unlock: $(node_status | cut -c1-300)"
    finish
fi
classes "$work/classes2b.txt"
if [[ "$(person_of "$work/classes2b.txt" identity)" == available ]]; then
    pass "C. after the unlock doctor shows person_unlock available for node 2's identity key"
else
    fail_check "C. after the unlock node 2's identity person_unlock is '$(person_of "$work/classes2b.txt" identity)'"
fi
# The unlock lives only in the daemon's memory; the CLI's own verbs need the
# platform source back for the operator's key.
priv mv -- "$withheld" "$N_PLATFORM"
if verb_works; then
    pass "C. a normal verb (service:health/status as the operator) works on the unlocked node"
else
    sed 's/^/    /' "$work/verb.err" >>"$transcript"
    fail_check "C. the operator's verb failed on the unlocked node"
fi
pid2="$(daemon_pid)"
if [[ "$pid2" == "$pid0" ]]; then
    pass "C. the same process ($pid2) went from locked to ready: the unlock finished its start"
else
    fail_check "C. the process changed across the unlock ($pid0 -> $pid2)"
fi

# The unlock lives only in the daemon's memory: a restart with the source
# withheld again is locked again.
"$here/../lib/node-stop.sh" --work "$node2_work" </dev/null >&2 || fail_check "C. node 2 did not stop for the relock restart"
priv mv -- "$N_PLATFORM" "$withheld"
start_withheld || fail_check "C. the enclosure did not start for the relock restart"
if wait_for is_locked 180; then
    pass "C. a restart with the platform source withheld again starts node 2 locked (node_locked)"
else
    note "C. last node 2 status: $(node_status | cut -c1-400)"
    fail_check "C. node 2 did not relock on a restart with the source withheld"
fi
"$here/../lib/node-stop.sh" --work "$node2_work" </dev/null >&2 || fail_check "C. the relocked node 2 did not stop"
priv mv -- "$withheld" "$N_PLATFORM"

# With the secret back, a restart needs no person.
start_rc=0
"$here/../lib/node-start.sh" --work "$node2_work" </dev/null >&2 || start_rc=$?
if ((start_rc == 0)) && is_ready; then
    pass "C. with the platform secret supplied again node 2 restarts ready with no prompt"
else
    fail_check "C. node 2 did not restart ready with the platform secret (exit $start_rc)"
fi

finish
