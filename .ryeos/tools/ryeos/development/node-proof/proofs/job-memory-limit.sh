#!/usr/bin/env bash
# ryeos:signed:2026-12-05T13:29:22Z:c67303b5dfe4dd0e932614fa7327521b1d8c30213d103b378a8bf0782b188ffe:MOoy0hYoUwBV6WQgEeRkdfW5omOMWUVnHJku55JIFitm4gBtixflYfA3YWllR6MfpsGF3oFCiOExwhk4BP/dCg==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# A job that exceeds its own memory ceiling is ended by the kernel inside its
# own scope and the daemon is unaffected. On node 1, an ordinary project tool
# holds far more memory than the job ceiling (the envelope less the controller
# reserve); its thread must fail job_memory_limit_exceeded. Then the daemon
# still answers, `ryeos node doctor` passes, its process is the same one, a
# second ordinary tool completes, and no job leaf remains.
#
# Run it with a small envelope so the allocation passes the ceiling quickly,
# e.g. node_memory_bytes=1073741824 and controller_reserve_bytes=268435456.
#
# Reads NODE_PROOF_NODES, NODE_PROOF_1_BIND, NODE_PROOF_1_APP_ROOT and
# NODE_PROOF_RYEOS, which the workflow sets.

set -euo pipefail
export LC_ALL=C

ryeos="${NODE_PROOF_RYEOS:?NODE_PROOF_RYEOS is not set}"
app_root="${NODE_PROOF_1_APP_ROOT:?NODE_PROOF_1_APP_ROOT is not set}"
bind="${NODE_PROOF_1_BIND:?NODE_PROOF_1_BIND is not set}"
[[ -x "$ryeos" ]] || { printf 'no ryeos binary at %s\n' "$ryeos" >&2; exit 2; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
project="$work/project"
install -d "$project/.ryeos/tools/jobmemory"

fail() { printf 'FAIL node 1 (%s): %s\n' "$bind" "$1"; exit 1; }
run() { RYEOS_APP_ROOT="$app_root" timeout 300 "$ryeos" "$@"; }

# The daemon's pid and start time, from its lifecycle status answer
# (`ryeos node status`, not the project's change status).
daemon_identity() {
    run node status --json --app-root "$app_root" >"$work/status.json" 2>"$work/status.err" || true
    printf 'status: %s\n' "$(head -c 600 "$work/status.json")" >&2
    python3 -I - "$work/status.json" <<'PY'
import json, sys
try:
    d = json.load(open(sys.argv[1]))
except Exception:
    print("None None")
    raise SystemExit
def find(v, key):
    if isinstance(v, dict):
        if key in v and isinstance(v[key], (int, str)):
            return v[key]
        v = list(v.values())
    if isinstance(v, list):
        for inner in v:
            found = find(inner, key)
            if found is not None:
                return found
    return None
print(find(d, "pid"), find(d, "started_at"))
PY
}

cat >"$project/.ryeos/tools/jobmemory/allocate.yaml" <<'YAML'
category: jobmemory
executor_id: "@subprocess"
execution_protocol: "protocol:ryeos/core/opaque"
effects: live
config:
  command: /bin/sh
  args: ['-c', 'x=$(head -c 4294967296 /dev/zero | tr "\0" a); echo allocated']
YAML
cat >"$project/.ryeos/tools/jobmemory/echo.yaml" <<'YAML'
category: jobmemory
executor_id: "@subprocess"
execution_protocol: "protocol:ryeos/core/opaque"
effects: live
config:
  command: /bin/sh
  args: ['-c', 'echo job-memory-echo']
YAML
for item in tool:jobmemory/allocate tool:jobmemory/echo; do
    run sign --project "$project" "$item" >&2 || fail "could not sign $item"
done

before="$(daemon_identity)"
printf 'daemon before: %s\n' "$before" >&2

rc=0
run execute tool:jobmemory/allocate --project "$project" >"$work/allocate.out" 2>"$work/allocate.err" </dev/null || rc=$?
printf 'allocate exit %s\n' "$rc" >&2
tail -c 3000 "$work/allocate.out" >&2 || true
tail -c 3000 "$work/allocate.err" >&2 || true
grep -q 'job_memory_limit_exceeded' "$work/allocate.out" "$work/allocate.err" \
    || fail "the allocating job did not fail job_memory_limit_exceeded"
printf 'PASS node 1 (%s): the job over its ceiling failed job_memory_limit_exceeded\n' "$bind"

after="$(daemon_identity)"
printf 'daemon after: %s\n' "$after" >&2
[[ -n "$before" && "$before" == "$after" && "$before" != "None None" ]] \
    || fail "the daemon's pid and start time changed or could not be read ($before -> $after)"
printf 'PASS node 1 (%s): the daemon is the same process\n' "$bind"

timeout 120 "$ryeos" node doctor --app-root "$app_root" >&2 || fail "ryeos node doctor failed after the job"
printf 'PASS node 1 (%s): doctor passes\n' "$bind"

run execute tool:jobmemory/echo --project "$project" >"$work/echo.out" 2>"$work/echo.err" </dev/null \
    || { tail -c 2000 "$work/echo.err" >&2; fail "a second ordinary job did not complete"; }
grep -q 'job-memory-echo' "$work/echo.out" || fail "the second job's output is missing"
printf 'PASS node 1 (%s): a second ordinary job completes\n' "$bind"

# No job leaf remains under the node's delegation once its threads settle.
leaves=""
for _ in $(seq 1 30); do
    leaves="$(sudo -n find /sys/fs/cgroup -maxdepth 6 -type d -name 'thread-*' 2>/dev/null | head -5 || true)"
    [[ -z "$leaves" ]] && break
    sleep 1
done
[[ -z "$leaves" ]] || fail "job leaves remain: $leaves"
printf 'PASS node 1 (%s): no job leaf remains\n' "$bind"
