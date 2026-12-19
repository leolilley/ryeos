#!/usr/bin/env bash
# ryeos:signed:2026-12-19T09:18:10Z:e64eb9271a5c7fd5bc65b92c9815c7a09c1cfcb36d811d79ba34560cce6b2e88:ZA8HfuZi8MLt8IICeIUqi1gVCxPO+/HVsBKWyDGoUQzSHcZNUrbCfJBle5rtp9lz3be0Eupmd0ZM9NZCC0tbAw==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# Whether a large tree stops the daemon. A project tree of at least 1 GiB of
# incompressible files is run under an ordinary project tool on node 1, five
# times by default (NODE_PROOF_RUNS raises it; the count is written). One file
# is rewritten before each run, so every run takes in and realizes changed
# content. After each run the daemon's pid and start time are read, the tool's
# own outcome is read, and `ryeos node doctor`'s journal check supplies the
# last recorded stop and its cause. A run whose daemon changed is a stop: the
# proof then waits for the node to answer again, prints the recorded cause,
# and fails after the last run. A proof that ends green says that no run
# stopped the daemon, with the count; it says nothing about a different tree.
#
# Reads NODE_PROOF_1_BIND, NODE_PROOF_1_APP_ROOT, NODE_PROOF_RYEOS and
# NODE_PROOF_LOGS, which the workflow sets, and NODE_PROOF_RUNS (default 5).
# Writes its transcript to $NODE_PROOF_LOGS/large-tree-stop.txt.

set -euo pipefail
export LC_ALL=C

ryeos="${NODE_PROOF_RYEOS:?NODE_PROOF_RYEOS is not set}"
app_root="${NODE_PROOF_1_APP_ROOT:?NODE_PROOF_1_APP_ROOT is not set}"
bind="${NODE_PROOF_1_BIND:?NODE_PROOF_1_BIND is not set}"
logs="${NODE_PROOF_LOGS:?NODE_PROOF_LOGS is not set}"
runs="${NODE_PROOF_RUNS:-5}"
[[ "$runs" =~ ^[0-9]+$ ]] && ((runs >= 5)) || { printf 'NODE_PROOF_RUNS must be a number of at least 5\n' >&2; exit 2; }
[[ -x "$ryeos" ]] || { printf 'no ryeos binary at %s\n' "$ryeos" >&2; exit 2; }
transcript="$logs/large-tree-stop.txt"
: >"$transcript"

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
project="$work/project"
install -d "$project/.ryeos/tools/largetree" "$project/tree"

note() { printf '%s\n' "$*" | tee -a "$transcript" >&2; }
run() { RYEOS_APP_ROOT="$app_root" timeout 900 "$ryeos" "$@"; }

daemon_identity() {
    run node status --json --app-root "$app_root" >"$work/status.json" 2>/dev/null || true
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

# The last recorded stop from doctor's node_journal check, or what could not
# be read.
last_stop() {
    run node doctor --json --no-bundles --app-root "$app_root" >"$work/doctor.out" 2>/dev/null || true
    python3 -I - "$work/doctor.out" <<'PY'
import json, sys
text = open(sys.argv[1]).read()
def walk(v):
    if isinstance(v, dict):
        if v.get("name") == "node_journal" or "last_stop" in v:
            found = v.get("last_stop")
            if found is None and isinstance(v.get("detail"), dict):
                found = v["detail"].get("last_stop")
            if found is not None or "last_stop" in v:
                return found if found is not None else "none recorded"
        for inner in v.values():
            r = walk(inner)
            if r is not None:
                return r
    if isinstance(v, list):
        for inner in v:
            r = walk(inner)
            if r is not None:
                return r
    return None
try:
    doc = json.loads(text)
except Exception:
    print("doctor output was not JSON")
    raise SystemExit
result = walk(doc)
print(json.dumps(result) if result is not None else "no last_stop in doctor output")
PY
}

# The tool is captured the way the sighting's tool was: it runs over an
# immutable generation of the project, so the daemon realizes the tree for
# it. The child reports, from its own working directory, the byte count of
# the tree it was handed and where it ran; the proof reads both per run.
cat >"$project/.ryeos/tools/largetree/hold.yaml" <<'YAML'
category: largetree
executor_id: "@subprocess"
execution_protocol: "protocol:ryeos/core/opaque"
effects: live
workspace_access: immutable_current_generation
filesystem_authority: captured_execution
config:
  command: /bin/sh
  args: ['-c', 'echo "large-tree-held bytes=$(du -sb tree | cut -f1) cwd=$(pwd -P)"']
  timeout_secs: 600
config_schema:
  type: object
  properties: {}
  additionalProperties: false
YAML
run sign --project "$project" tool:largetree/hold >&2 || { note "FAIL could not sign the tool"; exit 1; }

# Sixteen 64 MiB files of random bytes: 1 GiB that nothing can fold together.
for i in $(seq 1 16); do
    head -c 67108864 /dev/urandom >"$project/tree/part-$i.bin"
done
size="$(du -sb "$project/tree" | cut -f1)"
note "large-tree-stop proof: $runs runs of a $size-byte tree under a tool on node 1 ($bind)"
((size >= 1073741824)) || { note "FAIL the tree is under 1 GiB"; exit 1; }

before="$(daemon_identity)"
[[ "$before" != "None None" ]] || { note "FAIL the daemon's identity could not be read"; exit 1; }
stops=0
unseen=0
for n in $(seq 1 "$runs"); do
    head -c 67108864 /dev/urandom >"$project/tree/part-$(( (n % 16) + 1 )).bin"
    rc=0
    run execute tool:largetree/hold --project "$project" >"$work/run.out" 2>"$work/run.err" </dev/null || rc=$?
    # A tool that hold prints is ordinary; any other outcome is shown.
    # What the child saw: the tree's bytes and the directory it ran in, which
    # must be a size of at least 1 GiB and not the project source in place.
    held=no
    seen_bytes="$(grep -o 'large-tree-held bytes=[0-9]*' "$work/run.out" | head -1 | sed 's/.*=//' || true)"
    seen_cwd="$(grep -o 'cwd=[^" \\]*' "$work/run.out" | head -1 | sed 's/^cwd=//' || true)"
    if [[ -n "$seen_bytes" ]] && ((seen_bytes >= 1073741824)) && [[ -n "$seen_cwd" && "$seen_cwd" != "$project" ]]; then
        held="yes, the child saw $seen_bytes bytes in $seen_cwd"
    else
        held="NO (bytes='${seen_bytes}' cwd='${seen_cwd}')"
        tail -c 800 "$work/run.out" | sed 's/^/    stdout: /' | tee -a "$transcript" >&2 || true
        tail -c 800 "$work/run.err" | sed 's/^/    stderr: /' | tee -a "$transcript" >&2 || true
        unseen=$((unseen + 1))
    fi
    after="$(daemon_identity)"
    if [[ "$after" == "$before" ]]; then
        if [[ "$held" == yes* ]]; then verdict=PASS; else verdict=FAIL; fi
        note "$verdict run $n/$runs: exit $rc, the tool child: $held, the daemon is the same process ($after)"
    else
        stops=$((stops + 1))
        note "STOP run $n/$runs: exit $rc, the tool child: $held, the daemon changed ($before -> $after)"
        tail -c 1500 "$work/run.err" | sed 's/^/    stderr: /' | tee -a "$transcript" >&2 || true
        for _ in $(seq 1 60); do
            [[ "$(daemon_identity)" != "None None" ]] && break
            sleep 2
        done
        note "    last recorded stop: $(last_stop)"
        before="$(daemon_identity)"
    fi
done

note "last recorded stop at the end: $(last_stop)"
if ((unseen > 0)); then
    note "FAIL the tool child did not see the 1 GiB tree in $unseen of $runs runs, so the runs show nothing"
    exit 1
fi
if ((stops > 0)); then
    note "FAIL the daemon stopped in $stops of $runs runs"
    exit 1
fi
note "PASS the daemon did not stop in any of $runs runs of a $size-byte tree"
