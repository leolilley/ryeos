#!/usr/bin/env bash
# ryeos:signed:2026-12-23T02:52:00Z:608bcda9f6788d9a5abae06780540c0161d8e9e5ad79f05dd625af1c1e9a1bbe:ed25519.QA+9RTmXsojJhyfc3aeEfK24dP0MGNYG30P+YwbkkSnrTRBi+jWbayCfGYK0X2DjZEHZCo3i1VgQsTkRWGg3BA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# Whether a large bound external-content tree stops the daemon. A tree of at
# least 1 GiB of incompressible files is placed beneath the node-policy named
# root `build-support` (the development profile declares it) and imported with
# `ryeos external-content import ... tree large_content`. A small project tool
# declares the imported manifest hash as a `mode: pinned` tree mounted in the
# project; the project is signed, snapshotted, and the staged import is bound
# to the tool for that snapshot. The tool then runs five times by default
# (NODE_PROOF_RUNS raises it; the count is written). After each run the
# daemon's pid and start time are read, what the child saw at the mount (its
# byte count, and whether the mount is a mount or a copy) is read from the
# tool's own output, and `ryeos node doctor`'s journal check supplies the last
# recorded stop and its cause. A run whose daemon changed is a stop: the proof
# then waits for the node to answer again, prints the recorded cause, and
# fails after the last run. A proof that ends green says that no run stopped
# the daemon, with the count; it says nothing about a different tree, and one
# bound tree is run again, so a green run does not say that each run realized
# the tree afresh.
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
trap 'rm -rf "$work" "${root_dir:-/nonexistent}/${tree_name:-none}"' EXIT
project="$work/project"
install -d "$project/.ryeos/tools/largetree"
printf 'name: large-tree-proof\n' >"$project/.ryeos/manifest.yaml"
root_dir="$app_root/imports/build-support"
tree_name="large-tree-proof-$$"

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

# What the node itself says about isolation: every scalar the doctor's answer
# holds under a key with "isolation" in its name, as it prints them; or that
# it names none. Nothing is inferred from the host class.
isolation_report() {
    run node doctor --json --no-bundles --app-root "$app_root" >"$work/doctor-isolation.out" 2>/dev/null || true
    python3 -I - "$work/doctor-isolation.out" <<'PY'
import json, sys
try:
    doc = json.load(open(sys.argv[1]))
except Exception as error:
    print(f"the doctor's answer could not be read ({error.__class__.__name__})")
    raise SystemExit
found = []
def walk(v, path):
    if isinstance(v, dict):
        for k, inner in v.items():
            walk(inner, path + [str(k)])
    elif isinstance(v, list):
        for i, inner in enumerate(v):
            walk(inner, path + [str(i)])
    elif any("isolation" in p.lower() for p in path):
        found.append(".".join(path) + "=" + json.dumps(v))
walk(doc, [])
print("; ".join(found[:12]) if found else "the doctor's answer names no isolation key")
PY
}

# The node's own line for how a run's realization reached the process: the node
# log's "external realization binding" event for one thread, with its `binding`
# value first, or why none was found.
bind_line() {
    local thread="$1" dir hit how
    dir="$(ls -dt /var/log/lillux-host-service/*/ 2>/dev/null | head -n 1 || true)"
    if [[ -z "$dir" ]]; then
        printf 'no host-service log directory'
        return
    fi
    hit="$( { cat "${dir}current" 2>/dev/null || sudo -n cat "${dir}current" 2>/dev/null; } | sed 's/\x1b\[[0-9;]*m//g' | grep -F 'external realization binding' | grep -F "$thread" | grep -F 'mount=' | tail -n 1 | cut -c1-600 || true)"
    if [[ -n "$hit" ]]; then
        how="$(printf '%s' "$hit" | grep -o 'binding="[a-z_]*"' | head -n 1 || true)"
        printf '%s :: %s' "${how:-binding=unreadable}" "$hit"
    else
        printf 'NONE: no "external realization binding" line for %s in %scurrent' "$thread" "$dir"
    fi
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

# The node's own log, trimmed to the lines that name a failure, for a refusal
# whose answer says only that the log has the cause.
node_log_tail() {
    local dir
    dir="$(ls -dt /var/log/lillux-host-service/*/ 2>/dev/null | head -n 1 || true)"
    if [[ -n "$dir" ]]; then
        { tail -n 60 "${dir}current" 2>/dev/null || sudo -n tail -n 60 "${dir}current" 2>/dev/null || printf 'service log unreadable\n'; } \
            | grep -v -E 'cache metric aggregate|resolved project execution context' | tail -n 30 | cut -c1-500 \
            | sed 's/^/    node log: /' | tee -a "$transcript" >&2 || true
    else
        printf '    node log: no host-service log directory\n' | tee -a "$transcript" >&2
    fi
}

# first_value FILE KEY: the first string value of KEY anywhere in the JSON.
first_value() {
    python3 -I - "$1" "$2" <<'PY'
import json, sys
def find(v, key):
    if isinstance(v, dict):
        if isinstance(v.get(key), str):
            return v[key]
        v = list(v.values())
    if isinstance(v, list):
        for inner in v:
            found = find(inner, key)
            if found is not None:
                return found
    return None
try:
    doc = json.load(open(sys.argv[1]))
except Exception:
    raise SystemExit(0)
found = find(doc, sys.argv[2])
if found is not None:
    print(found)
PY
}

# Sixteen 64 MiB files of random bytes: 1 GiB that nothing can fold together,
# placed beneath the node's named import root and imported as large content.
install -d "$root_dir/$tree_name"
for i in $(seq 1 16); do
    head -c 67108864 /dev/urandom >"$root_dir/$tree_name/part-$i.bin"
done
size="$(du -sb "$root_dir/$tree_name" | cut -f1)"
((size >= 1073741824)) || { note "FAIL the tree is under 1 GiB"; exit 1; }
rc=0
RYEOS_TRANSPORT=socket run external-content import build-support "$tree_name" tree large_content 2147483648 >"$work/import.json" 2>"$work/import.err" </dev/null || rc=$?
staging_id="$(first_value "$work/import.json" staging_id)"
request_digest="$(first_value "$work/import.json" request_digest)"
manifest_hash="$(first_value "$work/import.json" manifest_hash)"
if ((rc != 0)) || [[ -z "$staging_id" || -z "$request_digest" || -z "$manifest_hash" ]]; then
    note "FAIL the import of the $size-byte tree answered rc $rc without a staging id, request digest and manifest hash"
    tail -c 1200 "$work/import.json" | sed 's/^/    stdout: /' | tee -a "$transcript" >&2 || true
    tail -c 1200 "$work/import.err" | sed 's/^/    stderr: /' | tee -a "$transcript" >&2 || true
    exit 1
fi
note "imported $size bytes under build-support/$tree_name: manifest $manifest_hash"

# The tool names the imported tree by its manifest hash and reports, from its
# own working directory, the byte count and the file system of the tree it was
# handed at its mount.
cat >"$project/.ryeos/tools/largetree/hold.yaml" <<YAML
category: largetree
executor_id: "@subprocess"
execution_protocol: "protocol:ryeos/core/opaque"
effects: live
workspace_access: immutable_current_generation
external_content:
  - id: large
    kind: tree
    mode: pinned
    digest: $manifest_hash
    mount_root: project
    mount: large
config:
  command: /bin/sh
  args: ['-c', 'echo "large-tree-held bytes=\$(du -sb large | cut -f1) fs=\$(stat -f -c %T large) cwd=\$(pwd -P)"']
  timeout_secs: 600
config_schema:
  type: object
  properties: {}
  additionalProperties: false
YAML
run sign --project "$project" tool:largetree/hold >&2 || { note "FAIL could not sign the tool"; exit 1; }
rc=0
run execute tool:core/snapshot-create --project "$project" --no-operator-vault --no-stream \
    --input "{\"project_path\":\"$project\",\"message\":\"large tree proof\"}" >"$work/snapshot.json" 2>"$work/snapshot.err" </dev/null || rc=$?
snapshot_hash="$(first_value "$work/snapshot.json" snapshot_hash)"
if ((rc != 0)) || [[ -z "$snapshot_hash" ]]; then
    note "FAIL the project snapshot answered rc $rc without a snapshot hash"
    tail -c 1200 "$work/snapshot.json" | sed 's/^/    stdout: /' | tee -a "$transcript" >&2 || true
    tail -c 1200 "$work/snapshot.err" | sed 's/^/    stderr: /' | tee -a "$transcript" >&2 || true
    exit 1
fi
# The bind judges the tree as a project product of the project's identity (a
# tool with no product selections is bound that way, not as a pinned project).
owner_component="$(first_value "$work/snapshot.json" owner_component)"
project_identity=""
if [[ "$owner_component" =~ ^pid-v1-([0-9a-f]{64})$ ]]; then
    project_identity="pid:v1:${BASH_REMATCH[1]}/large-tree-proof"
fi
if [[ -z "$project_identity" ]]; then
    note "FAIL the snapshot answer names no owner component of the form pid-v1-<hash>; snapshot answer: $(tr -d '\n' <"$work/snapshot.json" | cut -c1-600)"
    exit 1
fi
rc=0
run external-content bind "$staging_id" "$request_digest" "$manifest_hash" project_product \
    --project-identity "$project_identity" --no-project >"$work/bind.json" 2>"$work/bind.err" </dev/null || rc=$?
if ((rc != 0)); then
    note "FAIL the bind of the imported tree to the tool answered rc $rc"
    node_log_tail
    tail -c 1200 "$work/bind.json" | sed 's/^/    stdout: /' | tee -a "$transcript" >&2 || true
    tail -c 1200 "$work/bind.err" | sed 's/^/    stderr: /' | tee -a "$transcript" >&2 || true
    exit 1
fi
note "large-tree-stop proof: $runs runs of a $size-byte bound tree under a tool on node 1 ($bind), project snapshot $snapshot_hash"

before="$(daemon_identity)"
[[ "$before" != "None None" ]] || { note "FAIL the daemon's identity could not be read"; exit 1; }
stops=0
unseen=0
unbound=0
for n in $(seq 1 "$runs"); do
    rc=0
    run execute tool:largetree/hold --project "$project" --project-snapshot "$snapshot_hash" >"$work/run.out" 2>"$work/run.err" </dev/null || rc=$?
    # A tool that hold prints is ordinary; any other outcome is shown.
    # What the child saw: the tree's bytes and the directory it ran in, which
    # must be a size of at least 1 GiB and not the project source in place.
    held=no
    seen_bytes="$(grep -o 'large-tree-held bytes=[0-9]*' "$work/run.out" | head -1 | sed 's/.*=//' || true)"
    seen_cwd="$(grep -o 'cwd=[^" \\]*' "$work/run.out" | head -1 | sed 's/^cwd=//' || true)"
    seen_fs="$(grep -o 'fs=[^ ]*' "$work/run.out" | head -1 | sed 's/^fs=//' || true)"
    if [[ -n "$seen_bytes" ]] && ((seen_bytes >= 1073741824)) && [[ -n "$seen_cwd" && "$seen_cwd" != "$project" ]]; then
        held="yes, the child saw $seen_bytes bytes in $seen_cwd on a ${seen_fs:-unknown} file system"
    else
        held="NO (bytes='${seen_bytes}' cwd='${seen_cwd}')"
        tail -c 800 "$work/run.out" | sed 's/^/    stdout: /' | tee -a "$transcript" >&2 || true
        tail -c 800 "$work/run.err" | sed 's/^/    stderr: /' | tee -a "$transcript" >&2 || true
        unseen=$((unseen + 1))
    fi
    seen_thread="$(printf '%s' "$seen_cwd" | grep -o 'T-[0-9a-f-]*' | head -n 1 || true)"
    note "    run $n/$runs isolation (node doctor): $(isolation_report)"
    bound_note="$(bind_line "$seen_thread")"
    note "    run $n/$runs bind line (node log, ${seen_thread:-no thread id in the child cwd}): $bound_note"
    [[ "$bound_note" == NONE:* || "$bound_note" == no\ host-service* ]] && unbound=$((unbound + 1))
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
if ((unbound > 0)); then
    note "FAIL the node log has no external realization binding line for $unbound of $runs runs"
    exit 1
fi
if ((unseen > 0)); then
    note "FAIL the tool child did not see the 1 GiB tree in $unseen of $runs runs, so the runs show nothing"
    exit 1
fi
if ((stops > 0)); then
    note "FAIL the daemon stopped in $stops of $runs runs"
    exit 1
fi
note "PASS the daemon did not stop in any of $runs runs of a $size-byte tree"
