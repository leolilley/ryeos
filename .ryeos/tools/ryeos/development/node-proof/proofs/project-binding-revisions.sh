#!/usr/bin/env bash
# ryeos:signed:2026-12-29T19:03:30Z:5e7117ec809ad2a84d09f3e4f1333fd4664277857aa9cf4805e6f89fe04b6487:ed25519.LQkszEZsqTdxc6sBcYGdOHxTngG0X8zyb+XNMQoK7aHzIN7k69Si06/6zVMz8EvLlf4QLRE/lJxyj8Tm/in5AA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# Whether a project tool's next revision runs on the one binding made for the
# project, with no bind or rebind between revisions, on a node whose own
# containment report is printed beside each run. A small file is placed
# beneath the node-policy named root `build-support` and imported; a signed
# project tool declares it as a `mode: pinned` file mounted in the project; the
# import is bound once to the project's identity (`project_product`). The tool
# is run at snapshot 1; the tool's own bytes are then changed and re-signed, a
# second snapshot is taken, and the tool is run at snapshot 2. Each run prints
# the revision it is and the SHA-256 of the file it was handed at its mount.
# A green proof says both revisions ran, each saw the imported file, and
# exactly one bind was made. It says nothing about a project with a different
# tool or file.
#
# Reads NODE_PROOF_1_BIND, NODE_PROOF_1_APP_ROOT, NODE_PROOF_RYEOS and
# NODE_PROOF_LOGS, which the workflow sets. Writes its transcript to
# $NODE_PROOF_LOGS/project-binding-revisions.txt.

set -euo pipefail
export LC_ALL=C

ryeos="${NODE_PROOF_RYEOS:?NODE_PROOF_RYEOS is not set}"
app_root="${NODE_PROOF_1_APP_ROOT:?NODE_PROOF_1_APP_ROOT is not set}"
bind="${NODE_PROOF_1_BIND:?NODE_PROOF_1_BIND is not set}"
logs="${NODE_PROOF_LOGS:?NODE_PROOF_LOGS is not set}"
[[ -x "$ryeos" ]] || { printf 'no ryeos binary at %s\n' "$ryeos" >&2; exit 2; }
transcript="$logs/project-binding-revisions.txt"
: >"$transcript"

work="$(mktemp -d)"
trap 'rm -rf "$work" "${root_dir:-/nonexistent}/${file_name:-none}"' EXIT
project="$work/project"
install -d "$project/.ryeos/tools/binding"
printf 'name: project-binding-revisions\n' >"$project/.ryeos/manifest.yaml"
root_dir="$app_root/imports/build-support"
file_name="project-binding-revisions-$$.bin"

note() { printf '%s\n' "$*" | tee -a "$transcript" >&2; }
run() { RYEOS_APP_ROOT="$app_root" timeout 900 "$ryeos" "$@"; }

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

# What the node itself says about isolation: every scalar the doctor's answer
# holds under a key with "isolation" in its name, or that it names none.
isolation_report() {
    run node doctor --json --no-bundles --app-root "$app_root" >"$work/doctor.out" 2>/dev/null || true
    python3 -I - "$work/doctor.out" <<'PY'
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

# The command's answer, trimmed, for a step that failed.
show() {
    local label="$1" file="$2"
    tail -c 1200 "$file" | sed "s/^/    $label: /" | tee -a "$transcript" >&2 || true
}

# The node's own log, trimmed to the lines that name a failure, for a refusal
# whose answer says only that the log has the cause.
node_log_tail() {
    local dir
    dir="$(ls -dt /var/log/lillux-host-service/*/ 2>/dev/null | head -n 1 || true)"
    if [[ -n "$dir" ]]; then
        { tail -n 400 "${dir}current" 2>/dev/null || sudo -n tail -n 400 "${dir}current" 2>/dev/null || printf 'service log unreadable\n'; } \
            | sed 's/\x1b\[[0-9;]*m//g' | grep -E ' (ERROR|WARN) ' | tail -n 12 | cut -c1-500 \
            | sed 's/^/    node log: /' | tee -a "$transcript" >&2 || true
    else
        printf '    node log: no host-service log directory\n' | tee -a "$transcript" >&2
    fi
}

# fail STEP RC OUT ERR: print what a failed step answered and stop.
fail() {
    note "FAIL $1 answered rc $2"
    show stdout "$3"
    show stderr "$4"
    node_log_tail
    exit 1
}

# Write the tool as `revision`, sign it, and snapshot the project.
snapshot_revision() {
    local revision="$1" rc=0
    cat >"$project/.ryeos/tools/binding/read.yaml" <<YAML
category: binding
executor_id: "@subprocess"
execution_protocol: "protocol:ryeos/core/opaque"
effects: live
workspace_access: immutable_current_generation
description: "Report the imported file the project binding hands this tool, revision $revision"
external_content:
  - id: product
    kind: file
    mode: pinned
    digest: $manifest_hash
    mount_root: project
    mount: data/product.bin
config:
  command: /bin/sh
  args: ['-c', 'echo "binding-read revision=$revision sha=\$(sha256sum data/product.bin | cut -d" " -f1)"']
  timeout_secs: 120
config_schema:
  type: object
  properties: {}
  additionalProperties: false
YAML
    run sign --project "$project" tool:binding/read >&2 || { note "FAIL could not sign revision $revision"; exit 1; }
    run execute tool:core/snapshot-create --project "$project" --no-operator-vault --no-stream \
        --input "{\"project_path\":\"$project\",\"message\":\"binding revision $revision\"}" \
        >"$work/snapshot-$revision.json" 2>"$work/snapshot-$revision.err" </dev/null || rc=$?
    snapshot_hash="$(first_value "$work/snapshot-$revision.json" snapshot_hash)"
    if ((rc != 0)) || [[ -z "$snapshot_hash" ]]; then
        fail "the snapshot of revision $revision" "$rc" "$work/snapshot-$revision.json" "$work/snapshot-$revision.err"
    fi
}

# Run the tool at the snapshot `snapshot_hash` and require revision `revision`
# and the imported file's digest.
run_revision() {
    local revision="$1" rc=0 seen_revision seen_sha
    run execute tool:binding/read --project "$project" --project-snapshot "$snapshot_hash" \
        >"$work/run-$revision.out" 2>"$work/run-$revision.err" </dev/null || rc=$?
    seen_revision="$(grep -o 'binding-read revision=[0-9]*' "$work/run-$revision.out" | head -1 | sed 's/.*=//' || true)"
    seen_sha="$(grep -o 'sha=[0-9a-f]\{64\}' "$work/run-$revision.out" | head -1 | sed 's/^sha=//' || true)"
    note "    revision $revision isolation (node doctor): $(isolation_report)"
    if [[ "$seen_revision" != "$revision" || "$seen_sha" != "$expected_sha" ]]; then
        note "FAIL revision $revision: exit $rc, saw revision '${seen_revision}' and sha '${seen_sha}', expected revision $revision and sha $expected_sha"
        show stdout "$work/run-$revision.out"
        show stderr "$work/run-$revision.err"
        exit 1
    fi
    note "PASS revision $revision: exit $rc, ran revision $seen_revision and saw the imported file ($seen_sha) at snapshot $snapshot_hash"
}

install -d "$root_dir"
head -c 4096 /dev/urandom >"$root_dir/$file_name"
expected_sha="$(sha256sum "$root_dir/$file_name" | cut -d' ' -f1)"
rc=0
RYEOS_TRANSPORT=socket run external-content import build-support "$file_name" file large_content 1048576 >"$work/import.json" 2>"$work/import.err" </dev/null || rc=$?
staging_id="$(first_value "$work/import.json" staging_id)"
request_digest="$(first_value "$work/import.json" request_digest)"
manifest_hash="$(first_value "$work/import.json" manifest_hash)"
if ((rc != 0)) || [[ -z "$staging_id" || -z "$request_digest" || -z "$manifest_hash" ]]; then
    fail "the import of the file" "$rc" "$work/import.json" "$work/import.err"
fi
note "project-binding-revisions proof on node 1 ($bind): imported build-support/$file_name, manifest $manifest_hash"

snapshot_revision 1
snapshot_one="$snapshot_hash"
# The bind judges the file as a project product of the project's identity, the
# owner and name, never a snapshot.
owner_component="$(first_value "$work/snapshot-1.json" owner_component)"
project_identity=""
if [[ "$owner_component" =~ ^pid-v1-([0-9a-f]{64})$ ]]; then
    project_identity="pid:v1:${BASH_REMATCH[1]}/project-binding-revisions"
fi
if [[ -z "$project_identity" ]]; then
    note "FAIL the snapshot answer names no owner component of the form pid-v1-<hash>; snapshot answer: $(tr -d '\n' <"$work/snapshot-1.json" | cut -c1-600)"
    exit 1
fi
rc=0
run external-content bind "$staging_id" "$request_digest" "$manifest_hash" project_product \
    --project-identity "$project_identity" --no-project >"$work/bind.json" 2>"$work/bind.err" </dev/null || rc=$?
((rc == 0)) || fail "the one bind of the file to $project_identity" "$rc" "$work/bind.json" "$work/bind.err"
note "bound the file once to $project_identity"

snapshot_hash="$snapshot_one"
run_revision 1

# The next revision: new signed bytes, a new snapshot, no bind and no rebind.
snapshot_revision 2
[[ "$snapshot_hash" != "$snapshot_one" ]] || { note "FAIL revision 2 produced the same snapshot as revision 1"; exit 1; }
run_revision 2
note "project-binding-revisions proof: two revisions ran on one bind (snapshots $snapshot_one and $snapshot_hash)"
