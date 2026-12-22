#!/usr/bin/env bash
# ryeos:signed:2026-12-22T04:09:14Z:25040b9911e6562b661f18f04ce302d1bf634d57145e121d5685d8b969b01ed5:ed25519.ydydx4mq08ipTgmUEKuYKKMWSoPBXZEct9h54UqFh69o8UMzlXqOfGQoRaONGJU7DM//pT0/MmLhU9pMY3mbCQ==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# IH-12a: the schema set a node runs is read from the node's own doctor rows.
# `ryeos node doctor --json` on the node the workflow brought up must show an
# `ok` `node_policy` row whose `section_schemas` lists, for every node-policy
# section, the schema numbers this build reads. The script prints the build's
# identity (the run id and commit the workflow sets) and every row it read.
#
# Reads NODE_PROOF_NODES, NODE_PROOF_<n>_APP_ROOT, NODE_PROOF_RYEOS, which the
# workflow sets, and GITHUB_RUN_ID and GITHUB_SHA when present.

set -euo pipefail
export LC_ALL=C

nodes="${NODE_PROOF_NODES:?NODE_PROOF_NODES is not set}"
ryeos="${NODE_PROOF_RYEOS:?NODE_PROOF_RYEOS is not set}"
[[ -x "$ryeos" ]] || { printf 'no ryeos binary at %s\n' "$ryeos" >&2; exit 2; }
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

printf 'build: run %s commit %s\n' "${GITHUB_RUN_ID:-unrecorded}" "${GITHUB_SHA:-unrecorded}"
for ((n = 1; n <= nodes; n++)); do
    root_var="NODE_PROOF_${n}_APP_ROOT"
    app_root="${!root_var:?$root_var is not set}"
    timeout 120 "$ryeos" node doctor --app-root "$app_root" --json --no-bundles \
        >"$work/doctor.json" 2>"$work/doctor.err" </dev/null || true
    python3 -I - "$work/doctor.json" "$n" <<'PY'
import json, sys

try:
    report = json.load(open(sys.argv[1]))
except ValueError as error:
    print(f"FAIL node {sys.argv[2]}: the doctor's report is unreadable: {error}")
    sys.exit(1)
rows = [c for c in report.get("checks", []) if c.get("name") == "node_policy"]
if len(rows) != 1 or rows[0].get("status") != "ok":
    print(f"FAIL node {sys.argv[2]}: no single ok node_policy row: {rows}")
    sys.exit(1)
schemas = rows[0].get("detail", {}).get("section_schemas")
if not isinstance(schemas, dict) or not schemas:
    print(f"FAIL node {sys.argv[2]}: the node_policy row lists no section_schemas")
    sys.exit(1)
for name, accepted in sorted(schemas.items()):
    if not isinstance(accepted, list) or not all(isinstance(v, int) for v in accepted):
        print(f"FAIL node {sys.argv[2]}: section {name} lists {accepted!r}, not schema numbers")
        sys.exit(1)
    print(f"node {sys.argv[2]}: node_policy section {name} schemas {accepted}")
print(f"PASS node {sys.argv[2]}: doctor lists {len(schemas)} section schema sets")
PY
done
