#!/usr/bin/env bash
# ryeos:signed:2026-12-18T16:24:19Z:44a0c9d8d2e5859c758af01dff674c6aeb88305765a7b99df17e0e7162f6a3db:ed25519.P7K8fLismwkvEO5H2C/Cajsr0qtungWpdV7lOPGd0dimtH0StJBFOw+24DpCvlsCuAYdgtE+lJulbOwVC2nuCQ==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# The smallest node proof: every node the node-proof workflow brought up is
# still healthy. `ryeos node doctor` runs against each node's app root and must
# pass; one `PASS` line is printed per node.
#
# Reads NODE_PROOF_NODES, NODE_PROOF_<n>_BIND, NODE_PROOF_<n>_APP_ROOT and
# NODE_PROOF_RYEOS, which the workflow sets.

set -euo pipefail
export LC_ALL=C

nodes="${NODE_PROOF_NODES:?NODE_PROOF_NODES is not set}"
ryeos="${NODE_PROOF_RYEOS:?NODE_PROOF_RYEOS is not set}"
[[ "$nodes" =~ ^[1-9][0-9]*$ ]] || { printf 'NODE_PROOF_NODES must be a whole number\n' >&2; exit 2; }
[[ -x "$ryeos" ]] || { printf 'no ryeos binary at %s\n' "$ryeos" >&2; exit 2; }

for ((n = 1; n <= nodes; n++)); do
    bind_var="NODE_PROOF_${n}_BIND"
    root_var="NODE_PROOF_${n}_APP_ROOT"
    bind="${!bind_var:?$bind_var is not set}"
    app_root="${!root_var:?$root_var is not set}"
    timeout 120 "$ryeos" node doctor --app-root "$app_root" >&2 \
        || { printf 'FAIL node %s (%s): ryeos node doctor failed\n' "$n" "$bind" >&2; exit 1; }
    printf 'PASS node %s (%s): doctor passes\n' "$n" "$bind"
done
