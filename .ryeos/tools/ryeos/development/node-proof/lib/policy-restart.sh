#!/usr/bin/env bash
# ryeos:signed:2026-12-18T16:24:19Z:ef72e9ba15f30cd8c2cf8c837ce25f00933a17f9f01b1d97a6668f75fdd5c9bb:ed25519.59M93aQUvSCS/DksO7N2lI69FODrDObZcXBmp18yuQ+VDUkYc+A5h5iR3mkZKNY6AyrvsKYEb+wxCEnP/QktAA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI helper in the development bundle, for node proofs; it
# grants no RyeOS authority.
#
# Replace one section of a running node's policy the way an operator does: stop
# the node, install the operator-authored section with `ryeos node
# policy-apply` (validated, node-signed, published as a new generation), start
# the node again, and wait until it reports ready. Prints the apply result's
# JSON on stdout.
#
#   policy-restart.sh --ryeos BIN --app-root DIR --section NAME --source FILE [--work DIR]
#
# The node is one node-up.sh brought up: --work is its work directory (the
# workflow exports it as NODE_PROOF_<n>_WORK); without it, the app root's
# parent. node-stop.sh and node-start.sh stop and start it in either host
# mode (a host service, or a hosted enclosure) and wait for it.

set -euo pipefail
export LC_ALL=C

usage() {
    printf 'usage: policy-restart.sh --ryeos BIN --app-root DIR --section NAME --source FILE [--work DIR]\n' >&2
    exit 2
}

ryeos="" app_root="" section="" source="" work=""
while (($#)); do
    case "$1" in
        --ryeos) ryeos="${2:-}"; shift 2 ;;
        --app-root) app_root="${2:-}"; shift 2 ;;
        --section) section="${2:-}"; shift 2 ;;
        --source) source="${2:-}"; shift 2 ;;
        --work) work="${2:-}"; shift 2 ;;
        *) usage ;;
    esac
done
[[ -x "$ryeos" && -d "$app_root" && -f "$source" ]] || usage
[[ "$section" =~ ^[a-z_]+$ ]] || { printf 'policy-restart: --section must match ^[a-z_]+$\n' >&2; exit 2; }
export RYEOS_APP_ROOT="$app_root"

fail() {
    printf 'policy-restart: %s\n' "$1" >&2
    exit 1
}

here="$(cd "$(dirname "$0")" && pwd)"
[[ -n "$work" ]] || work="$(cd "$app_root/.." && pwd)"

"$here/node-stop.sh" --work "$work" >&2 || fail "the node did not stop"
timeout 120 "$ryeos" node policy-apply "$section" "$source" --app-root "$app_root" --json \
    || fail "policy-apply of $section was refused"
"$here/node-start.sh" --work "$work" >&2 || fail "the node did not start again and become ready"
