#!/usr/bin/env bash
# ryeos:signed:2026-12-24T16:36:26Z:1bf93c12e67713b2856951f289e67d5bbf0bb678e89fa5e0c72d0fb24d90f73b:ed25519.yS34D+SZdpEaSUYFIsUunijsFyu+15jEov0Nrpv4JD+Z6Nb9Mxgo+HAVveXBPOloFGbFLtoPtA/d0TfXhFn2Ag==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# The lifecycle verbs come from the installed package's command items, on a
# real throwaway node that the node-proof workflow brought up from a bare
# `ryeos` with the package beside it and no node: node-up ran `ryeos init`,
# `ryeos node host setup` (local class) and `ryeos start` on a clean app root.
# This proof then shows:
#   1. the install's package is beside the binary, and holds the init, start,
#      stop and host setup items, each resolved from the package;
#   2. `ryeos help` for each verb answers with that item's own usage line;
#   3. node-up's first run of `ryeos init` left its log on the clean app root,
#      and the node came up from it;
#   4. the node stops through the stop item and starts again through the
#      start item (node-stop.sh and node-start.sh run `ryeos stop` and
#      `ryeos start`), and `ryeos node doctor` passes after.
# Dispatched with host class local, the node runs as a runit host service;
# with host class hosted (profile member), in the container shape node-up
# builds. Which one ran is printed.
#
# Reads NODE_PROOF_1_APP_ROOT, NODE_PROOF_1_WORK, NODE_PROOF_RYEOS,
# NODE_PROOF_RYEOS_BIN, NODE_PROOF_HOST_CLASS and NODE_PROOF_LOGS. Writes its
# transcript to $NODE_PROOF_LOGS/lifecycle-items.txt.

set -euo pipefail
export LC_ALL=C

app_root="${NODE_PROOF_1_APP_ROOT:?NODE_PROOF_1_APP_ROOT is not set}"
ryeos="${NODE_PROOF_RYEOS:?NODE_PROOF_RYEOS is not set}"
ryeos_bin="${NODE_PROOF_RYEOS_BIN:-$ryeos}"
host_class="${NODE_PROOF_HOST_CLASS:-local}"
logs="${NODE_PROOF_LOGS:?NODE_PROOF_LOGS is not set}"
[[ -x "$ryeos" ]] || { printf 'no ryeos binary at %s\n' "$ryeos" >&2; exit 2; }
[[ -x "$ryeos_bin" ]] || { printf 'no ryeos binary at %s\n' "$ryeos_bin" >&2; exit 2; }
here="$(cd "$(dirname "$0")" && pwd)"
node_work="${NODE_PROOF_1_WORK:-$(cd "$app_root/.." && pwd)}"

transcript="$logs/lifecycle-items.txt"
: >"$transcript"
note() { printf '%s\n' "$*" | tee -a "$transcript"; }
failed=0
fail() { note "FAIL $*"; failed=1; }

op() { RYEOS_APP_ROOT="$app_root" timeout 120 "$ryeos" "$@" </dev/null; }

note "lifecycle verbs through the package's items, host class $host_class"
note "node: $app_root"

# 1. The package beside the binary, and its four lifecycle items.
share="$(cd "$(dirname "$ryeos_bin")/.." && pwd)/share/ryeos"
if [[ -d "$share" ]]; then
    note "PASS the package is beside the binary: $share"
else
    fail "no package at $share beside $ryeos_bin"
fi
declare -A item_file=(
    [init]=init.yaml
    [start]=start.yaml
    [stop]=stop.yaml
    [node host setup]=node-host-setup.yaml
)
for verb in init start stop "node host setup"; do
    # The package may link its bundle trees in, so links are followed.
    found="$(find -L "$share" -path '*/.ryeos/node/commands/*' -name "${item_file[$verb]}" -type f 2>/dev/null | head -n 1)"
    if [[ -z "$found" ]]; then
        fail "the package has no ${item_file[$verb]} item for \`ryeos $verb\`"
        continue
    fi
    if grep -qx '  resolve: package' "$found"; then
        note "PASS \`ryeos $verb\` is a package item: ${found#"$share"/}"
    else
        fail "${found#"$share"/} is not resolved from the package"
    fi
    # 2. The verb's help is the item's own usage line.
    usage="$(sed -n 's/^  usage: "\(.*\)"$/\1/p' "$found" | head -n 1)"
    read -r -a words <<<"$verb"
    if [[ -n "$usage" ]] && op help "${words[@]}" 2>&1 | grep -qF "$usage"; then
        note "PASS \`ryeos help $verb\` answers with the item's usage"
    else
        fail "\`ryeos help $verb\` does not show the item's usage: $usage"
    fi
done

# 3. node-up's first run on the clean app root.
if [[ -s "$node_work/init.log" ]]; then
    note "PASS node-up's \`ryeos init\` ran on a clean app root (its log: $(wc -l <"$node_work/init.log") lines)"
else
    fail "node-up left no init log in $node_work"
fi

# 4. Stop and start through the items, then doctor.
stopped=0
started=0
if "$here/../lib/node-stop.sh" --work "$node_work" >&2; then
    note "PASS the node stopped through \`ryeos stop\`"
    stopped=1
else
    fail "the node did not stop through \`ryeos stop\`"
fi
if ((stopped)) && "$here/../lib/node-start.sh" --work "$node_work" >&2; then
    note "PASS the node started again through \`ryeos start\`"
    started=1
else
    fail "the node did not start again through \`ryeos start\`"
fi
if ((started)) && op node doctor --app-root "$app_root" >&2; then
    note "PASS ryeos node doctor passes after the restart"
else
    fail "ryeos node doctor after the restart"
fi

if ((failed)); then
    note "lifecycle-items: FAILED"
    exit 1
fi
note "lifecycle-items: PASS (host class $host_class)"
