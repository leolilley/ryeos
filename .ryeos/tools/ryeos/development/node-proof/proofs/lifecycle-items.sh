#!/usr/bin/env bash
# ryeos:signed:2026-12-24T18:40:38Z:907a78984de0a9e305f636107bb4b721ca8aa4ba186efbb0f7f0882d08bb3e6c:ed25519.jIgBPOBHYmXn/ibdNbDchhYN7yYDXAw8PyW7MpXNHlVAhSkOj0j6LMp4OdgrOTFOfdfZ+X6VjkhjJJIroADjAQ==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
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
#   4. on a second clean app root, with no terminal, a bare `ryeos` is the
#      init item: it reads the profile the item names from the package beside
#      the binary, and stops on it untrusted, because a development package's
#      publisher is trusted only through --trust-file, which a bare `ryeos`
#      does not take; `ryeos init --trust-file` then shows the first-run plan
#      read from that init item and refuses init_plan_unconfirmed. Neither
#      writes anything there. The package for this step is a copy, not
#      node-up's link: the package tree is opened without following links;
##   5. the node stops through the stop item and starts again through the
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

# 4. A second clean app root, with the binary and its package copied to a
# prefix of their own. The binary itself runs here, not the hosted class's
# shim, so the package beside it is the one read.
bare_prefix="$node_work/bare-package"
bare_share="$bare_prefix/share/ryeos"
bare_root="$node_work/bare-app-root"
bare_home="$node_work/bare-home"
rm -rf "$bare_prefix" "$bare_root" "$bare_home"
mkdir -p "$bare_prefix/bin" "$bare_share" "$bare_root" "$bare_home"
cp "$ryeos_bin" "$bare_prefix/bin/ryeos"
cp -RL "$share/." "$bare_share/"
trust_file="$bare_share/.ryeos/PUBLISHER_TRUST.toml"
bare_out="$logs/lifecycle-items-bare.txt"
: >"$bare_out"
bare_run() {
    local status=0
    printf '$ ryeos %s\n' "$*" >>"$bare_out"
    HOME="$bare_home" RYEOS_APP_ROOT="$bare_root" timeout 120 "$bare_prefix/bin/ryeos" "$@" </dev/null >"$bare_out.last" 2>&1 || status=$?
    cat "$bare_out.last" >>"$bare_out"
    printf '(exit %s)\n' "$status" >>"$bare_out"
    return "$status"
}
wrote_nothing() {
    if [[ -z "$(find "$bare_root" -mindepth 1 -print -quit)" ]]; then
        note "PASS $1 wrote nothing to the second app root"
    else
        fail "$1 wrote to the second app root: $(find "$bare_root" -mindepth 1 | head -n 5 | tr '\n' ' ')"
    fi
}
if bare_run; then
    fail "a bare \`ryeos\` on a clean app root went on"
elif grep -qF "$bare_share/.ryeos/node/init/profiles/" "$bare_out.last" && grep -qF 'not trusted' "$bare_out.last"; then
    note "PASS a bare \`ryeos\` reads the init item's profile from the package, and stops on its untrusted development publisher"
else
    fail "a bare \`ryeos\` did not stop on the package's profile (see lifecycle-items-bare.txt)"
fi
wrote_nothing "a bare \`ryeos\`"
bare_run init --trust-file "$trust_file" || true
if grep -qF 'FIRST RUN PLAN' "$bare_out.last"; then
    note "PASS \`ryeos init --trust-file\` shows the first-run plan"
else
    fail "\`ryeos init --trust-file\` showed no first-run plan (see lifecycle-items-bare.txt)"
fi
if grep -qF "init item: $bare_share/core/.ryeos/node/commands/init.yaml" "$bare_out.last"; then
    note "PASS the plan is read from the package's init item"
else
    fail "the plan does not name the package's init item"
fi
if grep -qF 'waits for a confirmation, and there is no terminal to ask on' "$bare_out.last"; then
    note "PASS with no terminal it waits for a confirmation it cannot ask for"
else
    fail "with no terminal it did not refuse for want of a confirmation"
fi
if ! bare_run init --json --trust-file "$trust_file" && grep -qF '"code": "init_plan_unconfirmed"' "$bare_out.last"; then
    note "PASS the refusal is init_plan_unconfirmed"
else
    fail "the --json refusal is not init_plan_unconfirmed"
fi
wrote_nothing "\`ryeos init\` with no confirmation"
rm -f "$bare_out.last"
sed 's/^/  | /' "$bare_out" >>"$transcript"

# 5. Stop and start through the items, then doctor.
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
