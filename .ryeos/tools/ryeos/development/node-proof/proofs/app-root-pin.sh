#!/usr/bin/env bash
# ryeos:signed:2026-12-18T16:24:19Z:7a5d9b5c1628c4df2fcd577895eb89f939d821bcf568fc51d33e78539f92a3da:ed25519.xZz024SK+lzeXFSOhHfvBcRZGYLGJtKFSHcWtnPIoxiDRuDiUkwWpKsXQFujGPKIzpjM6eE0DIUh08v1HcYwBg==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# The local operator's files land under the node's own app root, on a node
# started the way an operator starts one: `ryeos start`, through the host
# service, whose daemon runs with the service account's home and no
# RYEOS_APP_ROOT. On node 1:
#
#   1. every `projects.yaml` on the runner is listed, with its digest;
#   2. the daemon's own environment is shown to hold no RYEOS_APP_ROOT (a
#      note, read when the runner may read it);
#   3. the operator adds a project with `ryeos execute service:projects/add`;
#   4. the project registry under the node's app root names the project, and
#      no other `projects.yaml` on the runner was created or changed, the
#      service account's default app root above all.
#
# Steps 1 and 4's runner-wide search, and the default-root check, run only on
# a CI runner (GITHUB_ACTIONS=true). Anywhere else they would read the
# account's real default app root, which nothing may touch, even to read; the
# proof prints that it skipped them and still checks the node's registry.
#
# Reads NODE_PROOF_1_BIND, NODE_PROOF_1_APP_ROOT, NODE_PROOF_RYEOS and
# NODE_PROOF_LOGS. Writes its transcript to $NODE_PROOF_LOGS/app-root-pin.txt.

set -euo pipefail
export LC_ALL=C

bind="${NODE_PROOF_1_BIND:?NODE_PROOF_1_BIND is not set}"
app_root="${NODE_PROOF_1_APP_ROOT:?NODE_PROOF_1_APP_ROOT is not set}"
ryeos="${NODE_PROOF_RYEOS:?NODE_PROOF_RYEOS is not set}"
logs="${NODE_PROOF_LOGS:?NODE_PROOF_LOGS is not set}"
[[ -x "$ryeos" ]] || { printf 'no ryeos binary at %s\n' "$ryeos" >&2; exit 2; }
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(git -C "$here" rev-parse --show-toplevel)"
transcript="$logs/app-root-pin.txt"
: >"$transcript"

note() { printf '%s\n' "$*" | tee -a "$transcript"; }
failed=0
pass() { note "PASS $*"; }
fail_check() { note "FAIL $*"; failed=1; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

note "app-root-pin proof: the local operator's files land under the node's own app root"
note "commit: $(git -C "$repo" rev-parse HEAD); run: ${GITHUB_RUN_ID:-local}/${GITHUB_RUN_ATTEMPT:-1}"
note "node: $bind ($app_root)"

registry="$(cd "$app_root" && pwd -P)/.ryeos/config/projects.yaml"
name="app-root-pin-$(date +%s)"

# Every projects.yaml on the runner, with its digest; the kernel's file
# systems and the read-only system trees (/usr, /opt, /snap) are skipped. Read with sudo when the runner may, so a file only root can read
# still counts.
snapshot() {
    local finder=(find)
    sudo -n true 2>/dev/null && finder=(sudo -n find)
    "${finder[@]}" / \( -path /proc -o -path /sys -o -path /dev -o -path /usr -o -path /opt -o -path /snap \) -prune -o \
        -type f -name projects.yaml -print 2>/dev/null \
        | while IFS= read -r file; do
            printf '%s %s\n' "$( (sudo -n sha256sum -- "$file" 2>/dev/null || sha256sum -- "$file") | awk '{print $1}')" "$file"
        done | sort
}

on_ci=0
[[ "${GITHUB_ACTIONS:-}" == true ]] && on_ci=1

# 1. Before.
if ((on_ci)); then
    snapshot >"$work/before.txt"
    note "1. projects.yaml files before: $(wc -l <"$work/before.txt")"
    sed 's/^/    /' "$work/before.txt" >>"$transcript"
else
    note "1. skipped: not a CI runner (GITHUB_ACTIONS is not true), so the runner-wide search, which would read the account's default app root, does not run"
fi

# 2. The daemon's environment.
status_json="$(RYEOS_APP_ROOT="$app_root" timeout 30 "$ryeos" node status --json --app-root "$app_root" 2>/dev/null || true)"
pid="$(printf '%s' "$status_json" | python3 -I -c 'import json,sys
try:
    doc = json.load(sys.stdin)
except Exception:
    sys.exit(0)
def find(value):
    if isinstance(value, dict):
        for key in ("pid", "daemon_pid"):
            if isinstance(value.get(key), int):
                return value[key]
        for inner in value.values():
            found = find(inner)
            if found:
                return found
    return None
print(find(doc) or "")')"
if [[ -n "$pid" ]] && environ="$(sudo -n cat "/proc/$pid/environ" 2>/dev/null | tr '\0' '\n')"; then
    if grep -q '^RYEOS_APP_ROOT=' <<<"$environ"; then
        note "2. note: daemon pid $pid has RYEOS_APP_ROOT in its environment"
    else
        note "2. note: daemon pid $pid has no RYEOS_APP_ROOT; HOME=$(grep '^HOME=' <<<"$environ" | cut -d= -f2-)"
    fi
else
    note "2. note: the daemon's environment could not be read (pid '${pid:-unknown}')"
fi

# 3. The operator adds a project outside the app root.
project="$work/project"
mkdir -p "$project"
input="$(python3 -I -c 'import json,sys; print(json.dumps({"root": sys.argv[1], "name": sys.argv[2]}))' "$project" "$name")"
rc=0
RYEOS_APP_ROOT="$app_root" timeout 120 "$ryeos" execute service:projects/add --no-project \
    --input "$input" </dev/null >"$work/add.out" 2>"$work/add.err" || rc=$?
{
    printf '    add exit %s\n' "$rc"
    head -c 2000 "$work/add.out" | sed 's/^/    out: /'
    tail -c 2000 "$work/add.err" | sed 's/^/    err: /'
} >>"$transcript"
((rc == 0)) && pass "3. the operator added $name" || fail_check "3. projects/add failed (exit $rc)"

# 4. Where it landed.
if [[ -f "$registry" ]] && grep -qF "$name" "$registry"; then
    pass "4. $registry names the project"
else
    fail_check "4. $registry does not name the project"
fi
if ((on_ci)); then
    snapshot >"$work/after.txt"
    note "4. projects.yaml files after: $(wc -l <"$work/after.txt")"
    sed 's/^/    /' "$work/after.txt" >>"$transcript"
    changed="$(comm -13 "$work/before.txt" "$work/after.txt" | awk '{print $2}' | grep -vxF "$registry" || true)"
    if [[ -z "$changed" ]]; then
        pass "4. no other projects.yaml on the runner was created or changed"
    else
        fail_check "4. other projects.yaml files were created or changed: $(tr '\n' ' ' <<<"$changed")"
    fi
    default_root="$(getent passwd "$(id -un)" | cut -d: -f6)/.local/share/ryeos"
    if [[ -e "$default_root/.ryeos/config/projects.yaml" ]] \
        && grep -qF "$name" "$default_root/.ryeos/config/projects.yaml"; then
        fail_check "4. the account's default app root $default_root names the project"
    else
        pass "4. the account's default app root $default_root does not name the project"
    fi
else
    note "4. skipped: the runner-wide search and the default-root check run only on a CI runner"
fi

if ((failed)); then
    note "app-root-pin proof FAILED"
    exit 1
fi
note "app-root-pin proof passed"
