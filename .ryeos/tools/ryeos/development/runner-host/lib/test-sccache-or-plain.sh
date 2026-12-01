#!/usr/bin/env bash
# ryeos:signed:2026-12-01T00:59:34Z:d8d0e1f0e19570af62a66aab405378d15499a772092e7289e1a930821a5bc134:WB7qxlSHElX1r4fiBklMlILoohFzNl1FtwpPI2e19fR2TvAEM/lcMNBrkFoG1vLDB2yatTTUio8/KO0vD93ABQ==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI runner helper in the development bundle; lib/ is
# excluded from Tool resolution, so this is signed source, not an admitted
# Tool. It grants no RyeOS authority.
#
# Exercises .github/actions/sccache-or-plain/start-or-fall-back.sh with a stub
# sccache and no network: switched off, no R2 settings, some, all with a
# server that starts, all with one that never answers, all on a ref that
# builds plain (remote-node-build on next). Checks what reaches
# GITHUB_ENV and the step output, and that no credential value appears in
# either. Run from a checkout of this repository.
set -euo pipefail

root="$(pwd)"
script="$root/.github/actions/sccache-or-plain/start-or-fall-back.sh"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

cat > "$work/sccache" <<'STUB'
#!/usr/bin/env bash
case "$1" in
    --start-server)
        [[ "${STUB_SCCACHE_FAIL:-}" == 1 ]] && exit 2
        env > "$STUB_SERVER_ENV"
        exit 0 ;;
    --show-stats) exit 0 ;;
    --stop-server) exit 0 ;;
esac
exit 0
STUB
chmod 0755 "$work/sccache"

secret_id="AKIDSTUBVALUE0001"
secret_key="SECRETSTUBVALUE0002"
fails=0

run_case() {
    local label="$1"; shift
    local dir="$work/$label"
    mkdir -p "$dir"
    : > "$dir/env"; : > "$dir/summary"; : > "$dir/server-env"
    env -i PATH="/usr/bin:/bin" HOME="$dir" RUNNER_TEMP="$dir" \
        GITHUB_ENV="$dir/env" GITHUB_STEP_SUMMARY="$dir/summary" \
        GITHUB_ACTION_PATH="$root/.github/actions/sccache-or-plain" \
        GITHUB_WORKSPACE="$root" \
        GITHUB_WORKFLOW_REF="o/r/.github/workflows/ci.yml@refs/heads/work/t" \
        GITHUB_REF="refs/heads/work/t" \
        SCCACHE_PATH="$work/sccache" STUB_SERVER_ENV="$dir/server-env" \
        "$@" bash "$script" > "$dir/out" 2>&1
    echo "$dir"
}

expect() {
    local label="$1" cond="$2"
    if eval "$cond"; then
        echo "ok: $label"
    else
        echo "FAIL: $label ($cond)"
        fails=$((fails + 1))
    fi
}

all=(SCCACHE_R2_ACCESS_KEY_ID="$secret_id" SCCACHE_R2_SECRET_ACCESS_KEY="$secret_key"
     SCCACHE_R2_ENDPOINT="https://stub.invalid" SCCACHE_R2_BUCKET="stub-bucket")

d="$(run_case off SCCACHE_OFF=true "${all[@]}")"
expect "off: plain rustc" "grep -qx 'RUSTC_WRAPPER=' '$d/env'"
expect "off: says so" "grep -q 'switched off' '$d/out'"

d="$(run_case none SCCACHE_OFF=false)"
expect "none: plain rustc" "grep -qx 'RUSTC_WRAPPER=' '$d/env'"
expect "none: names the missing configuration" "grep -q 'not configured' '$d/summary'"

d="$(run_case partial SCCACHE_OFF=false SCCACHE_R2_BUCKET=stub-bucket SCCACHE_R2_ACCESS_KEY_ID="$secret_id")"
expect "partial: plain rustc" "grep -qx 'RUSTC_WRAPPER=' '$d/env'"
expect "partial: names the missing two" "grep -q 'missing SCCACHE_R2_SECRET_ACCESS_KEY SCCACHE_R2_ENDPOINT' '$d/out'"
expect "partial: no value printed" "! grep -q '$secret_id' '$d/out' '$d/summary' '$d/env'"

d="$(run_case all SCCACHE_OFF=false "${all[@]}")"
expect "all: wrapper set" "grep -q '^RUSTC_WRAPPER=.*rustc-wrapper.sh$' '$d/env'"
expect "all: bucket, endpoint, region in the job env" "grep -qx 'SCCACHE_BUCKET=stub-bucket' '$d/env' && grep -qx 'SCCACHE_REGION=auto' '$d/env' && grep -qx 'SCCACHE_ENDPOINT=https://stub.invalid' '$d/env'"
expect "all: server got the credentials" "grep -qx 'AWS_ACCESS_KEY_ID=$secret_id' '$d/server-env' && grep -qx 'AWS_SECRET_ACCESS_KEY=$secret_key' '$d/server-env'"
expect "all: key prefix from the run's own ref" "grep -qx 'SCCACHE_S3_KEY_PREFIX=ref/work/t/' '$d/env' && grep -qx 'SCCACHE_S3_KEY_PREFIX=ref/work/t/' '$d/server-env'"
expect "all: no credential in the job env or output" "! grep -qE '$secret_id|$secret_key' '$d/env' '$d/out' '$d/summary'"

d="$(run_case down SCCACHE_OFF=false STUB_SCCACHE_FAIL=1 "${all[@]}")"
expect "server never answers: plain rustc" "grep -qx 'RUSTC_WRAPPER=' '$d/env'"
expect "server never answers: no credential in the job env or output" "! grep -qE '$secret_id|$secret_key' '$d/env' '$d/out' '$d/summary'"

d="$(run_case node-next SCCACHE_OFF=false "${all[@]}" \
    GITHUB_WORKFLOW_REF="o/r/.github/workflows/remote-node-build.yml@refs/heads/next" GITHUB_REF="refs/heads/next")"
expect "node build on next: plain rustc" "grep -qx 'RUSTC_WRAPPER=' '$d/env'"
expect "node build on next: says why" "grep -q 'refs/heads/next builds with plain rustc in remote-node-build.yml' '$d/out'"
expect "node build on next: no server started" "! test -s '$d/server-env'"

d="$(run_case other-workflow SCCACHE_OFF=false "${all[@]}" \
    GITHUB_WORKFLOW_REF="o/r/.github/workflows/publish-ryeosd.yml@refs/heads/work/t")"
expect "publish workflow: plain rustc" "grep -qx 'RUSTC_WRAPPER=' '$d/env' && ! test -s '$d/server-env'"

if [[ "$fails" -ne 0 ]]; then
    echo "sccache-or-plain self-test: $fails failure(s)"
    exit 1
fi
echo "sccache-or-plain self-test passed"
