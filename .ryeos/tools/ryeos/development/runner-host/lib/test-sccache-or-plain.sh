#!/usr/bin/env bash
# ryeos:signed:2026-12-18T16:24:23Z:89d3242db4843ae383c0b126952824f0b077388b2243e615f80305a69254cca1:ed25519.HbFzSrn9meGDguar1JOYgIoWI4U/o6Hqxt3wyQXIC3XVlmux3OK5DPYI0oJBb1yB0q8J6JrglWwEA3VXYMCwCw==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI runner helper in the development bundle; lib/ is
# excluded from Tool resolution, so this is signed source, not an admitted
# Tool. It grants no RyeOS authority.
#
# Exercises .github/actions/sccache-or-plain/start-or-fall-back.sh with a stub
# sccache and no network: switched off; a work branch with no keys, some, the
# read pair; a non-next run that can see the write pair (misconfigured); next with
# the write pair, and next with only the read pair (plain, never read mode); a
# server that never answers; a node build on next; a publish workflow. Checks
# what reaches GITHUB_ENV, the server's environment and the step output, and
# that no credential value is printed. Run from a checkout of this repository.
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
esac
exit 0
STUB
chmod 0755 "$work/sccache"

read_id="READIDSTUB0001"; read_key="READKEYSTUB0002"
write_id="WRITEIDSTUB0003"; write_key="WRITEKEYSTUB0004"
values="$read_id|$read_key|$write_id|$write_key"
fails=0

run_case() {
    local label="$1" ref="$2" workflow="$3"; shift 3
    local dir="$work/$label"
    mkdir -p "$dir"
    : > "$dir/env"; : > "$dir/summary"; : > "$dir/server-env"
    env -i PATH="/usr/bin:/bin" HOME="$dir" RUNNER_TEMP="$dir" \
        GITHUB_ENV="$dir/env" GITHUB_STEP_SUMMARY="$dir/summary" \
        GITHUB_ACTION_PATH="$root/.github/actions/sccache-or-plain" \
        GITHUB_WORKSPACE="$root" \
        GITHUB_WORKFLOW_REF="o/r/.github/workflows/${workflow}@${ref}" GITHUB_REF="$ref" \
        SCCACHE_PATH="$work/sccache" STUB_SERVER_ENV="$dir/server-env" \
        SCCACHE_OFF=false "$@" bash "$script" > "$dir/out" 2>&1
    echo "$dir"
}

expect() {
    if eval "$2"; then echo "ok: $1"; else echo "FAIL: $1 ($2)"; fails=$((fails + 1)); fi
}

plain() { grep -qx 'RUSTC_WRAPPER=' "$1/env" && ! test -s "$1/server-env"; }
quiet() { ! grep -qE "$values" "$1/env" "$1/out" "$1/summary"; }

shared=(SCCACHE_R2_ENDPOINT="https://stub.invalid" SCCACHE_R2_BUCKET="stub-bucket")
read_pair=(SCCACHE_R2_READ_ACCESS_KEY_ID="$read_id" SCCACHE_R2_READ_SECRET_ACCESS_KEY="$read_key")
write_pair=(SCCACHE_R2_WRITE_ACCESS_KEY_ID="$write_id" SCCACHE_R2_WRITE_SECRET_ACCESS_KEY="$write_key")
branch=refs/heads/work/t

d="$(run_case off "$branch" ci.yml SCCACHE_OFF=true "${shared[@]}" "${read_pair[@]}")"
expect "off: plain rustc, says so" "plain '$d' && grep -q 'switched off' '$d/out'"

d="$(run_case none "$branch" ci.yml)"
expect "branch, no keys: plain, not configured" "plain '$d' && grep -q 'not configured for read' '$d/summary'"

d="$(run_case partial "$branch" ci.yml "${shared[@]}" SCCACHE_R2_READ_ACCESS_KEY_ID="$read_id")"
expect "branch, half the read pair: plain, names the missing one" "plain '$d' && grep -q 'missing SCCACHE_R2_READ_SECRET_ACCESS_KEY' '$d/out'"
expect "branch, half the read pair: no value printed" "quiet '$d'"

d="$(run_case tripwire "$branch" ci.yml "${shared[@]}" "${read_pair[@]}" "${write_pair[@]}")"
expect "branch seeing the write pair: plain, misconfigured, names only" "plain '$d' && grep -q 'write credential visible to a non-next run: misconfigured' '$d/out' && quiet '$d'"

d="$(run_case tripwire-plain refs/heads/main ci.yml "${shared[@]}" SCCACHE_R2_WRITE_ACCESS_KEY_ID="$write_id")"
expect "plain ref seeing a write key: misconfigured" "plain '$d' && grep -q 'misconfigured' '$d/out'"

d="$(run_case read "$branch" ci.yml "${shared[@]}" "${read_pair[@]}")"
expect "branch: read mode, wrapper set" "grep -q '^RUSTC_WRAPPER=.*rustc-wrapper.sh$' '$d/env' && grep -q 'read mode' '$d/out'"
expect "branch: server got the read pair" "grep -qx 'AWS_ACCESS_KEY_ID=$read_id' '$d/server-env' && grep -qx 'AWS_SECRET_ACCESS_KEY=$read_key' '$d/server-env'"
expect "branch: the server sees no SCCACHE_R2_* name" "! grep -q '^SCCACHE_R2_' '$d/server-env'"
expect "branch: next's prefix" "grep -qx 'SCCACHE_S3_KEY_PREFIX=ref/next/' '$d/env' && grep -qx 'SCCACHE_S3_KEY_PREFIX=ref/next/' '$d/server-env'"
expect "branch: bucket, endpoint, region in the job env" "grep -qx 'SCCACHE_BUCKET=stub-bucket' '$d/env' && grep -qx 'SCCACHE_REGION=auto' '$d/env' && grep -qx 'SCCACHE_ENDPOINT=https://stub.invalid' '$d/env'"
expect "branch: no credential in the job env or output" "quiet '$d'"

d="$(run_case write refs/heads/next ci.yml "${shared[@]}" "${read_pair[@]}" "${write_pair[@]}")"
expect "next: write mode with the write pair" "grep -q 'write mode' '$d/out' && grep -qx 'AWS_ACCESS_KEY_ID=$write_id' '$d/server-env' && grep -qx 'AWS_SECRET_ACCESS_KEY=$write_key' '$d/server-env'"
expect "next: no credential in the job env or output" "quiet '$d'"

d="$(run_case next-no-write refs/heads/next ci.yml "${shared[@]}" "${read_pair[@]}")"
expect "next without the write pair: plain, never read mode" "plain '$d' && grep -q 'configured for write' '$d/out'"

d="$(run_case down "$branch" ci.yml STUB_SCCACHE_FAIL=1 "${shared[@]}" "${read_pair[@]}")"
expect "server never answers: plain rustc, nothing printed" "grep -qx 'RUSTC_WRAPPER=' '$d/env' && quiet '$d'"

d="$(run_case node-next refs/heads/next remote-node-build.yml "${shared[@]}" "${read_pair[@]}")"
expect "node build on next: plain, says why" "plain '$d' && grep -q 'refs/heads/next builds with plain rustc in remote-node-build.yml' '$d/out'"

d="$(run_case publish "$branch" publish-ryeosd.yml "${shared[@]}" "${read_pair[@]}")"
expect "publish workflow: plain" "plain '$d'"

if [[ "$fails" -ne 0 ]]; then
    echo "sccache-or-plain self-test: $fails failure(s)"
    exit 1
fi
echo "sccache-or-plain self-test passed"
