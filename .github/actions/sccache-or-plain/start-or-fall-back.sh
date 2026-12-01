#!/usr/bin/env bash
# Starts an sccache server backed by the R2 bucket for this job, or switches
# every later step of the job to plain rustc. Never exits non-zero: a missing
# or failing cache slows the job, it does not fail it.
#
# The R2 credentials reach only the server process started here; they are
# never written to GITHUB_ENV, so no later step sees them. The bucket,
# endpoint and region are not secret and do go to GITHUB_ENV, so a server
# restarted mid-job still names the bucket instead of quietly using a local
# disk cache (without the credentials its reads fail and compiles run uncached).
set -uo pipefail

ATTEMPTS=3
START_TIMEOUT=120

fall_back() {
    local why="$1"
    # An empty RUSTC_WRAPPER is how cargo is told to call rustc directly.
    echo "RUSTC_WRAPPER=" >> "$GITHUB_ENV"
    echo "::warning title=sccache unavailable: building without the cache::${why}. This job builds and tests with plain rustc; it runs the same work, uncached and slower."
    {
        echo "### sccache unavailable: plain rustc"
        echo
        echo "${why}. RUSTC_WRAPPER is cleared for the rest of this job; builds and tests run uncached."
    } >> "${GITHUB_STEP_SUMMARY:-/dev/null}"
    exit 0
}

if [[ "${SCCACHE_OFF:-false}" == true ]]; then
    fall_back "sccache is switched off for this run"
fi

# The four names the caller passes from its secrets and variables. Only the
# names are ever printed, never a value.
present=()
missing=()
for name in SCCACHE_R2_ACCESS_KEY_ID SCCACHE_R2_SECRET_ACCESS_KEY SCCACHE_R2_ENDPOINT SCCACHE_R2_BUCKET; do
    if [[ -n "${!name:-}" ]]; then
        present+=("$name")
    else
        missing+=("$name")
    fi
done
if [[ ${#present[@]} -eq 0 ]]; then
    fall_back "the R2 compile cache is not configured (no SCCACHE_R2_* secrets or variable)"
fi
if [[ ${#missing[@]} -gt 0 ]]; then
    fall_back "the R2 compile cache is half configured: missing ${missing[*]}"
fi

# Whether this run's workflow and ref may use the cache, and the key prefix
# named from its own ref: the decision and the prefix come from the signed
# scope data, never from the caller.
scope="${SCCACHE_SCOPE_HELPER:-${GITHUB_WORKSPACE:-.}/.ryeos/tools/ryeos/development/runner-host/lib/sccache-scope.py}"
if ! decision="$(python3 -I -B "$scope" select 2>&1)"; then
    fall_back "the compile cache scope could not be read (${decision##*$'\n'})"
fi
read -r verdict prefix <<<"$decision"
if [[ "$verdict" != cache || -z "$prefix" ]]; then
    fall_back "${decision#plain }"
fi

sccache="${SCCACHE_PATH:-}"
if [[ -z "$sccache" || ! -x "$sccache" ]]; then
    fall_back "sccache was not installed (the setup action failed)"
fi

{
    echo "SCCACHE_BUCKET=$SCCACHE_R2_BUCKET"
    echo "SCCACHE_ENDPOINT=$SCCACHE_R2_ENDPOINT"
    echo "SCCACHE_REGION=auto"
    echo "SCCACHE_S3_KEY_PREFIX=$prefix"
} >> "$GITHUB_ENV"

# A healthy server must not stop on its own mid-job: a restart would come up
# without the credentials.
export SCCACHE_IDLE_TIMEOUT=0

for attempt in $(seq 1 "$ATTEMPTS"); do
    if SCCACHE_BUCKET="$SCCACHE_R2_BUCKET" \
        SCCACHE_ENDPOINT="$SCCACHE_R2_ENDPOINT" \
        SCCACHE_REGION=auto \
        SCCACHE_S3_KEY_PREFIX="$prefix" \
        AWS_ACCESS_KEY_ID="$SCCACHE_R2_ACCESS_KEY_ID" \
        AWS_SECRET_ACCESS_KEY="$SCCACHE_R2_SECRET_ACCESS_KEY" \
        timeout "$START_TIMEOUT" "$sccache" --start-server \
        && timeout 60 "$sccache" --show-stats; then
        echo "sccache server is up on the R2 bucket (attempt ${attempt} of ${ATTEMPTS})."
        # Compiles go through the wrapper, which falls back to plain rustc if
        # the server is lost later in the job. It is copied out of the
        # checkout so a later checkout step cannot remove it.
        wrapper_dir="${RUNNER_TEMP:?}/sccache-or-plain"
        mkdir -p "$wrapper_dir"
        install -m 0755 "$GITHUB_ACTION_PATH/rustc-wrapper.sh" "$wrapper_dir/rustc-wrapper.sh"
        {
            echo "SCCACHE_IDLE_TIMEOUT=0"
            echo "SCCACHE_FALLBACK_MARK=$wrapper_dir/fell-back"
            echo "RUSTC_WRAPPER=$wrapper_dir/rustc-wrapper.sh"
        } >> "$GITHUB_ENV"
        {
            echo "### sccache on the R2 bucket"
            echo
            echo "Compiles in this job go through sccache backed by the R2 bucket, key prefix \`${prefix}\`."
        } >> "${GITHUB_STEP_SUMMARY:-/dev/null}"
        exit 0
    fi
    echo "sccache server did not answer (attempt ${attempt} of ${ATTEMPTS})."
    timeout 30 "$sccache" --stop-server >/dev/null 2>&1 || true
    [[ "$attempt" -lt "$ATTEMPTS" ]] && sleep 15
done

fall_back "the sccache server did not start on the R2 bucket after ${ATTEMPTS} attempts"
