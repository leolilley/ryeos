#!/usr/bin/env bash
# Starts an sccache server backed by the R2 bucket for this job (write mode on
# next, read-only on a work branch), or switches every later step of the job
# to plain rustc. Never exits non-zero: a missing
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

# Whether this run writes, reads or builds plain, and the key prefix: from the
# signed scope data and the run's own workflow and ref, never from the caller.
scope="${SCCACHE_SCOPE_HELPER:-${GITHUB_WORKSPACE:-.}/.ryeos/tools/ryeos/development/runner-host/lib/sccache-scope.py}"
if ! decision="$(python3 -I -B "$scope" select 2>&1)"; then
    fall_back "the compile cache scope could not be read (${decision##*$'\n'})"
fi
read -r mode prefix <<<"$decision"
# The write pair exists only in the next-only environment. Seen by any run
# that does not write, it was stored where other refs can read it.
if [[ "$mode" != write && ( -n "${SCCACHE_R2_WRITE_ACCESS_KEY_ID:-}" || -n "${SCCACHE_R2_WRITE_SECRET_ACCESS_KEY:-}" ) ]]; then
    fall_back "write credential visible to a non-next run: misconfigured (SCCACHE_R2_WRITE_* must live only in the sccache-next environment)"
fi
case "$mode" in
    write) id_name=SCCACHE_R2_WRITE_ACCESS_KEY_ID; key_name=SCCACHE_R2_WRITE_SECRET_ACCESS_KEY ;;
    read) id_name=SCCACHE_R2_READ_ACCESS_KEY_ID; key_name=SCCACHE_R2_READ_SECRET_ACCESS_KEY ;;
    *) fall_back "${decision#plain }" ;;
esac
[[ -n "$prefix" ]] || fall_back "the compile cache scope named no key prefix"

# Only the names are ever printed, never a value.
missing=()
for name in SCCACHE_R2_ENDPOINT SCCACHE_R2_BUCKET "$id_name" "$key_name"; do
    [[ -n "${!name:-}" ]] || missing+=("$name")
done
if [[ ${#missing[@]} -eq 4 ]]; then
    fall_back "the R2 compile cache is not configured for ${mode} (none of ${missing[*]})"
fi
if [[ ${#missing[@]} -gt 0 ]]; then
    fall_back "the R2 compile cache is half configured for ${mode}: missing ${missing[*]}"
fi
access_key_id="${!id_name}"
secret_access_key="${!key_name}"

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
    # The server gets only the one key pair of its mode, as AWS_*; the six
    # SCCACHE_R2_* names the step received are removed from its environment.
    if env -u SCCACHE_R2_READ_ACCESS_KEY_ID -u SCCACHE_R2_READ_SECRET_ACCESS_KEY \
        -u SCCACHE_R2_WRITE_ACCESS_KEY_ID -u SCCACHE_R2_WRITE_SECRET_ACCESS_KEY \
        -u SCCACHE_R2_ENDPOINT -u SCCACHE_R2_BUCKET \
        SCCACHE_BUCKET="$SCCACHE_R2_BUCKET" \
        SCCACHE_ENDPOINT="$SCCACHE_R2_ENDPOINT" \
        SCCACHE_REGION=auto \
        SCCACHE_S3_KEY_PREFIX="$prefix" \
        AWS_ACCESS_KEY_ID="$access_key_id" \
        AWS_SECRET_ACCESS_KEY="$secret_access_key" \
        timeout "$START_TIMEOUT" "$sccache" --start-server \
        && timeout 60 "$sccache" --show-stats; then
        echo "sccache server is up on the R2 bucket, ${mode} mode (attempt ${attempt} of ${ATTEMPTS})."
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
            echo "Compiles in this job go through sccache backed by the R2 bucket, ${mode} mode, key prefix \`${prefix}\`."
            [[ "$mode" == read ]] && echo "The token is read-only: entries this job compiles are not stored."
        } >> "${GITHUB_STEP_SUMMARY:-/dev/null}"
        exit 0
    fi
    echo "sccache server did not answer (attempt ${attempt} of ${ATTEMPTS})."
    timeout 30 "$sccache" --stop-server >/dev/null 2>&1 || true
    [[ "$attempt" -lt "$ATTEMPTS" ]] && sleep 15
done

fall_back "the sccache server did not start on the R2 bucket after ${ATTEMPTS} attempts"
