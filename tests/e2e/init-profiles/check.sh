#!/usr/bin/env bash

# Run the real `ryeos init` for every node profile a source tree ships, under
# every host class that profile declares, on a distinct mount, with a given
# trust file. The loop is `ryeos_init_every_profile` (scripts/pkg/bundle-sets.sh),
# which the release packaging runs on the compiled-in pin.
#
# The durable-root storage gate refuses an app root on an overlay, tmpfs or the
# machine's root disk, and a package-time preflight that never ran the real
# binary on a durable mount went unnoticed until release day. This check keeps
# that gate exercised: it fails when any init is refused for storage, and
# when an init fails for any other reason that is not a host refusing a
# sandbox it cannot provide (a CI VM proves no per-job process scopes).
#
# Usage: check.sh --ryeos PATH --source DIR --trust-file FILE --verify-root DIR
#   --verify-root must be an existing directory on its own mount; every app
#   root is a fresh subdirectory that is removed afterwards.

set -euo pipefail
export LC_ALL=C
root="$(cd "$(dirname "$0")/../../.." && pwd)"
# shellcheck source=scripts/lib/ryeos-terminal.sh
source "$root/scripts/lib/ryeos-terminal.sh"
# shellcheck source=scripts/pkg/bundle-sets.sh
source "$root/scripts/pkg/bundle-sets.sh"
ryeos_term_init

usage() {
    ryeos_term_fail "usage: $0 --ryeos PATH --source DIR --trust-file FILE --verify-root DIR"
    exit 2
}

ryeos_bin=""
source_dir=""
trust_file=""
verify_root=""
while (($#)); do
    case "$1" in
        --ryeos) ryeos_bin="${2:-}"; shift 2 ;;
        --source) source_dir="${2:-}"; shift 2 ;;
        --trust-file) trust_file="${2:-}"; shift 2 ;;
        --verify-root) verify_root="${2:-}"; shift 2 ;;
        *) usage ;;
    esac
done
[[ -x "$ryeos_bin" && -d "$source_dir/.ryeos" && -f "$trust_file" && -d "$verify_root" ]] || usage

profile_dir="$source_dir/.ryeos/node/init/profiles"
[[ -d "$profile_dir" ]] || {
    ryeos_term_fail "source has no node init profiles: $profile_dir"
    exit 2
}

# The mount the app roots live on must not be the root's own.
[[ "$(stat -c %m "$verify_root")" != / ]] || {
    ryeos_term_fail "verification root is on the root mount: $verify_root"
    exit 2
}

substrate_digest="sha256:$(sha256sum -- "$ryeos_bin" | awk '{print $1}')"
work="$(mktemp -d "$verify_root/init-profiles.XXXXXX")"
trap 'rm -rf "$work"' EXIT

# `ryeos_init_every_profile` runs each init from an installed layout over the
# source tree, as a person runs the binary.
ryeos_init_every_profile "$ryeos_bin" "$source_dir" "$work" "$substrate_digest" \
    "$trust_file" skip fail
