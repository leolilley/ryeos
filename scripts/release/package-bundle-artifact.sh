#!/usr/bin/env bash

# Package a populated, officially signed bundle source set for release.
#
# The output is deterministic for a fixed populated source tree and
# SOURCE_DATE_EPOCH. Before archiving, this script checks publisher metadata and
# runs a production `ryeos init` preflight with no trust-file override. That
# final check is the security boundary: every seed and bundle signature must
# validate against the official publisher key compiled into the release binary.
#
# Those preflight inits run the real durable-root storage gate, so their app
# roots must sit on storage that gate accepts. `--verify-root` names a
# directory on such storage (in the release image build, a cache mount; an
# overlay or tmpfs scratch directory is refused by the gate). Every verification
# app root is a fresh subdirectory of it and is removed on exit; the directory
# itself is never created or defaulted here.

set -euo pipefail
export LC_ALL=C
root="$(cd "$(dirname "$0")/../.." && pwd)"
# shellcheck source=scripts/lib/ryeos-terminal.sh
source "$root/scripts/lib/ryeos-terminal.sh"
ryeos_term_init

usage() {
    ryeos_term_fail "usage: $0 --version X.Y.Z --source DIR --output FILE --source-date-epoch EPOCH --ryeos-bin PATH --verify-root DIR [--arch x86_64] [--rehearsal]"
    exit 2
}

version=""
source_dir=""
output=""
source_date_epoch=""
ryeos_bin=""
verify_root=""
arch="x86_64"
# A rehearsal packages a tree signed by the development publisher and only by
# it: the official publisher is refused, the init gates trust the development
# document explicitly, and the archive carries a name no release upload takes.
rehearsal=0
while (($#)); do
    case "$1" in
        --version) version="${2:-}"; shift 2 ;;
        --source) source_dir="${2:-}"; shift 2 ;;
        --output) output="${2:-}"; shift 2 ;;
        --source-date-epoch) source_date_epoch="${2:-}"; shift 2 ;;
        --ryeos-bin) ryeos_bin="${2:-}"; shift 2 ;;
        --verify-root) verify_root="${2:-}"; shift 2 ;;
        --arch) arch="${2:-}"; shift 2 ;;
        --rehearsal) rehearsal=1; shift ;;
        *) usage ;;
    esac
done

[[ -n "$version" && -n "$source_dir" && -n "$output" && -n "$source_date_epoch" && -n "$ryeos_bin" && -n "$verify_root" ]] || usage
[[ "$version" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-([0-9A-Za-z-]+)(\.[0-9A-Za-z-]+)*)?$ ]] || {
    ryeos_term_fail "version is not SemVer: $version"
    exit 2
}
[[ "$arch" =~ ^[A-Za-z0-9_][A-Za-z0-9_.-]*$ ]] || {
    ryeos_term_fail "invalid architecture label: $arch"
    exit 2
}
[[ "$source_date_epoch" =~ ^[0-9]+$ ]] || {
    ryeos_term_fail "source date epoch must be a non-negative integer"
    exit 2
}
[[ -d "$source_dir/.ryeos" ]] || {
    ryeos_term_fail "source root is missing .ryeos/: $source_dir"
    exit 2
}
[[ -x "$ryeos_bin" ]] || {
    ryeos_term_fail "ryeos release binary is not executable: $ryeos_bin"
    exit 2
}

[[ -d "$verify_root" && -w "$verify_root" ]] || {
    ryeos_term_fail "verification root is not a writable directory: $verify_root"
    exit 2
}

if ((rehearsal)); then
    expected_name="ryeos-bundles-${version}-${arch}.rehearsal.tar.gz"
else
    expected_name="ryeos-bundles-${version}-${arch}.tar.gz"
fi
[[ "$(basename "$output")" == "$expected_name" ]] || {
    ryeos_term_fail "output must be named $expected_name"
    exit 2
}
[[ ! -e "$output" && ! -e "$output.sha256" ]] || {
    ryeos_term_fail "refusing to overwrite existing output: $output"
    exit 2
}

# shellcheck source=scripts/pkg/bundle-sets.sh
source "$root/scripts/pkg/bundle-sets.sh"
official_fp="$("$root/scripts/release/official-publisher-fingerprint.sh")"
if ((rehearsal)); then
    ryeos_term_begin PUBLISH "packaging rehearsal bundle artifact (development publisher)"
else
    ryeos_term_begin PUBLISH "packaging official bundle artifact"
fi

trust_value() {
    local file="$1"
    local field="$2"
    local values
    values="$(sed -n "s/^[[:space:]]*${field}[[:space:]]*=[[:space:]]*\"\([^\"]*\)\"[[:space:]]*$/\\1/p" "$file")"
    if [[ "$(printf '%s\n' "$values" | sed '/^$/d' | wc -l)" -ne 1 ]]; then
        ryeos_term_fail "expected one $field value in $file"
        return 1
    fi
    printf '%s\n' "$values"
}

# The one publisher this run accepts: the official one, or in a rehearsal the
# development one, which must not claim to be official.
expected_fp="$official_fp"
expected_owner="ryeos-official"
init_trust_file=""
if ((rehearsal)); then
    # A rehearsal never runs where the official key could be read.
    official_key_vars="$(compgen -e | grep -E '^RYEOS_PUBLISHER_KEY' || true)"
    [[ -z "$official_key_vars" ]] || {
        ryeos_term_fail "rehearsal_with_official_key: refusing a rehearsal with $(printf '%s' "$official_key_vars" | tr '\n' ' ')in the environment"
        exit 2
    }
    init_trust_file="$root/.dev-keys/PUBLISHER_DEV_TRUST.toml"
    [[ -f "$init_trust_file" ]] || {
        ryeos_term_fail "missing development publisher metadata: $init_trust_file"
        exit 2
    }
    expected_fp="$(trust_value "$init_trust_file" fingerprint)"
    expected_fp="${expected_fp,,}"
    expected_owner="$(trust_value "$init_trust_file" owner)"
    [[ "$expected_fp" != "$official_fp" && "$expected_owner" != ryeos-official ]] || {
        ryeos_term_fail "a rehearsal never accepts the official publisher"
        exit 2
    }
fi

assert_official_trust_metadata() {
    local trust_file="$1"
    local fingerprint owner
    [[ -f "$trust_file" ]] || {
        ryeos_term_fail "missing publisher metadata: $trust_file"
        return 1
    }
    fingerprint="$(trust_value "$trust_file" fingerprint)"
    owner="$(trust_value "$trust_file" owner)"
    [[ "${fingerprint,,}" == "$expected_fp" ]] || {
        ryeos_term_fail "$trust_file names publisher $fingerprint, not the one this run accepts"
        return 1
    }
    [[ "$owner" == "$expected_owner" ]] || {
        ryeos_term_fail "$trust_file owner must be $expected_owner, got $owner"
        return 1
    }
}

assert_official_trust_metadata "$source_dir/.ryeos/PUBLISHER_TRUST.toml"

ryeos_validate_node_init_root "$source_dir/.ryeos/node/init" || {
    ryeos_term_fail "source-root node init namespace is not closed"
    exit 2
}
node_init_profile_dir="$source_dir/.ryeos/node/init/profiles"
[[ -d "$node_init_profile_dir" && ! -L "$node_init_profile_dir" ]] || {
    ryeos_term_fail "source root is missing a safe node init-profile directory"
    exit 2
}
unsupported_node_init_profile="$(find "$node_init_profile_dir" -mindepth 1 -maxdepth 1 ! -type f -print -quit)"
[[ -z "$unsupported_node_init_profile" ]] || {
    ryeos_term_fail "node init-profile inventory contains an unsafe entry: $unsupported_node_init_profile"
    exit 2
}
expected_node_init_profiles="$(ryeos_node_init_profile_file_names | sort)"
actual_node_init_profiles="$(find "$node_init_profile_dir" -mindepth 1 -maxdepth 1 -type f -printf '%f\n' | sort)"
[[ "$actual_node_init_profiles" == "$expected_node_init_profiles" ]] || {
    ryeos_term_fail "node init-profile inventory is incomplete or unsupported"
    exit 2
}
while IFS= read -r node_init_profile_name; do
    ryeos_validate_node_init_profile \
        "$node_init_profile_name" "$node_init_profile_dir/$node_init_profile_name.yaml" || {
        ryeos_term_fail "node init-profile contract is invalid: $node_init_profile_name"
        exit 2
    }
done < <(ryeos_node_init_profile_names)

tmp="$(mktemp -d)"
verify_tmp="$(mktemp -d "$verify_root/package-verify.XXXXXX")"
archive_tmp="$output.tmp.$$"
checksum="$output.sha256"
checksum_tmp="$checksum.tmp.$$"
completed=0
cleanup() {
    local status="$1"
    ryeos_term_handle_exit "$status"
    rm -rf "$tmp" "$verify_tmp"
    rm -f "$archive_tmp" "$checksum_tmp"
    if [[ "$completed" -ne 1 ]]; then
        rm -f "$output" "$checksum"
    fi
    return "$status"
}
trap 'cleanup "$?"' EXIT

archive_root="ryeos-bundles-${version}-${arch}"
stage="$tmp/$archive_root"
mkdir -p "$stage"
cp -a "$source_dir/.ryeos" "$stage/.ryeos"

while IFS= read -r bundle; do
    [[ -n "$bundle" ]] || continue
    bundle_source="$source_dir/$bundle"
    [[ -d "$bundle_source/.ryeos" ]] || {
        ryeos_term_fail "release archive bundle set is missing $bundle/.ryeos"
        exit 2
    }
    # populate publishes one shared trust doc at the source root (asserted
    # above); per-bundle docs are optional and asserted only when a bundle
    # still ships one.
    if [[ -f "$bundle_source/PUBLISHER_TRUST.toml" ]]; then
        assert_official_trust_metadata "$bundle_source/PUBLISHER_TRUST.toml"
    fi
    cp -a "$bundle_source" "$stage/$bundle"
done < <(ryeos_release_archive_bundle_names)

if find "$stage" -type l -print -quit | grep -q .; then
    ryeos_term_fail "symbolic links are not allowed in release bundles"
    exit 2
fi
if find "$stage" \( -type b -o -type c -o -type p -o -type s \) -print -quit | grep -q .; then
    ryeos_term_fail "special files are not allowed in release bundles"
    exit 2
fi
hardlinked_file="$(find "$stage" -type f -links +1 -print -quit)"
[[ -z "$hardlinked_file" ]] || {
    ryeos_term_fail "multiply-linked files are not allowed: $hardlinked_file"
    exit 2
}
privileged_file="$(find "$stage" -type f -perm /6000 -print -quit)"
[[ -z "$privileged_file" ]] || {
    ryeos_term_fail "setuid/setgid files are not allowed: $privileged_file"
    exit 2
}
unsafe_name="$(find "$stage" -type f \( \
    -iname '*.pem' -o \
    -iname '*.key' -o \
    -iname '*.p12' -o \
    -iname '*.pfx' -o \
    -iname 'id_rsa' -o \
    -iname 'id_ed25519' -o \
    -iname '*private*key*' \
\) -print -quit)"
[[ -z "$unsafe_name" ]] || {
    ryeos_term_fail "refusing to archive possible private key file: $unsafe_name"
    exit 2
}
private_key_markers="$(
    grep -IRlE -- '-----BEGIN ([A-Z0-9]+ )?(ENCRYPTED )?PRIVATE KEY-----' "$stage" \
        || true
)"
[[ -z "$private_key_markers" ]] || {
    ryeos_term_fail "refusing to archive private key material: $private_key_markers"
    exit 2
}

while IFS= read -r -d '' staged_path; do
    if [[ "$staged_path" =~ [[:cntrl:]] ]]; then
        ryeos_term_fail "control characters are not allowed in archive paths"
        exit 2
    fi
done < <(find "$stage" -print0)

# Do not pass --trust-file here. First prove that a fresh non-interactive init
# that does not confirm its plan is refused and writes nothing; then prove
# every shipped profile solely under the official public key embedded in the
# qualified ryeos binary.
verify_app_root="$verify_tmp/verify-app"
# This is a disposable verification node, not a deployable substrate. Supply
# one fixed, syntactically valid identity so init reaches the profile gate.
verification_substrate_digest="sha256:$(printf '0%.0s' {1..64})"
verification_substrate_protocol=1
init_trust_args=()
[[ -z "$init_trust_file" ]] || init_trust_args=(--trust-file "$init_trust_file")
# Init is a command item of the installed package, which the binary finds beside
# its own directory, so every init below runs from an installed layout over the
# staged tree, as a person's does. A bare release binary finds no package and
# would refuse for that reason instead of the one checked here.
installed_ryeos="$(ryeos_installed_layout "$ryeos_bin" "$stage" "$verify_tmp/installed-ryeos")" || {
    ryeos_term_fail "could not lay out an installed ryeos for the init checks"
    exit 2
}
ryeos_term_update "verifying explicit policy requirement" "production init preflight"
preflight_log="$verify_tmp/verify-preflight.log"
if "$installed_ryeos" init \
    --non-interactive \
    --app-root "$verify_app_root" \
    --source "$stage" \
    "${init_trust_args[@]+"${init_trust_args[@]}"}" \
    --substrate-image-digest "$verification_substrate_digest" \
    --substrate-protocol "$verification_substrate_protocol" >"$preflight_log" 2>&1; then
    ryeos_term_fail "fresh production init ran without a confirmed plan"
    exit 2
fi
# Only the refusal for the unconfirmed plan proves the plan is required: any
# other failure (no package found, a bad flag) would pass the check without it.
if ! grep -Eq 'init_plan_unconfirmed|run the same command with --confirm-plan' "$preflight_log"; then
    sed 's/^/    /' "$preflight_log" >&2
    ryeos_term_fail "fresh production init was refused, but not for its unconfirmed plan"
    exit 2
fi
rm -f "$preflight_log"
if [[ -e "$verify_app_root" ]]; then
    ryeos_term_fail "fresh production init wrote $verify_app_root without a confirmed plan"
    exit 2
fi

# A confirmed fresh init that names no profile takes the one the signed init
# item names, under the official key, with that profile's policy generation.
init_item="$stage/core/.ryeos/node/commands/init.yaml"
item_profile="$(python3 -I - "$init_item" <<'PY'
import sys, yaml
doc = yaml.safe_load(open(sys.argv[1]).read())
print(doc["dispatch"]["settings"]["profile"])
PY
)" || {
    ryeos_term_fail "the staged init item names no profile"
    exit 2
}
ryeos_term_update "verifying the init item's profile" "$item_profile"
default_app_root="$verify_tmp/verify-default"
default_log="$verify_tmp/verify-default.log"
if "$installed_ryeos" init \
    --non-interactive \
    --confirm-plan \
    --app-root "$default_app_root" \
    --source "$stage" \
    "${init_trust_args[@]+"${init_trust_args[@]}"}" \
    --substrate-image-digest "$verification_substrate_digest" \
    --substrate-protocol "$verification_substrate_protocol" >"$default_log" 2>&1; then
    ryeos_node_init_generation_matches \
        "$stage/.ryeos/node/init/profiles/$item_profile.yaml" "$default_app_root" >&2 || {
        ryeos_term_fail "a fresh init with no profile did not take the init item's $item_profile"
        exit 2
    }
elif grep -q 'enforced_lane_admission_refused' "$default_log"; then
    ryeos_term_update "this host cannot provide the enforced sandbox" "$item_profile not counted"
else
    sed 's/^/    /' "$default_log" >&2
    ryeos_term_fail "a confirmed fresh init with no profile failed"
    exit 2
fi
rm -rf "$default_app_root" "$default_log"

# Every shipped profile under every host class it declares inits from the
# staged tree on the compiled-in official pin, with the policy generation the
# profile names. A host that cannot provide an enforced sandbox is reported,
# never counted; any other refusal, or a profile whose bundles the archive
# lacks, stops the release.
ryeos_term_update "verifying staged node init profiles" "every profile and host class"
profile_verify_root="$verify_tmp/verify-profiles"
mkdir "$profile_verify_root"
ryeos_init_every_profile "$ryeos_bin" "$stage" "$profile_verify_root" \
    "$verification_substrate_digest" "$init_trust_file" fail >&2 || {
    ryeos_term_fail "a staged node init profile did not initialise"
    exit 2
}

mkdir -p "$(dirname "$output")"
ryeos_term_update "writing deterministic archive" "$(basename "$output")"
tar \
    --sort=name \
    --format=posix \
    --pax-option=delete=atime,delete=ctime \
    --mtime="@$source_date_epoch" \
    --owner=0 \
    --group=0 \
    --numeric-owner \
    -C "$tmp" \
    -cf - "$archive_root" \
    | gzip -n -9 > "$archive_tmp"
mv "$archive_tmp" "$output"

archive_sha256="$(sha256sum "$output" | awk '{print $1}')"
printf '%s  %s\n' "$archive_sha256" "$(basename "$output")" > "$checksum_tmp"
mv "$checksum_tmp" "$checksum"
completed=1

ryeos_term_end success "PUBLISH COMPLETE" "$output"
