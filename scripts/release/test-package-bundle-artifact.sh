#!/usr/bin/env bash

# Hermetic regression cases for package-bundle-artifact.sh. The fake `ryeos`
# checks that release verification never supplies a trust-file override.

set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

official_fp="$("$root/scripts/release/official-publisher-fingerprint.sh")"
source_dir="$tmp/source"
mkdir -p "$source_dir/.ryeos"

write_trust_doc() {
    local path="$1"
    mkdir -p "$(dirname "$path")"
    cat > "$path" <<EOF
public_key = "ed25519:test-fixture"
fingerprint = "$official_fp"
owner = "ryeos-official"
EOF
}

write_trust_doc "$source_dir/.ryeos/PUBLISHER_TRUST.toml"
# shellcheck source=scripts/pkg/bundle-sets.sh
source "$root/scripts/pkg/bundle-sets.sh"
while IFS= read -r bundle; do
    mkdir -p "$source_dir/$bundle/.ryeos"
    printf 'name: %s\n' "$bundle" > "$source_dir/$bundle/.ryeos/manifest.yaml"
    write_trust_doc "$source_dir/$bundle/PUBLISHER_TRUST.toml"
done < <(ryeos_release_archive_bundle_names)
# The init item names the profile a fresh init takes when none is named.
mkdir -p "$source_dir/core/.ryeos/node/commands"
printf '%s\n' 'dispatch:' '  settings:' '    profile: standard' \
    > "$source_dir/core/.ryeos/node/commands/init.yaml"
mkdir -p "$source_dir/.ryeos/node/init/profiles"
while IFS= read -r node_init_profile; do
    {
        printf 'schema: 1\nexact_bundles:\n'
        ryeos_bundle_set_names "$(ryeos_node_init_profile_bundle_set "$node_init_profile")" \
            | sort | sed 's/^/  - /'
        # This fixture exercises shell packaging structure. The fake ryeos
        # below is its type oracle; production packaging uses the real release
        # binary and therefore the live Rust node-policy registry/cardinalities.
        printf '%s\n' 'policies:' '  fixture_policy:' '    schema: 1' \
            '  isolation:' '    policy:' '      host_classes:' \
            '        hosted: {}' '        local_unconfined: {}'
    } > "$source_dir/.ryeos/node/init/profiles/$node_init_profile.yaml"
done < <(ryeos_node_init_profile_names)

fake_ryeos="$tmp/ryeos"
cat > "$fake_ryeos" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
# Only a rehearsal passes a trust file, and only the development document.
if [[ " $* " == *" --trust-file "* ]]; then
    [[ -n "${FAKE_RYEOS_EXPECT_TRUST:-}" && " $* " == *" --trust-file $FAKE_RYEOS_EXPECT_TRUST "* ]] || {
        echo "release verification must not accept a trust-file override" >&2
        exit 2
    }
elif [[ -n "${FAKE_RYEOS_EXPECT_TRUST:-}" ]]; then
    echo "a rehearsal init must name the development trust file" >&2
    exit 2
fi
[[ "${1:-}" == init ]]
shift
app_root=""
source_dir=""
node_profile=""
host_class=""
substrate_digest=""
substrate_protocol=""
confirm_plan=0
while (( $# > 0 )); do
    case "$1" in
        --non-interactive) shift ;;
        --confirm-plan) confirm_plan=1; shift ;;
        --app-root) app_root="${2:-}"; shift 2 ;;
        --source) source_dir="${2:-}"; shift 2 ;;
        --node-profile) node_profile="${2:-}"; shift 2 ;;
        --host-class) host_class="${2:-}"; shift 2 ;;
        --trust-file) shift 2 ;;
        --substrate-image-digest) substrate_digest="${2:-}"; shift 2 ;;
        --substrate-protocol) substrate_protocol="${2:-}"; shift 2 ;;
        *) echo "unexpected init argument: $1" >&2; exit 2 ;;
    esac
done
[[ -n "$app_root" && -n "$source_dir" && -d "$source_dir/.ryeos" ]]
# Init is a command item of the installed package: the real binary finds it at
# `<prefix>/share/ryeos` beside its own `<prefix>/bin`, so a bare binary
# refuses. This one answers only from such a layout over its own --source.
[[ -d "$(dirname "$0")/../share/ryeos" ]] || {
    echo "no installed package beside this binary" >&2
    exit 2
}
[[ "$(cd "$(dirname "$0")/../share/ryeos" && pwd -P)" == "$(cd "$source_dir" && pwd -P)" ]] || {
    echo "the installed package is not the --source tree" >&2
    exit 2
}
[[ "$substrate_digest" == "sha256:$(printf '0%.0s' {1..64})" ]]
[[ "$substrate_protocol" == 1 ]]
# The real gate refuses an app root outside the verification root's storage.
[[ "$app_root" == "${FAKE_RYEOS_VERIFY_ROOT:?}"/*/* ]]
# A first init that does not confirm its plan is refused before it writes.
if (( confirm_plan == 0 )); then
    printf 'unconfirmed\n' >> "${FAKE_RYEOS_CALLS:?}"
    echo "${FAKE_RYEOS_UNCONFIRMED_TEXT:-init_plan_unconfirmed: a first initialization shows its plan and waits for a confirmation}" >&2
    exit 2
fi
# The init item names the profile when the command does not; with no host
# service the profile's class is hosted.
if [[ -z "$node_profile" && -f "$source_dir/core/.ryeos/node/commands/init.yaml" ]]; then
    node_profile="$(sed -n 's/^    profile: //p' "$source_dir/core/.ryeos/node/commands/init.yaml")"
    host_class=hosted
fi
mkdir -p "$app_root"
if [[ -z "$node_profile" ]]; then
    printf 'none\n' >> "${FAKE_RYEOS_CALLS:?}"
    exit 2
fi
printf '%s %s\n' "$node_profile" "$host_class" >> "${FAKE_RYEOS_CALLS:?}"
# One pair can be made to fail, or to be refused by the host for want of an
# enforced sandbox, to show how packaging answers each.
if [[ "$node_profile $host_class" == "${FAKE_RYEOS_FAIL_PAIR:-}" ]]; then
    echo "init failed" >&2
    exit 1
fi
if [[ "$node_profile $host_class" == "${FAKE_RYEOS_HOST_REFUSE_PAIR:-}" ]]; then
    echo "${FAKE_RYEOS_HOST_REFUSE_CODE:-enforced_lane_admission_refused}: no process scopes" >&2
    exit 1
fi
if [[ -n "$node_profile" ]]; then
    profile="$source_dir/.ryeos/node/init/profiles/$node_profile.yaml"
    [[ -f "$profile" ]]
    expected_bundles="$(
        awk '/^exact_bundles:$/ { in_list = 1; next } in_list && /^  - / { sub(/^  - /, ""); print; next } in_list { exit }' "$profile" \
            | sort
    )"
    actual_bundles="$(
        find "$source_dir" -mindepth 1 -maxdepth 1 -type d -exec test -d '{}/.ryeos' \; -printf '%f\n' \
            | sort
    )"
    # Init ignores bundles outside the profile, so the profile's members must
    # all be present but extras are allowed.
    [[ -n "$expected_bundles" ]]
    [[ -z "$(comm -23 <(printf '%s\n' "$expected_bundles") <(printf '%s\n' "$actual_bundles"))" ]]
    mkdir -p "$app_root/.ryeos/node/policies"
    # Real init writes the signed operator-sections record in every
    # generation it publishes.
    printf 'sections: []\n' > "$app_root/.ryeos/node/policies/_operator-sections.yaml"
    while IFS= read -r policy_name; do
        printf 'schema: 1\n' > "$app_root/.ryeos/node/policies/$policy_name.yaml"
    done < <(
        sed -n '/^policies:/,$p' "$profile" \
            | sed -nE 's/^  ([A-Za-z0-9_-]+):$/\1/p'
    )
fi
EOF
chmod +x "$fake_ryeos"

verify_root="$tmp/verify-root"
mkdir "$verify_root"
export FAKE_RYEOS_VERIFY_ROOT="$verify_root"

for run in one two; do
    mkdir -p "$tmp/$run"
    FAKE_RYEOS_CALLS="$tmp/$run/init-calls" \
      "$root/scripts/release/package-bundle-artifact.sh" \
        --version 1.2.3 \
        --source "$source_dir" \
        --output "$tmp/$run/ryeos-bundles-1.2.3-x86_64.tar.gz" \
        --source-date-epoch 1700000000 \
        --verify-root "$verify_root" \
        --ryeos-bin "$fake_ryeos" >/dev/null
    # Every verification app root was removed from the verification root.
    [[ -z "$(find "$verify_root" -mindepth 1 -print -quit)" ]]
    # The unconfirmed-plan refusal, the init item's profile, then every shipped profile under each host
    # class it declares.
    {
        printf 'unconfirmed\n'
        # The init item's profile, taken with no --node-profile.
        printf 'standard hosted\n'
        # In profile file-name order, as the loop reads them.
        ryeos_node_init_profile_file_names | LC_ALL=C sort | sed 's/\.yaml$//' \
            | while IFS= read -r name; do
            printf '%s hosted\n%s local_unconfined\n' "$name" "$name"
        done
    } > "$tmp/$run/expected-init-calls"
    cmp "$tmp/$run/expected-init-calls" "$tmp/$run/init-calls"
    (cd "$tmp/$run" && sha256sum -c ryeos-bundles-1.2.3-x86_64.tar.gz.sha256)
    "$root/scripts/release/verify-bundle-artifact.sh" \
        --version 1.2.3 \
        --archive "$tmp/$run/ryeos-bundles-1.2.3-x86_64.tar.gz" \
        --checksum "$tmp/$run/ryeos-bundles-1.2.3-x86_64.tar.gz.sha256" >/dev/null
done

cmp "$tmp/one/ryeos-bundles-1.2.3-x86_64.tar.gz" \
    "$tmp/two/ryeos-bundles-1.2.3-x86_64.tar.gz"
tar -tzf "$tmp/one/ryeos-bundles-1.2.3-x86_64.tar.gz" \
    | grep -x 'ryeos-bundles-1.2.3-x86_64/core/.ryeos/manifest.yaml' >/dev/null
tar -tzf "$tmp/one/ryeos-bundles-1.2.3-x86_64.tar.gz" \
    | grep -x 'ryeos-bundles-1.2.3-x86_64/.ryeos/node/init/profiles/hosted-workflow.yaml' >/dev/null
# The controller distribution's bundle outside `standard` is archived too.
tar -tzf "$tmp/one/ryeos-bundles-1.2.3-x86_64.tar.gz" \
    | grep -x 'ryeos-bundles-1.2.3-x86_64/render-sandbox/.ryeos/manifest.yaml' >/dev/null

mkdir "$tmp/malformed"
malformed_checksum="$tmp/malformed/ryeos-bundles-1.2.3-x86_64.tar.gz.sha256"
cp "$tmp/one/ryeos-bundles-1.2.3-x86_64.tar.gz.sha256" "$malformed_checksum"
printf '%s\n' 'unexpected trailing checksum entry' >> "$malformed_checksum"
if "$root/scripts/release/verify-bundle-artifact.sh" \
    --version 1.2.3 \
    --archive "$tmp/one/ryeos-bundles-1.2.3-x86_64.tar.gz" \
    --checksum "$malformed_checksum" >/dev/null 2>&1; then
    echo "expected a non-canonical checksum file to be rejected" >&2
    exit 1
fi

retry_missing_profile="$tmp/retry-missing-profile"
mkdir -p "$retry_missing_profile/tree"
tar -xzf "$tmp/one/ryeos-bundles-1.2.3-x86_64.tar.gz" -C "$retry_missing_profile/tree"
rm "$retry_missing_profile/tree/ryeos-bundles-1.2.3-x86_64/.ryeos/node/init/profiles/hosted-workflow.yaml"
missing_profile_archive="$retry_missing_profile/ryeos-bundles-1.2.3-x86_64.tar.gz"
tar -C "$retry_missing_profile/tree" -czf "$missing_profile_archive" ryeos-bundles-1.2.3-x86_64
(
    cd "$retry_missing_profile"
    sha256sum "$(basename "$missing_profile_archive")" > "$(basename "$missing_profile_archive").sha256"
)
if "$root/scripts/release/verify-bundle-artifact.sh" \
    --version 1.2.3 \
    --archive "$missing_profile_archive" \
    --checksum "$missing_profile_archive.sha256" >/dev/null 2>&1; then
    echo "expected retry verification to reject a missing node init profile" >&2
    exit 1
fi

retry_extra_profile="$tmp/retry-extra-profile"
mkdir -p \
    "$retry_extra_profile/tree/ryeos-bundles-1.2.3-x86_64/.ryeos/node/init/profiles/unexpected"
tar -xzf "$tmp/one/ryeos-bundles-1.2.3-x86_64.tar.gz" \
    -C "$retry_extra_profile/tree"
extra_profile_archive="$retry_extra_profile/ryeos-bundles-1.2.3-x86_64.tar.gz"
tar -C "$retry_extra_profile/tree" -czf "$extra_profile_archive" \
    ryeos-bundles-1.2.3-x86_64
(
    cd "$retry_extra_profile"
    sha256sum "$(basename "$extra_profile_archive")" > "$(basename "$extra_profile_archive").sha256"
)
if "$root/scripts/release/verify-bundle-artifact.sh" \
    --version 1.2.3 \
    --archive "$extra_profile_archive" \
    --checksum "$extra_profile_archive.sha256" >/dev/null 2>&1; then
    echo "expected retry verification to reject an extra node init-profile entry" >&2
    exit 1
fi

# One profile that fails to initialise under one host class stops the release:
# no archive is written.
if FAKE_RYEOS_CALLS="$tmp/failing-pair-calls" FAKE_RYEOS_FAIL_PAIR="core hosted" \
    "$root/scripts/release/package-bundle-artifact.sh" \
    --version 1.2.3 \
    --source "$source_dir" \
    --output "$tmp/failing-pair/ryeos-bundles-1.2.3-x86_64.tar.gz" \
    --source-date-epoch 1700000000 \
    --verify-root "$verify_root" \
    --ryeos-bin "$fake_ryeos" >/dev/null 2>&1; then
    echo "expected packaging to stop when one profile fails to initialise" >&2
    exit 1
fi
[[ ! -e "$tmp/failing-pair/ryeos-bundles-1.2.3-x86_64.tar.gz" ]]

# An init refused for any reason but its unconfirmed plan proves nothing about
# the plan, so the release stops (a bare binary that finds no package is one).
if FAKE_RYEOS_CALLS="$tmp/wrong-refusal-calls" \
    FAKE_RYEOS_UNCONFIRMED_TEXT="unknown command: init" \
    "$root/scripts/release/package-bundle-artifact.sh" \
    --version 1.2.3 \
    --source "$source_dir" \
    --output "$tmp/wrong-refusal/ryeos-bundles-1.2.3-x86_64.tar.gz" \
    --source-date-epoch 1700000000 \
    --verify-root "$verify_root" \
    --ryeos-bin "$fake_ryeos" >/dev/null 2>&1; then
    echo "expected packaging to stop when the unconfirmed init is refused for another reason" >&2
    exit 1
fi
[[ ! -e "$tmp/wrong-refusal/ryeos-bundles-1.2.3-x86_64.tar.gz" ]]

# A host that cannot provide the enforced sandbox for one pair is reported and
# the release goes on, whichever code it answers: the admission refusal, or the
# host check that init makes first.
for refuse_code in enforced_lane_admission_refused init_host_check_refused; do
    rm -rf "$tmp/host-refused"
    FAKE_RYEOS_CALLS="$tmp/host-refused-calls" FAKE_RYEOS_HOST_REFUSE_PAIR="core hosted" \
        FAKE_RYEOS_HOST_REFUSE_CODE="$refuse_code" \
        "$root/scripts/release/package-bundle-artifact.sh" \
        --version 1.2.3 \
        --source "$source_dir" \
        --output "$tmp/host-refused/ryeos-bundles-1.2.3-x86_64.tar.gz" \
        --source-date-epoch 1700000000 \
        --verify-root "$verify_root" \
        --ryeos-bin "$fake_ryeos" 2>"$tmp/host-refused.log" >/dev/null
    [[ -e "$tmp/host-refused/ryeos-bundles-1.2.3-x86_64.tar.gz" ]]
    grep -q 'host core/hosted: this host cannot provide the enforced sandbox' "$tmp/host-refused.log"
done

# A host that must provide the sandbox (CI's prepared runner) fails on a host
# refusal, where a release host only reports it.
mini_source="$tmp/mini-source"
mkdir -p "$mini_source/.ryeos/node/init/profiles"
printf '%s\n' 'policies:' '  isolation:' '    policy:' '      host_classes:' \
    '        hosted: {}' > "$mini_source/.ryeos/node/init/profiles/only.yaml"
refusing_ryeos="$tmp/refusing-ryeos"
printf '#!/usr/bin/env bash\necho "${FAKE_RYEOS_HOST_REFUSE_CODE}: no process scopes" >&2\nexit 1\n' > "$refusing_ryeos"
chmod +x "$refusing_ryeos"
for refuse_code in enforced_lane_admission_refused init_host_check_refused; do
    export FAKE_RYEOS_HOST_REFUSE_CODE="$refuse_code"
    allow_out="$(ryeos_init_every_profile "$refusing_ryeos" "$mini_source" "$tmp" sha256:00 "" skip allow 2>&1 || true)"
    fail_out="$(ryeos_init_every_profile "$refusing_ryeos" "$mini_source" "$tmp" sha256:00 "" skip fail 2>&1 || true)"
    unset FAKE_RYEOS_HOST_REFUSE_CODE
    grep -q 'sandbox refused by host 1; skipped 0; failed 0' <<<"$allow_out"
    grep -q 'no profile was initialised' <<<"$allow_out"
    grep -q 'a prepared host must provide it' <<<"$fail_out"
done

source_node_init_profile="$source_dir/.ryeos/node/init/profiles/hosted-workflow.yaml"
mv "$source_node_init_profile" "$tmp/hosted-workflow.yaml"
if FAKE_RYEOS_CALLS="$tmp/missing-source-profile-calls" \
    "$root/scripts/release/package-bundle-artifact.sh" \
    --version 1.2.3 \
    --source "$source_dir" \
    --output "$tmp/missing-source-profile/ryeos-bundles-1.2.3-x86_64.tar.gz" \
    --source-date-epoch 1700000000 \
    --verify-root "$verify_root" \
    --ryeos-bin "$fake_ryeos" >/dev/null 2>&1; then
    echo "expected packaging to reject a missing node init profile" >&2
    exit 1
fi
mv "$tmp/hosted-workflow.yaml" "$source_node_init_profile"

source_contract_profile="$source_dir/.ryeos/node/init/profiles/standard.yaml"
cp "$source_contract_profile" "$tmp/standard.yaml"
sed -i '/^exact_bundles:$/a\  - unexpected' "$source_contract_profile"
if FAKE_RYEOS_CALLS="$tmp/mismatched-source-profile-calls" \
    "$root/scripts/release/package-bundle-artifact.sh" \
    --version 1.2.3 \
    --source "$source_dir" \
    --output "$tmp/mismatched-source-profile/ryeos-bundles-1.2.3-x86_64.tar.gz" \
    --source-date-epoch 1700000000 \
    --verify-root "$verify_root" \
    --ryeos-bin "$fake_ryeos" >/dev/null 2>&1; then
    echo "expected packaging to reject a mismatched node init profile" >&2
    exit 1
fi
mv "$tmp/standard.yaml" "$source_contract_profile"

mkdir "$source_dir/.ryeos/node/init/legacy-seed"
if FAKE_RYEOS_CALLS="$tmp/legacy-init-input-calls" \
    "$root/scripts/release/package-bundle-artifact.sh" \
    --version 1.2.3 \
    --source "$source_dir" \
    --output "$tmp/legacy-init-input/ryeos-bundles-1.2.3-x86_64.tar.gz" \
    --source-date-epoch 1700000000 \
    --verify-root "$verify_root" \
    --ryeos-bin "$fake_ryeos" >/dev/null 2>&1; then
    echo "expected packaging to reject a parallel legacy init input" >&2
    exit 1
fi
rmdir "$source_dir/.ryeos/node/init/legacy-seed"

retry_fixture="$tmp/retry-private-key"
mkdir -p "$retry_fixture/tree"
tar -xzf "$tmp/one/ryeos-bundles-1.2.3-x86_64.tar.gz" -C "$retry_fixture/tree"
printf '%s\n' '-----BEGIN PRIVATE KEY-----' > \
    "$retry_fixture/tree/ryeos-bundles-1.2.3-x86_64/core/leaked-material.txt"
retry_archive="$retry_fixture/ryeos-bundles-1.2.3-x86_64.tar.gz"
tar -C "$retry_fixture/tree" -czf "$retry_archive" ryeos-bundles-1.2.3-x86_64
(
    cd "$retry_fixture"
    sha256sum "$(basename "$retry_archive")" > "$(basename "$retry_archive").sha256"
)
if "$root/scripts/release/verify-bundle-artifact.sh" \
    --version 1.2.3 \
    --archive "$retry_archive" \
    --checksum "$retry_archive.sha256" >/dev/null 2>&1; then
    echo "expected retry verification to reject private key material" >&2
    exit 1
fi

printf '%s\n' '-----BEGIN PRIVATE KEY-----' > "$source_dir/core/leaked.pem"
if FAKE_RYEOS_CALLS="$tmp/private-key-init-calls" \
    "$root/scripts/release/package-bundle-artifact.sh" \
    --version 1.2.3 \
    --source "$source_dir" \
    --output "$tmp/private-key/ryeos-bundles-1.2.3-x86_64.tar.gz" \
    --source-date-epoch 1700000000 \
    --verify-root "$verify_root" \
    --ryeos-bin "$fake_ryeos" >/dev/null 2>&1; then
    echo "expected private key material to be rejected" >&2
    exit 1
fi
rm "$source_dir/core/leaked.pem"

ln "$source_dir/core/.ryeos/manifest.yaml" "$source_dir/core/.ryeos/manifest.hardlink.yaml"
if FAKE_RYEOS_CALLS="$tmp/hard-link-init-calls" \
    "$root/scripts/release/package-bundle-artifact.sh" \
    --version 1.2.3 \
    --source "$source_dir" \
    --output "$tmp/hard-link/ryeos-bundles-1.2.3-x86_64.tar.gz" \
    --source-date-epoch 1700000000 \
    --verify-root "$verify_root" \
    --ryeos-bin "$fake_ryeos" >/dev/null 2>&1; then
    echo "expected multiply-linked files to be rejected" >&2
    exit 1
fi
rm "$source_dir/core/.ryeos/manifest.hardlink.yaml"

sed -i "s/$official_fp/ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff/" \
    "$source_dir/core/PUBLISHER_TRUST.toml"
if FAKE_RYEOS_CALLS="$tmp/rejected-init-calls" \
    "$root/scripts/release/package-bundle-artifact.sh" \
    --version 1.2.3 \
    --source "$source_dir" \
    --output "$tmp/rejected/ryeos-bundles-1.2.3-x86_64.tar.gz" \
    --source-date-epoch 1700000000 \
    --verify-root "$verify_root" \
    --ryeos-bin "$fake_ryeos" >/dev/null 2>&1; then
    echo "expected non-official publisher metadata to be rejected" >&2
    exit 1
fi

# A verification root that does not exist is refused, never defaulted.
if FAKE_RYEOS_CALLS="$tmp/missing-verify-root-calls" \
    "$root/scripts/release/package-bundle-artifact.sh" \
    --version 1.2.3 \
    --source "$source_dir" \
    --output "$tmp/missing-verify-root/ryeos-bundles-1.2.3-x86_64.tar.gz" \
    --source-date-epoch 1700000000 \
    --verify-root "$tmp/absent-verify-root" \
    --ryeos-bin "$fake_ryeos" >/dev/null 2>&1; then
    echo "expected a missing verification root to be rejected" >&2
    exit 1
fi

# ---- Rehearsal (--rehearsal): the development publisher and only it. ----
dev_trust="$root/.dev-keys/PUBLISHER_DEV_TRUST.toml"
dev_fp="$(sed -n 's/^fingerprint = "\(.*\)"$/\1/p' "$dev_trust")"
dev_owner="$(sed -n 's/^owner = "\(.*\)"$/\1/p' "$dev_trust")"
[[ -n "$dev_fp" && -n "$dev_owner" ]]
dev_source="$tmp/dev-source"
cp -a "$source_dir" "$dev_source"
while IFS= read -r trust_doc; do
    cat > "$trust_doc" <<DEV
public_key = "ed25519:test-fixture"
fingerprint = "$dev_fp"
owner = "$dev_owner"
DEV
done < <(find "$dev_source" -name PUBLISHER_TRUST.toml)

rehearse() {
    local name="$1" source="$2"
    shift 2
    FAKE_RYEOS_CALLS="$tmp/$name-calls" FAKE_RYEOS_EXPECT_TRUST="$dev_trust" \
      "$root/scripts/release/package-bundle-artifact.sh" \
        --version 1.2.3 \
        --source "$source" \
        --output "$tmp/$name/ryeos-bundles-1.2.3-x86_64.rehearsal.tar.gz" \
        --source-date-epoch 1700000000 \
        --verify-root "$verify_root" \
        --ryeos-bin "$fake_ryeos" \
        --rehearsal "$@"
}

# A rehearsal of a development-signed tree packages under the rehearsal name,
# trusts the development document for its inits, and its verifier accepts it.
rehearse rehearsal-ok "$dev_source" >/dev/null
rehearsal_archive="$tmp/rehearsal-ok/ryeos-bundles-1.2.3-x86_64.rehearsal.tar.gz"
"$root/scripts/release/verify-bundle-artifact.sh" --rehearsal --version 1.2.3 \
    --archive "$rehearsal_archive" --checksum "$rehearsal_archive.sha256" >/dev/null

# A rehearsal refuses the official publisher.
if rehearse rehearsal-official "$source_dir" >/dev/null 2>&1; then
    echo "expected a rehearsal to refuse the official publisher" >&2
    exit 1
fi
[[ ! -e "$tmp/rehearsal-official/ryeos-bundles-1.2.3-x86_64.rehearsal.tar.gz" ]]

# A rehearsal refuses to run where an official key variable is set.
if RYEOS_PUBLISHER_KEY=placeholder rehearse rehearsal-keyed "$dev_source" >/dev/null 2>"$tmp/rehearsal-keyed.log"; then
    echo "expected a rehearsal to refuse an official key in its environment" >&2
    exit 1
fi
grep -q 'rehearsal_with_official_key' "$tmp/rehearsal-keyed.log"

# The normal path refuses a development-signed tree.
if FAKE_RYEOS_CALLS="$tmp/official-dev-calls" \
    "$root/scripts/release/package-bundle-artifact.sh" \
    --version 1.2.3 \
    --source "$dev_source" \
    --output "$tmp/official-dev/ryeos-bundles-1.2.3-x86_64.tar.gz" \
    --source-date-epoch 1700000000 \
    --verify-root "$verify_root" \
    --ryeos-bin "$fake_ryeos" >/dev/null 2>&1; then
    echo "expected the official path to refuse a development-signed tree" >&2
    exit 1
fi

# The official verifier refuses a development-signed archive under the
# official name, and the rehearsal verifier refuses an official one under the
# rehearsal name.
mkdir "$tmp/renamed"
cp "$rehearsal_archive" "$tmp/renamed/ryeos-bundles-1.2.3-x86_64.tar.gz"
(cd "$tmp/renamed" && sha256sum ryeos-bundles-1.2.3-x86_64.tar.gz > ryeos-bundles-1.2.3-x86_64.tar.gz.sha256)
if "$root/scripts/release/verify-bundle-artifact.sh" --version 1.2.3 \
    --archive "$tmp/renamed/ryeos-bundles-1.2.3-x86_64.tar.gz" \
    --checksum "$tmp/renamed/ryeos-bundles-1.2.3-x86_64.tar.gz.sha256" >/dev/null 2>&1; then
    echo "expected the official verifier to refuse a development-signed archive" >&2
    exit 1
fi
cp "$tmp/one/ryeos-bundles-1.2.3-x86_64.tar.gz" "$tmp/renamed/ryeos-bundles-1.2.3-x86_64.rehearsal.tar.gz"
(cd "$tmp/renamed" && sha256sum ryeos-bundles-1.2.3-x86_64.rehearsal.tar.gz > ryeos-bundles-1.2.3-x86_64.rehearsal.tar.gz.sha256)
if "$root/scripts/release/verify-bundle-artifact.sh" --rehearsal --version 1.2.3 \
    --archive "$tmp/renamed/ryeos-bundles-1.2.3-x86_64.rehearsal.tar.gz" \
    --checksum "$tmp/renamed/ryeos-bundles-1.2.3-x86_64.rehearsal.tar.gz.sha256" >/dev/null 2>&1; then
    echo "expected the rehearsal verifier to refuse an official archive" >&2
    exit 1
fi

# The `publish` job of the release workflow never names a rehearsal: a
# rehearsal archive carries the development publisher, so the job that
# publishes official archives must not package, verify or stage one.
publish_job_text() {
    awk '
        /^  [A-Za-z0-9_-]+:[[:space:]]*$/ { in_publish = ($1 == "publish:") }
        in_publish { print }
    ' "$1"
}
publish_job_names_rehearsal() {
    publish_job_text "$1" | grep -qiE -- '--rehearsal|rehearsal-bundle-artifact|\.rehearsal\.'
}

publish_workflow="$root/.github/workflows/publish-ryeosd.yml"
if [ -z "$(publish_job_text "$publish_workflow")" ]; then
    echo "expected the release workflow to have a publish job" >&2
    exit 1
fi
if publish_job_names_rehearsal "$publish_workflow"; then
    echo "the publish job must never name --rehearsal or a rehearsal target" >&2
    exit 1
fi
# The check fails on a publish job that does name one, and ignores a rehearsal
# named only by another job.
cat > "$tmp/workflow-rehearsal-in-publish.yml" <<'WORKFLOW'
jobs:
  publish:
    steps:
      - run: scripts/release/package-bundle-artifact.sh --rehearsal --version 1
  rehearse:
    steps:
      - run: echo done
WORKFLOW
publish_job_names_rehearsal "$tmp/workflow-rehearsal-in-publish.yml"
cat > "$tmp/workflow-rehearsal-elsewhere.yml" <<'WORKFLOW'
jobs:
  publish:
    steps:
      - run: echo official
  rehearse:
    steps:
      - run: scripts/release/package-bundle-artifact.sh --rehearsal --version 1
WORKFLOW
if publish_job_names_rehearsal "$tmp/workflow-rehearsal-elsewhere.yml"; then
    echo "a rehearsal named by another job must not trip the publish-job check" >&2
    exit 1
fi
