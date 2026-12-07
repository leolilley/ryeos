#!/usr/bin/env bash

# Hermetic regression cases for prepare-aur.sh. Uses a fake git verifier and a
# local archive fixture; it performs no network access or package build.

set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin"
fingerprint="0123456789ABCDEF0123456789ABCDEF01234567"

cat > "$tmp/bin/git" <<EOF
#!/usr/bin/env bash
case "\$*" in
  *"cat-file -t refs/tags/v1.2.3") echo tag ;;
  *"rev-parse v1.2.3^{}"|*"rev-parse HEAD") echo aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa ;;
  *"verify-tag --raw v1.2.3") echo '[GNUPG:] VALIDSIG $fingerprint 2026-01-01 0 4 0 1 10 00 0123456789ABCDEF' >&2 ;;
  *) exit 1 ;;
esac
EOF
chmod +x "$tmp/bin/git"
printf 'release archive fixture\n' > "$tmp/v1.2.3.tar.gz"
expected="$(sha256sum "$tmp/v1.2.3.tar.gz" | awk '{print $1}')"

official_fp="$("$root/scripts/release/official-publisher-fingerprint.sh")"
bundle_root="$tmp/ryeos-bundles-1.2.3-x86_64"
mkdir -p "$bundle_root/.ryeos"
cat > "$bundle_root/.ryeos/PUBLISHER_TRUST.toml" <<EOF
public_key = "ed25519:test-fixture"
fingerprint = "$official_fp"
owner = "ryeos-official"
EOF
# shellcheck source=scripts/pkg/bundle-sets.sh
source "$root/scripts/pkg/bundle-sets.sh"
while IFS= read -r bundle; do
    mkdir -p "$bundle_root/$bundle/.ryeos"
    cp "$bundle_root/.ryeos/PUBLISHER_TRUST.toml" \
        "$bundle_root/$bundle/PUBLISHER_TRUST.toml"
done < <(ryeos_bundle_set_names standard)
mkdir -p "$bundle_root/.ryeos/node/init/profiles"
while IFS= read -r node_init_profile; do
    {
        printf 'schema: 1\nexact_bundles:\n'
        ryeos_bundle_set_names "$(ryeos_node_init_profile_bundle_set "$node_init_profile")" \
            | sort | sed 's/^/  - /'
        # AUR preparation validates archive structure; the official package
        # authoring step separately qualifies typed bodies with real RyeOS.
        printf '%s\n' 'policies:' '  fixture_policy:' '    schema: 1'
    } > "$bundle_root/.ryeos/node/init/profiles/$node_init_profile.yaml"
done < <(ryeos_node_init_profile_names)
tar -C "$tmp" -czf "$tmp/ryeos-bundles-1.2.3-x86_64.tar.gz" \
    ryeos-bundles-1.2.3-x86_64
expected_bundle="$(sha256sum "$tmp/ryeos-bundles-1.2.3-x86_64.tar.gz" | awk '{print $1}')"

# A rehearsal manifest signed by a key made here (never a stored key). MF is
# set to the prepare-aur flags naming it; DIGEST_OVERRIDE swaps the bundle's
# recorded digest to make a tampered release.
openssl genpkey -algorithm ed25519 -out "$tmp/rehearsal-key.pem" 2>/dev/null
openssl pkey -in "$tmp/rehearsal-key.pem" -pubout -out "$tmp/rehearsal-pub.pem"
openssl genpkey -algorithm ed25519 -out "$tmp/other-key.pem" 2>/dev/null
rehearsal_fp="$(openssl pkey -in "$tmp/rehearsal-key.pem" -pubout -outform DER | tail -c 32 | sha256sum | awk '{print $1}')"
manifest_seq=0
make_manifest() { # ARCHIVE BUNDLE [SIGNING_KEY] [MANIFEST_NAME]
    local archive="$1" bundle="$2" key="${3:-$tmp/rehearsal-key.pem}" name="${4:-ryeos-release-rehearsal-1.2.3.manifest.json}" dir
    manifest_seq=$((manifest_seq + 1))
    dir="$tmp/manifest-$manifest_seq"
    mkdir -p "$dir"
    python3 -I - "$dir/$name" "$rehearsal_fp" "$archive" "$bundle" "${DIGEST_OVERRIDE:-}" <<'PY'
import hashlib, json, os, sys
out, fp, archive, bundle, override = sys.argv[1:6]
def entry(path, digest=None):
    data = open(path, "rb").read()
    return {"name": os.path.basename(path), "bytes": len(data),
            "sha256": "sha256:" + (digest or hashlib.sha256(data).hexdigest())}
json.dump({"schema": "ryeos-release-manifest/1", "version": "1.2.3", "tag": "v1.2.3",
           "source_sha": "a" * 40, "source_date_epoch": 1764000000, "build_run": "test",
           "publisher_fp": fp,
           "archives": [entry(archive), entry(bundle, override or None)]},
          open(out, "w"), indent=1)
PY
    { printf 'ryeos-release-manifest/1\n'; cat "$dir/$name"; } > "$dir/message"
    openssl pkeyutl -sign -inkey "$key" -rawin -in "$dir/message" -out "$dir/sig.bin"
    printf 'ed25519:%s\n' "$(base64 -w0 "$dir/sig.bin")" > "$dir/$name.sig"
    MF=(--manifest "$dir/$name" --manifest-sig "$dir/$name.sig" --trust-pubkey "$tmp/rehearsal-pub.pem")
}

make_manifest "$tmp/v1.2.3.tar.gz" "$tmp/ryeos-bundles-1.2.3-x86_64.tar.gz"
PATH="$tmp/bin:$PATH" "$root/scripts/release/prepare-aur.sh" \
    --tag v1.2.3 \
    --archive "$tmp/v1.2.3.tar.gz" \
    --bundle-archive "$tmp/ryeos-bundles-1.2.3-x86_64.tar.gz" \
    --output "$tmp/out" \
    --signer-fingerprint "$fingerprint" \
    "${MF[@]}"

for package in ryeos ryeos-mcp; do
    grep -qx 'pkgver=1.2.3' "$tmp/out/$package/PKGBUILD"
    grep -Fq "'$expected'" "$tmp/out/$package/PKGBUILD"
    ! grep -Eq 'SKIP|RELEASE_(VERSION|ARCHIVE_SHA256|BUNDLE_ARCHIVE_SHA256)' "$tmp/out/$package/PKGBUILD"
done
grep -Fq 'ryeos-bundles-$pkgver-x86_64.tar.gz::https://github.com/leolilley/ryeos/releases/download/v${pkgver}/ryeos-bundles-${pkgver}-x86_64.tar.gz' \
    "$tmp/out/ryeos/PKGBUILD"
grep -Fq "'$expected_bundle'" "$tmp/out/ryeos/PKGBUILD"
! grep -Fq "$expected_bundle" "$tmp/out/ryeos-mcp/PKGBUILD"
grep -Fq 'ryeos init --node-profile standard --host-class local' "$tmp/out/ryeos/ryeos.install"

mv "$bundle_root/.ryeos/node/init/profiles/hosted-workflow.yaml" \
    "$tmp/hosted-workflow.yaml"
tar -C "$tmp" -czf "$tmp/missing-init-profile.tar.gz" \
    ryeos-bundles-1.2.3-x86_64
missing_profile_sha="$(sha256sum "$tmp/missing-init-profile.tar.gz" | awk '{print $1}')"
make_manifest "$tmp/v1.2.3.tar.gz" "$tmp/missing-init-profile.tar.gz"
if PATH="$tmp/bin:$PATH" "$root/scripts/release/prepare-aur.sh" \
    --tag v1.2.3 \
    --archive "$tmp/v1.2.3.tar.gz" \
    --bundle-archive "$tmp/missing-init-profile.tar.gz" \
    --output "$tmp/missing-profile-output" \
    --signer-fingerprint "$fingerprint" \
    "${MF[@]}" >/dev/null 2>&1; then
    echo "expected AUR preparation to reject a missing node init profile" >&2
    exit 1
fi
mv "$tmp/hosted-workflow.yaml" \
    "$bundle_root/.ryeos/node/init/profiles/hosted-workflow.yaml"

profile_contract_fixture="$tmp/mismatched-profile"
mkdir -p "$profile_contract_fixture"
cp "$bundle_root/.ryeos/node/init/profiles/standard.yaml" \
    "$profile_contract_fixture/standard.yaml"
sed -i '/^exact_bundles:$/a\  - unexpected' \
    "$bundle_root/.ryeos/node/init/profiles/standard.yaml"
profile_contract_archive="$profile_contract_fixture/ryeos-bundles-1.2.3-x86_64.tar.gz"
tar -C "$tmp" -czf "$profile_contract_archive" \
    ryeos-bundles-1.2.3-x86_64
profile_contract_sha="$(sha256sum "$profile_contract_archive" | awk '{print $1}')"
make_manifest "$tmp/v1.2.3.tar.gz" "$profile_contract_archive"
if PATH="$tmp/bin:$PATH" "$root/scripts/release/prepare-aur.sh" \
    --tag v1.2.3 \
    --archive "$tmp/v1.2.3.tar.gz" \
    --bundle-archive "$profile_contract_archive" \
    --output "$tmp/mismatched-profile-output" \
    --signer-fingerprint "$fingerprint" \
    "${MF[@]}" >/dev/null 2>&1; then
    echo "expected AUR preparation to reject a mismatched node init profile" >&2
    exit 1
fi
mv "$profile_contract_fixture/standard.yaml" \
    "$bundle_root/.ryeos/node/init/profiles/standard.yaml"

mkdir "$bundle_root/.ryeos/node/init/legacy-seed"
legacy_init_archive="$tmp/legacy-init-input.tar.gz"
tar -C "$tmp" -czf "$legacy_init_archive" ryeos-bundles-1.2.3-x86_64
legacy_init_sha="$(sha256sum "$legacy_init_archive" | awk '{print $1}')"
make_manifest "$tmp/v1.2.3.tar.gz" "$legacy_init_archive"
if PATH="$tmp/bin:$PATH" "$root/scripts/release/prepare-aur.sh" \
    --tag v1.2.3 \
    --archive "$tmp/v1.2.3.tar.gz" \
    --bundle-archive "$legacy_init_archive" \
    --output "$tmp/legacy-init-output" \
    --signer-fingerprint "$fingerprint" \
    "${MF[@]}" >/dev/null 2>&1; then
    echo "expected AUR preparation to reject a parallel legacy init input" >&2
    exit 1
fi
rmdir "$bundle_root/.ryeos/node/init/legacy-seed"

make_manifest "$tmp/v1.2.3.tar.gz" "$tmp/ryeos-bundles-1.2.3-x86_64.tar.gz"
if PATH="$tmp/bin:$PATH" "$root/scripts/release/prepare-aur.sh" \
    --tag v1.2.3 \
    --archive "$tmp/v1.2.3.tar.gz" \
    --bundle-archive "$tmp/ryeos-bundles-1.2.3-x86_64.tar.gz" \
    --output "$tmp/bad" \
    --signer-fingerprint FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF \
    "${MF[@]}" >/dev/null 2>&1; then
    echo "expected signer mismatch to fail" >&2
    exit 1
fi

DIGEST_OVERRIDE=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff make_manifest "$tmp/v1.2.3.tar.gz" "$tmp/ryeos-bundles-1.2.3-x86_64.tar.gz"
if PATH="$tmp/bin:$PATH" "$root/scripts/release/prepare-aur.sh" \
    --tag v1.2.3 \
    --archive "$tmp/v1.2.3.tar.gz" \
    --bundle-archive "$tmp/ryeos-bundles-1.2.3-x86_64.tar.gz" \
    --output "$tmp/bad-bundle" \
    --signer-fingerprint "$fingerprint" \
    "${MF[@]}" >/dev/null 2>&1; then
    echo "expected bundle checksum mismatch to fail" >&2
    exit 1
fi

# The manifest is the only source of the archives' sums.
refuses() { # DESCRIPTION, then the prepare-aur arguments after the common ones
    local description="$1"; shift
    if PATH="$tmp/bin:$PATH" "$root/scripts/release/prepare-aur.sh" \
        --tag v1.2.3 --bundle-archive "$bundle_input" --signer-fingerprint "$fingerprint" \
        --output "$tmp/refused-$manifest_seq" "$@" >/dev/null 2>&1; then
        echo "expected AUR preparation to refuse: $description" >&2
        exit 1
    fi
}
bundle_input="$tmp/ryeos-bundles-1.2.3-x86_64.tar.gz"
# A tampered source archive with the manifest of the genuine one.
make_manifest "$tmp/v1.2.3.tar.gz" "$bundle_input"
mkdir -p "$tmp/tampered"
{ cat "$tmp/v1.2.3.tar.gz"; printf 'x'; } > "$tmp/tampered/v1.2.3.tar.gz"
refuses "a tampered source archive" --archive "$tmp/tampered/v1.2.3.tar.gz" "${MF[@]}"
# A manifest re-signed under another key.
make_manifest "$tmp/v1.2.3.tar.gz" "$bundle_input" "$tmp/other-key.pem"
refuses "a manifest signed by another key" --archive "$tmp/v1.2.3.tar.gz" "${MF[@]}"
# A rehearsal manifest without its trust key is checked against the official
# key and refused.
make_manifest "$tmp/v1.2.3.tar.gz" "$bundle_input"
refuses "a rehearsal manifest verified under the official key" --archive "$tmp/v1.2.3.tar.gz" \
    --manifest "${MF[1]}" --manifest-sig "${MF[3]}"
# A real-named manifest may not name its own key.
make_manifest "$tmp/v1.2.3.tar.gz" "$bundle_input" "$tmp/rehearsal-key.pem" ryeos-release-1.2.3.manifest.json
refuses "a real manifest naming its own key" --archive "$tmp/v1.2.3.tar.gz" "${MF[@]}"
# A signature without the context prefix.
make_manifest "$tmp/v1.2.3.tar.gz" "$bundle_input"
openssl pkeyutl -sign -inkey "$tmp/rehearsal-key.pem" -rawin -in "${MF[1]}" -out "$tmp/noprefix.bin"
printf 'ed25519:%s\n' "$(base64 -w0 "$tmp/noprefix.bin")" > "$tmp/noprefix.sig"
refuses "a signature made without the context prefix" --archive "$tmp/v1.2.3.tar.gz" \
    --manifest "${MF[1]}" --manifest-sig "$tmp/noprefix.sig" --trust-pubkey "$tmp/rehearsal-pub.pem"

# The inline official key and fingerprint are the compiled ones, and the
# installer carries a byte-identical copy of the verifier block.
[[ "$(sed -n 's/^_RYEOS_OFFICIAL_PUBLISHER_FP=//p' "$root/scripts/lib/release-manifest-verify.sh")" == "$official_fp" ]] || {
    echo "the inline official publisher fingerprint differs from the compiled one" >&2
    exit 1
}
block() { sed -n '/^# >>> release-manifest-verify$/,/^# <<< release-manifest-verify$/p' "$1"; }
[[ -n "$(block "$root/scripts/lib/release-manifest-verify.sh")" ]]
cmp <(block "$root/scripts/lib/release-manifest-verify.sh") <(block "$root/deploy/install/ryeos-install.sh") || {
    echo "ryeos-install.sh's verifier block differs from scripts/lib/release-manifest-verify.sh" >&2
    exit 1
}

# The package builds and checks the node pair as the release's standard image
# does: the standard set's features from the repository's one list, one Cargo
# invocation per package, and the daemon's compiled features checked. A fake
# cargo records each invocation in a copy holding only what build() reads.
pkg_src="$tmp/pkgbuild-src/ryeos-1.2.3"
for file in scripts/pkg/bundle-sets.sh scripts/pkg/composition-features.sh scripts/pkg/bundle-features.py \
    bundles/bundle-release/.ryeos/config/bundle-release/payload-ownership.yaml bundles/.ryeos/PUBLISHER_TRUST.toml; do
    mkdir -p "$(dirname "$pkg_src/$file")"
    cp "$root/$file" "$pkg_src/$file"
done
mkdir -p "$tmp/fake-bin"
cat > "$tmp/fake-bin/cargo" <<'FAKE'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >> "$FAKE_CARGO_CALLS"
[[ "$1" == build ]] || exit 0
target="${CARGO_TARGET_DIR:-$PWD/target}/release"
mkdir -p "$target"
features=""
args=("$@")
for i in "${!args[@]}"; do
    [[ "${args[$i]}" != --features ]] || features="${args[$((i + 1))]}"
done
case " $* " in
    *" -p ryeosd "*)
        printf '#!/usr/bin/env bash\nprintf "%%s\\n" %s\n' "$(tr ',' ' ' <<<"$features")" > "$target/ryeosd"
        chmod 0755 "$target/ryeosd" ;;
esac
FAKE
chmod 0755 "$tmp/fake-bin/cargo"
(
    export PATH="$tmp/fake-bin:$PATH" FAKE_CARGO_CALLS="$tmp/cargo-calls"
    cd "$tmp/pkgbuild-src"
    # shellcheck source=deploy/aur/ryeos/PKGBUILD
    source "$root/deploy/aur/ryeos/PKGBUILD"
    # shellcheck disable=SC2034 # read by the PKGBUILD's build() and check()
    pkgver=1.2.3
    (build) >/dev/null
    (check) >/dev/null
)
cat > "$tmp/expected-cargo-calls" <<'EXPECTED'
build --release --locked --no-default-features -p ryeosd --features model-provider-setup,scheduling
build --release --locked --no-default-features -p ryeos-cli --features model-provider-setup,scheduling
build --release --locked -p lillux
test --release --locked --no-default-features -p ryeosd --features model-provider-setup,scheduling --lib --bins
test --release --locked --no-default-features -p ryeos-cli --features model-provider-setup,scheduling --lib --bins
test --release --locked -p lillux --lib --bins
EXPECTED
cmp "$tmp/expected-cargo-calls" "$tmp/cargo-calls" || {
    echo "the PKGBUILD's cargo invocations differ from the release's standard pair:" >&2
    diff "$tmp/expected-cargo-calls" "$tmp/cargo-calls" >&2 || true
    exit 1
}
