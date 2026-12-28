#!/usr/bin/env bash
# Hermetic cases for ryeos-install.sh with local archives (file:// URLs): a
# good pair installs with explicit modes; a checksum mismatch, a missing
# version and an existing bundle tree without --replace install nothing.

set -euo pipefail
export LC_ALL=C
root="$(cd "$(dirname "$0")/../.." && pwd)"
installer="$root/deploy/install/ryeos-install.sh"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

must_fail() {
    if "$@" >/dev/null 2>&1; then
        echo "expected a refusal: $*" >&2
        exit 1
    fi
}

[[ "$(uname -s)/$(uname -m)" == Linux/x86_64 ]] || { echo "skipped off Linux x86-64"; exit 0; }

# The script's floor numbers are the node's own constants.
floor="$root/crates/kernel/lillux/src/host_floor.rs"
grep -Fq "pub const KERNEL_FLOOR: &str = \"$(sed -n 's/^kernel_floor=//p' "$installer")\";" "$floor" \
    || { echo "the installer's kernel floor is not Lillux's" >&2; exit 1; }
glibc="$(sed -n 's/^glibc_floor=//p' "$installer")"
[[ "$(sed -n '/^pub const GLIBC_FLOOR/,/^};/p' "$floor" | tr -d ' \n')" == *"major:${glibc%.*},minor:${glibc#*.},"* ]] \
    || { echo "the installer's glibc floor is not Lillux's" >&2; exit 1; }

# The platform document and the README name the same floor.
for doc in "$root/bundles/ryeos-docs/.ryeos/knowledge/ryeos/core/platform-support.md" "$root/README.md"; do
    grep -Fq "Linux 6.9 or newer" "$doc" && grep -Fq "glibc $glibc" "$doc" \
        || { echo "$doc does not name the node's floor" >&2; exit 1; }
done

# Planted host facts, so the cases do not depend on this machine's kernel.
mkdir -p "$tmp/host"
cat > "$tmp/host/uname" <<'SHIM'
#!/bin/sh
case "$1" in
    -r) printf '%s\n' "${PLANTED_KERNEL:-6.11.0-1-generic}" ;;
    -s) echo Linux ;;
    -m) echo x86_64 ;;
esac
SHIM
cat > "$tmp/host/getconf" <<'SHIM'
#!/bin/sh
[ -n "${PLANTED_NO_GLIBC:-}" ] && exit 1
printf '%s\n' "${PLANTED_GLIBC:-glibc 2.34}"
SHIM
chmod 755 "$tmp/host/uname" "$tmp/host/getconf"
export PATH="$tmp/host:$PATH"

version=1.2.3
node="ryeos-node-${version}-x86_64-unknown-linux-gnu"
bundles="ryeos-bundles-${version}-x86_64"
mkdir -p "$tmp/src/$node/bin" "$tmp/src/$node/share/ryeos" "$tmp/src/$node/controller/bin" "$tmp/src/$node/controller/share/ryeos" "$tmp/src/$bundles/.ryeos/node" "$tmp/release"
printf '#!/bin/sh\necho ryeos\n' > "$tmp/src/$node/bin/ryeos"
printf '#!/bin/sh\necho ryeosd\n' > "$tmp/src/$node/bin/ryeosd"
printf 'record\n' > "$tmp/src/$node/share/ryeos/binaries.yaml"
# The release's node archive also carries the controller image's daemon and its
# record; a host installs neither.
printf '#!/bin/sh\necho controller\n' > "$tmp/src/$node/controller/bin/ryeosd"
printf 'controller record\n' > "$tmp/src/$node/controller/share/ryeos/binaries.yaml"
printf 'schema: 1\n' > "$tmp/src/$bundles/.ryeos/node/marker.yaml"
tar -czf "$tmp/release/$node.tar.gz" -C "$tmp/src" "$node"
tar -czf "$tmp/release/$bundles.tar.gz" -C "$tmp/src" "$bundles"
(cd "$tmp/release" && sha256sum "$node.tar.gz" > "$node.tar.gz.sha256" && sha256sum "$bundles.tar.gz" > "$bundles.tar.gz.sha256")

# A rehearsal manifest signed by a key made here, never a stored key.
openssl genpkey -algorithm ed25519 -out "$tmp/key.pem" 2>/dev/null
openssl pkey -in "$tmp/key.pem" -pubout -out "$tmp/pub.pem"
rehearsal_manifest() { # RELEASE_DIR: write the manifest and its signature for the archives there
    local dir="$1" name="ryeos-release-rehearsal-${version}.manifest.json"
    python3 -I - "$dir/$name" "$tmp/pub.pem" "$dir/$node.tar.gz" "$dir/$bundles.tar.gz" <<'PY'
import hashlib, json, os, subprocess, sys
out, pub, *archives = sys.argv[1:]
der = subprocess.run(["openssl", "pkey", "-pubin", "-in", pub, "-outform", "DER"], capture_output=True, check=True).stdout
def entry(path):
    data = open(path, "rb").read()
    return {"name": os.path.basename(path), "bytes": len(data), "sha256": "sha256:" + hashlib.sha256(data).hexdigest()}
json.dump({"schema": "ryeos-release-manifest/1", "version": "1.2.3", "tag": "v1.2.3", "source_sha": "a" * 40,
           "source_date_epoch": 1764000000, "build_run": "test", "publisher_fp": hashlib.sha256(der[-32:]).hexdigest(),
           "archives": [entry(a) for a in archives]}, open(out, "w"))
PY
    { printf 'ryeos-release-manifest/1\n'; cat "$dir/$name"; } > "$tmp/message"
    openssl pkeyutl -sign -inkey "$tmp/key.pem" -rawin -in "$tmp/message" -out "$tmp/sig.bin"
    printf 'ed25519:%s\n' "$(base64 -w0 "$tmp/sig.bin")" > "$dir/$name.sig"
}
rehearsal_manifest "$tmp/release"
rh=(--rehearsal --trust-pubkey "$tmp/pub.pem")
# The installer's verifier block is the library's, and the inline official key
# is the compiled one's fingerprint.
block() { sed -n '/^# >>> release-manifest-verify$/,/^# <<< release-manifest-verify$/p' "$1"; }
cmp <(block "$root/.ryeos/tools/ryeos/development/release-manifest/lib/release-manifest-verify.sh") <(block "$installer")

# A good pair.
"$installer" --version "$version" --prefix "$tmp/prefix" --base-url "file://$tmp/release" "${rh[@]}" > "$tmp/out.log"
[[ "$(stat -c %a "$tmp/prefix/bin/ryeos")" == 755 && "$(stat -c %a "$tmp/prefix/bin/ryeosd")" == 755 ]]
[[ -f "$tmp/prefix/share/ryeos/.ryeos/node/marker.yaml" ]]
[[ ! -e "$tmp/prefix/controller" && ! -e "$tmp/prefix/share/ryeos/controller" && ! -e "$tmp/prefix/bin/controller" ]]
[[ "$(cat "$tmp/prefix/bin/ryeosd")" != *controller* ]]
[[ "$(cat "$tmp/prefix/share/ryeos/binaries.yaml")" == record && "$(stat -c %a "$tmp/prefix/share/ryeos/binaries.yaml")" == 644 ]]
[[ "$(stat -c %a "$tmp/prefix/share/ryeos/.ryeos/node/marker.yaml")" == 644 ]]
grep -Fq "init --non-interactive --confirm-plan --source $tmp/prefix/share/ryeos --node-profile standard" "$tmp/out.log"
# A prefix under a temporary directory is not a root-owned tree: the closing
# message says host setup will refuse it and names the root-owned route.
grep -Fq "$tmp/prefix/bin is not a root-owned tree" "$tmp/out.log"
grep -Fq "install under a root-owned prefix" "$tmp/out.log"
if grep -Fq "node host setup --confirm" "$tmp/out.log"; then
    echo "a non-root prefix must not be offered host setup" >&2
    exit 1
fi

# An existing bundle tree is refused without --replace and replaced with it.
must_fail "$installer" --version "$version" --prefix "$tmp/prefix" --base-url "file://$tmp/release" "${rh[@]}"
# The refusal is one line: the headline, the cause, then the fix.
if "$installer" --version "$version" --prefix "$tmp/prefix" --base-url "file://$tmp/release" "${rh[@]}" 2> "$tmp/refusal.log"; then
    echo "expected a refusal for an existing bundle tree" >&2
    exit 1
fi
[[ "$(wc -l < "$tmp/refusal.log")" -eq 1 ]]
grep -Fxq "ERROR INSTALL REFUSED: $tmp/prefix/share/ryeos exists - pass --replace to replace it, or choose another --prefix" "$tmp/refusal.log"
"$installer" --version "$version" --prefix "$tmp/prefix" --base-url "file://$tmp/release" "${rh[@]}" --replace >/dev/null

# A tampered archive with a matching tampered .sha256 is refused: the sums
# come from the signed manifest, and installing nothing is the outcome.
cp -a "$tmp/release" "$tmp/bad"
printf 'tampered' >> "$tmp/bad/$bundles.tar.gz"
(cd "$tmp/bad" && sha256sum "$bundles.tar.gz" > "$bundles.tar.gz.sha256")
must_fail "$installer" --version "$version" --prefix "$tmp/prefix-bad" --base-url "file://$tmp/bad" "${rh[@]}"
[[ ! -e "$tmp/prefix-bad" ]]
# A node archive without the signed ryeosd record, listed by a valid manifest,
# installs nothing and the refusal names the missing file.
cp -a "$tmp/release" "$tmp/norecord"
mkdir "$tmp/norecord-src"
tar -xzf "$tmp/release/$node.tar.gz" -C "$tmp/norecord-src"
rm "$tmp/norecord-src/$node/share/ryeos/binaries.yaml"
tar -czf "$tmp/norecord/$node.tar.gz" -C "$tmp/norecord-src" "$node"
rehearsal_manifest "$tmp/norecord"
if "$installer" --version "$version" --prefix "$tmp/prefix-norecord" --base-url "file://$tmp/norecord" "${rh[@]}" 2> "$tmp/norecord.log"; then
    echo "expected a refusal for a node archive with no record" >&2
    exit 1
fi
grep -Fq "share/ryeos/binaries.yaml" "$tmp/norecord.log"
[[ ! -e "$tmp/prefix-norecord" ]]
# A manifest signed by another key, a rehearsal manifest read under the
# official key, and a trust key without --rehearsal install nothing.
openssl genpkey -algorithm ed25519 -out "$tmp/other.pem" 2>/dev/null
openssl pkey -in "$tmp/other.pem" -pubout -out "$tmp/other-pub.pem"
must_fail "$installer" --version "$version" --prefix "$tmp/prefix-other" --base-url "file://$tmp/release" --rehearsal --trust-pubkey "$tmp/other-pub.pem"
must_fail "$installer" --version "$version" --prefix "$tmp/prefix-other" --base-url "file://$tmp/release"
must_fail "$installer" --version "$version" --prefix "$tmp/prefix-other" --base-url "file://$tmp/release" --trust-pubkey "$tmp/pub.pem"
[[ ! -e "$tmp/prefix-other" ]]

# A version with no archives, and a malformed version, install nothing.
must_fail "$installer" --version 9.9.9 --prefix "$tmp/prefix-missing" --base-url "file://$tmp/release" "${rh[@]}"
[[ ! -e "$tmp/prefix-missing" ]]
must_fail "$installer" --version 'v1.2' --prefix "$tmp/prefix-missing" --base-url "file://$tmp/release"
# A tampered archive's refusal names the fix too.
"$installer" --version "$version" --prefix "$tmp/prefix-bad" --base-url "file://$tmp/bad" "${rh[@]}" 2> "$tmp/refusal.log" || true
[[ "$(wc -l < "$tmp/refusal.log")" -eq 1 ]]
grep -Eq '^ERROR CHECKSUM FAILED: .+: release_archive_(size|digest)_mismatch: .+ - nothing was installed; ' "$tmp/refusal.log"
# A manifest signed by another key names the verifier's code, on one line.
"$installer" --version "$version" --prefix "$tmp/prefix-other" --base-url "file://$tmp/release" --rehearsal --trust-pubkey "$tmp/other-pub.pem" 2> "$tmp/refusal.log" || true
[[ "$(wc -l < "$tmp/refusal.log")" -eq 1 ]]
grep -Eq '^ERROR MANIFEST NOT VERIFIED: the release manifest did not verify: release_signature_invalid: .+ - nothing was installed; ' "$tmp/refusal.log"

# A host below the floor is told why before anything is fetched or installed.
refused_with() {
    local wanted="$1" out
    shift
    if out="$(env "$@" "$installer" --version "$version" --prefix "$tmp/prefix-floor" --base-url "file://$tmp/release" 2>&1)"; then
        echo "expected a refusal: $wanted" >&2
        exit 1
    fi
    [[ "$out" == *"$wanted"* && "$out" == *"supported: "* && "$out" != *"fetching"* ]] \
        || { printf 'wrong refusal for %s:\n%s\n' "$wanted" "$out" >&2; exit 1; }
    [[ ! -e "$tmp/prefix-floor" ]]
}
refused_with "kernel_feature_missing: this node requires Linux 6.9 or newer" PLANTED_KERNEL=6.8.0-45-generic
refused_with "glibc_below_floor: this node requires glibc 2.34 or newer" "PLANTED_GLIBC=glibc 2.33"
refused_with "glibc_missing" PLANTED_NO_GLIBC=1

echo "ryeos-install cases passed"
