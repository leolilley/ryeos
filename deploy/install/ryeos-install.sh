#!/usr/bin/env bash
# Install a ryeos release on a Linux x86-64 machine from its published
# archives: the node binaries (`ryeos`, `ryeosd`) and the signed bundles.
#
# Usage: ryeos-install.sh --version X.Y.Z [--prefix DIR] [--base-url URL] [--replace]
#                        [--rehearsal --trust-pubkey PEM]
#
#   --prefix    where to install (default /usr/local): binaries go to
#               PREFIX/bin, bundles to PREFIX/share/ryeos.
#   --base-url  where the archives are (default the GitHub release of vX.Y.Z).
#   --replace   replace an existing PREFIX/share/ryeos; without it an existing
#               bundle tree is refused, never overwritten.
#   --rehearsal verify a rehearsal manifest (ryeos-release-rehearsal-X.Y.Z...)
#               under the key --trust-pubkey names; for release rehearsals only.
#
# The release's signed manifest (ryeos-release-X.Y.Z.manifest.json and its .sig)
# is verified against the official publisher key held in this script, and every
# archive is checked against the manifest's name, size and SHA-256 before
# anything is installed; any mismatch installs nothing. The published .sha256
# files are not read. A binary cannot vouch for itself: this script, fetched
# over TLS from the repository or taken from the AUR package, is your first trust. The bundles carry their own
# signatures, which `ryeos init` verifies against the publisher key built into
# the binary. ryeos supports Linux 6.9 or newer on x86-64 with glibc only.

set -euo pipefail
export LC_ALL=C
umask 022

# One line per refusal, as the ryeos CLI prints them: the headline, the
# cause, then the fix. `fail HEADLINE CAUSE FIX`.
fail() {
    local glyph="ERROR" dash="-"
    if [[ -t 2 ]]; then
        glyph="✗" dash="—"
        [[ -n "${NO_COLOR:-}" ]] || glyph=$'\e[1;31m✗\e[0m'
    fi
    printf '%s %s: %s %s %s\n' "$glyph" "$1" "$2" "$dash" "$3" >&2
    exit 1
}
# The archive no longer matches what was published: never install it.
tampered="nothing was installed; re-run, and if it fails again do not install from this source and report it"

version=""
prefix="/usr/local"
base_url=""
replace=0
rehearsal=0
trust_pubkey=""
while (($#)); do
    case "$1" in
        --version) version="${2:-}"; shift 2 ;;
        --prefix) prefix="${2:-}"; shift 2 ;;
        --base-url) base_url="${2:-}"; shift 2 ;;
        --replace) replace=1; shift ;;
        --rehearsal) rehearsal=1; shift ;;
        --trust-pubkey) trust_pubkey="${2:-}"; shift 2 ;;
        -h|--help) sed -n '2,24p' "$0"; exit 0 ;;
        *) fail "INSTALL REFUSED" "unknown argument: $1" "run with --help for the options" ;;
    esac
done
[[ "$version" =~ ^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-([0-9A-Za-z-]+)(\.[0-9A-Za-z-]+)*)?$ ]] \
    || fail "INSTALL REFUSED" "--version must be a release version" "pass one such as --version 0.6.0"
[[ "$prefix" == /* ]] || fail "INSTALL REFUSED" "--prefix must be an absolute path" "pass one such as --prefix /usr/local"
[[ -n "$base_url" ]] || base_url="https://github.com/leolilley/ryeos/releases/download/v${version}"

# The platform scope, stated before anything is fetched.
[[ "$(uname -s)" == Linux ]] || fail "PLATFORM NOT SUPPORTED" "ryeos runs on Linux only (this is $(uname -s)); macOS and Windows are not supported" "install on a Linux x86-64 machine, such as a VM or a cloud host"
[[ "$(uname -m)" == x86_64 ]] || fail "PLATFORM NOT SUPPORTED" "ryeos is distributed for x86-64 only (this is $(uname -m))" "install on an x86-64 Linux machine; AArch64 builds are not distributed yet"
# The host floor, checked before anything is fetched, so an older host is told
# in words and not by the loader. These two numbers are the node's own
# (crates/kernel/lillux/src/host_floor.rs); the installer's test checks that
# they agree.
kernel_floor=6.9
glibc_floor=2.34
supported="Debian 13 or newer, Ubuntu 26.04, Ubuntu 24.04 with the HWE kernel, Fedora, Arch and Void"
on_supported="install on a supported host (supported: $supported)"
# below HAVE FLOOR: both "major.minor".
below() {
    local have_major="${1%%.*}" have_minor="${1#*.}" floor_major="${2%%.*}" floor_minor="${2#*.}"
    ((10#$have_major < 10#$floor_major || (10#$have_major == 10#$floor_major && 10#$have_minor < 10#$floor_minor)))
}
kernel_release="$(uname -r)"
[[ "$kernel_release" =~ ^([0-9]+)\.([0-9]+) ]] || fail "HOST NOT SUPPORTED" "cannot read the kernel release: $kernel_release" "$on_supported"
kernel_version="${BASH_REMATCH[1]}.${BASH_REMATCH[2]}"
if below "$kernel_version" "$kernel_floor"; then
    fail "HOST NOT SUPPORTED" "kernel_feature_missing: this node requires Linux $kernel_floor or newer; this host runs $kernel_release" "on Ubuntu 24.04, install the HWE kernel; otherwise $on_supported"
fi
glibc_line="$(getconf GNU_LIBC_VERSION 2>/dev/null || true)"
if [[ ! "$glibc_line" =~ ^glibc\ ([0-9]+)\.([0-9]+) ]]; then
    fail "HOST NOT SUPPORTED" "glibc_missing: this node requires glibc $glibc_floor or newer; this host has no glibc" "$on_supported"
fi
glibc_version="${BASH_REMATCH[1]}.${BASH_REMATCH[2]}"
if below "$glibc_version" "$glibc_floor"; then
    fail "HOST NOT SUPPORTED" "glibc_below_floor: this node requires glibc $glibc_floor or newer; this host has $glibc_version" "$on_supported"
fi
command -v curl >/dev/null || fail "MISSING TOOL" "curl is required" "install curl with your package manager, then re-run"
command -v sha256sum >/dev/null || fail "MISSING TOOL" "sha256sum is required" "install coreutils with your package manager, then re-run"
command -v openssl >/dev/null || fail "MISSING TOOL" "openssl is required" "install openssl with your package manager, then re-run"
command -v python3 >/dev/null || fail "MISSING TOOL" "python3 is required" "install python3 with your package manager, then re-run"
[[ "$rehearsal" -eq 1 || -z "$trust_pubkey" ]] || fail "INSTALL REFUSED" "--trust-pubkey is for --rehearsal only" "drop --trust-pubkey: a release is checked against the official key in this script"
[[ "$rehearsal" -eq 0 || -n "$trust_pubkey" ]] || fail "INSTALL REFUSED" "--rehearsal needs --trust-pubkey" "pass --trust-pubkey with the rehearsal key's public PEM"

# >>> release-manifest-verify
# The official publisher key (SPKI) and its fingerprint. A rehearsal manifest
# (named ryeos-release-rehearsal-*) may name another key with a pubkey file;
# a real manifest never can.
_RYEOS_OFFICIAL_PUBKEY_PEM='-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEA52ibSX/VklcQK5eGaC10ELQ18hsWgUQtO/tKzeYlNgM=
-----END PUBLIC KEY-----'
_RYEOS_OFFICIAL_PUBLISHER_FP=c9d7301fba468b669d91a6000e9b6a4158c0e615dea4fe1f99906b8c9214bc28

# ryeos_release_manifest_verify MANIFEST SIGNATURE_FILE [PUBKEY_PEM_FILE]
# Returns 0 only when the signature verifies and the manifest names the
# signing key as its publisher. Prints the refusal code on stderr otherwise.
ryeos_release_manifest_verify() {
    local manifest="$1" sigfile="$2" pubkey_file="${3:-}" work key fp sig
    [[ -f "$manifest" && -f "$sigfile" ]] || { echo "release_manifest_missing" >&2; return 1; }
    work="$(mktemp -d)" || return 1
    if [[ -n "$pubkey_file" ]]; then
        case "$(basename "$manifest")" in
            ryeos-release-rehearsal-*) key="$pubkey_file" ;;
            *) rm -rf "$work"; echo "release_trust_key_refused: only a rehearsal manifest may name its own key" >&2; return 1 ;;
        esac
        fp="$(openssl pkey -pubin -in "$key" -outform DER 2>/dev/null | tail -c 32 | sha256sum | awk '{print $1}')"
    else
        printf '%s\n' "$_RYEOS_OFFICIAL_PUBKEY_PEM" > "$work/key.pem"
        key="$work/key.pem"
        fp="$_RYEOS_OFFICIAL_PUBLISHER_FP"
    fi
    sig="$(tr -d '\n' < "$sigfile")"
    if [[ "$sig" != ed25519:* ]]; then
        rm -rf "$work"; echo "release_signature_malformed: not an ed25519:<base64> signature" >&2; return 1
    fi
    printf '%s' "${sig#ed25519:}" | base64 -d > "$work/sig.bin" 2>/dev/null || true
    if [[ "$(wc -c < "$work/sig.bin")" -ne 64 ]]; then
        rm -rf "$work"; echo "release_signature_malformed: not 64 signature bytes" >&2; return 1
    fi
    { printf 'ryeos-release-manifest/1\n'; cat "$manifest"; } > "$work/message"
    if ! openssl pkeyutl -verify -pubin -inkey "$key" -rawin -in "$work/message" -sigfile "$work/sig.bin" >/dev/null 2>&1; then
        rm -rf "$work"; echo "release_signature_invalid: the manifest is not signed by the pinned key" >&2; return 1
    fi
    rm -rf "$work"
    python3 -I - "$manifest" "$fp" <<'PY' || return 1
import json, sys
manifest = json.load(open(sys.argv[1]))
if manifest.get("schema") != "ryeos-release-manifest/1":
    sys.exit("release_schema_unsupported: unexpected manifest schema")
if manifest.get("publisher_fp") != sys.argv[2]:
    sys.exit("release_publisher_mismatch: the manifest names a different publisher than its signer")
PY
}

# ryeos_release_manifest_archive_digest MANIFEST NAME FILE
# Checks FILE against the manifest's entry for NAME (name, byte count, SHA-256)
# and prints the bare SHA-256 on success. Prints the refusal code otherwise.
ryeos_release_manifest_archive_digest() {
    local manifest="$1" name="$2" file="$3" actual
    actual="$(sha256sum "$file" | awk '{print $1}')"
    python3 -I - "$manifest" "$name" "$actual" "$(wc -c < "$file")" <<'PY'
import json, sys
manifest = json.load(open(sys.argv[1]))
name, actual, size = sys.argv[2], sys.argv[3], int(sys.argv[4])
entries = [a for a in manifest.get("archives", []) if a.get("name") == name]
if len(entries) != 1:
    sys.exit("release_archive_unlisted: archive `%s` is not named exactly once by the manifest" % name)
entry = entries[0]
if entry.get("bytes") != size:
    sys.exit("release_archive_size_mismatch: archive `%s` has %d bytes, the manifest says %s" % (name, size, entry.get("bytes")))
if entry.get("sha256") != "sha256:" + actual:
    sys.exit("release_archive_digest_mismatch: archive `%s` does not match the manifest's SHA-256" % name)
print(actual)
PY
}
# <<< release-manifest-verify

node_name="ryeos-node-${version}-x86_64-unknown-linux-gnu"
bundles_name="ryeos-bundles-${version}-x86_64"
share="$prefix/share/ryeos"
if [[ -e "$share" && "$replace" -ne 1 ]]; then
    fail "INSTALL REFUSED" "$share exists" "pass --replace to replace it, or choose another --prefix"
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

manifest_name="ryeos-release-${version}.manifest.json"
[[ "$rehearsal" -eq 0 ]] || manifest_name="ryeos-release-rehearsal-${version}.manifest.json"
printf 'ryeos-install: fetching %s\n' "$manifest_name"
for file in "$manifest_name" "$manifest_name.sig"; do
    curl -fsSL --proto '=https,file' -o "$work/$file" "$base_url/$file" \
        || fail "DOWNLOAD FAILED" "could not fetch $base_url/$file" "check the network and that release $version exists at --base-url, then re-run"
done
# The verifier names its refusal code on stderr; it goes into the one line.
reason="$(ryeos_release_manifest_verify "$work/$manifest_name" "$work/$manifest_name.sig" ${trust_pubkey:+"$trust_pubkey"} 2>&1 >/dev/null)" \
    || fail "MANIFEST NOT VERIFIED" "the release manifest did not verify: $reason" "$tampered"

for archive in "$node_name.tar.gz" "$bundles_name.tar.gz"; do
    printf 'ryeos-install: fetching %s\n' "$archive"
    curl -fsSL --proto '=https,file' -o "$work/$archive" "$base_url/$archive" \
        || fail "DOWNLOAD FAILED" "could not fetch $base_url/$archive" "check the network and that release $version exists at --base-url, then re-run"
    reason="$(ryeos_release_manifest_archive_digest "$work/$manifest_name" "$archive" "$work/$archive" 2>&1 >/dev/null)" \
        || fail "CHECKSUM FAILED" "$archive does not match the signed release manifest: $reason" "$tampered"
done

mkdir "$work/node" "$work/bundles"
tar -xzf "$work/$node_name.tar.gz" -C "$work/node" --no-same-owner
tar -xzf "$work/$bundles_name.tar.gz" -C "$work/bundles" --no-same-owner
for binary in ryeos ryeosd; do
    [[ -f "$work/node/$node_name/bin/$binary" && ! -L "$work/node/$node_name/bin/$binary" ]] \
        || fail "ARCHIVE INVALID" "the node archive has no bin/$binary" "$tampered"
done
[[ -d "$work/bundles/$bundles_name/.ryeos" ]] || fail "ARCHIVE INVALID" "the bundles archive has no .ryeos tree" "$tampered"
# The signed record of the node's `ryeosd` ships in the node archive; a node
# starts only the `ryeosd` it names, so an archive without one installs nothing.
record="$work/node/$node_name/share/ryeos/binaries.yaml"
[[ -f "$record" && ! -L "$record" ]] \
    || fail "ARCHIVE INVALID" "the node archive has no share/ryeos/binaries.yaml, the signed record of its ryeosd" "$tampered"

install -d -m 0755 "$prefix/bin" "$prefix/share"
install -m 0755 "$work/node/$node_name/bin/ryeos" "$prefix/bin/ryeos"
install -m 0755 "$work/node/$node_name/bin/ryeosd" "$prefix/bin/ryeosd"
chmod -R u=rwX,go=rX "$work/bundles/$bundles_name"
staged="$prefix/share/.ryeos-install.$$"
rm -rf "$staged"
cp -a "$work/bundles/$bundles_name" "$staged"
if [[ -e "$share" ]]; then
    rm -rf "$share"
fi
mv "$staged" "$share"
install -m 0644 "$record" "$share/binaries.yaml"

printf 'ryeos-install: installed ryeos %s: %s/bin/ryeos, %s/bin/ryeosd, bundles in %s\n' \
    "$version" "$prefix" "$prefix" "$share"
printf 'ryeos-install: next, initialise a node:\n'
printf '  %s/bin/ryeos init --non-interactive --confirm-plan --source %s --node-profile standard --host-class local\n' \
    "$prefix" "$share"

# On a bare machine the standard profile runs under a host service, and host
# setup only elevates an exact root-owned program in a root-owned tree: every
# directory from PREFIX/bin up to / owned by root and writable by no one else.
root_owned_tree() {
    local dir="$1" mode
    while :; do
        [[ "$(stat -c %u "$dir")" == 0 ]] || return 1
        mode="$(stat -c %a "$dir")"
        (( (8#$mode & 8#022) == 0 )) || return 1
        [[ "$dir" == / ]] && return 0
        dir="$(dirname "$dir")"
    done
}
if root_owned_tree "$prefix/bin" && [[ "$(stat -c %u "$prefix/bin/ryeosd")" == 0 ]]; then
    printf 'ryeos-install: then, once, associate the node with a host service (as the account that runs it):\n'
    printf '  %s/bin/ryeos node host setup --confirm --node-memory-bytes <bytes> --node-processes <count> --controller-reserve-bytes <bytes> --controller-oom-score-adj -500\n' "$prefix"
else
    printf 'ryeos-install: %s/bin is not a root-owned tree, so a node installed here cannot run under a host service\n' "$prefix"
    printf 'ryeos-install: (ryeos node host setup refuses it); the standard profile needs one on a bare machine.\n'
    printf 'ryeos-install: for that, install under a root-owned prefix (the default /usr/local, run by an administrator).\n'
fi
