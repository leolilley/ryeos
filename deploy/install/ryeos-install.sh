#!/usr/bin/env bash
# Install a RyeOS release on a Linux x86-64 machine from its published
# archives: the node binaries (`ryeos`, `ryeosd`) and the signed bundles.
#
# Usage: ryeos-install.sh --version X.Y.Z [--prefix DIR] [--base-url URL] [--replace]
#
#   --prefix    where to install (default /usr/local): binaries go to
#               PREFIX/bin, bundles to PREFIX/share/ryeos.
#   --base-url  where the archives are (default the GitHub release of vX.Y.Z).
#   --replace   replace an existing PREFIX/share/ryeos; without it an existing
#               bundle tree is refused, never overwritten.
#
# Every archive is checked against its published .sha256 before anything is
# installed; a mismatch installs nothing. The bundles carry their own
# signatures, which `ryeos init` verifies against the publisher key built into
# the binary. RyeOS supports Linux 6.9 or newer on x86-64 with glibc only.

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
while (($#)); do
    case "$1" in
        --version) version="${2:-}"; shift 2 ;;
        --prefix) prefix="${2:-}"; shift 2 ;;
        --base-url) base_url="${2:-}"; shift 2 ;;
        --replace) replace=1; shift ;;
        -h|--help) sed -n '2,19p' "$0"; exit 0 ;;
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

node_name="ryeos-node-${version}-x86_64-unknown-linux-gnu"
bundles_name="ryeos-bundles-${version}-x86_64"
share="$prefix/share/ryeos"
if [[ -e "$share" && "$replace" -ne 1 ]]; then
    fail "INSTALL REFUSED" "$share exists" "pass --replace to replace it, or choose another --prefix"
fi

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

for archive in "$node_name.tar.gz" "$bundles_name.tar.gz"; do
    printf 'ryeos-install: fetching %s\n' "$archive"
    curl -fsSL --proto '=https,file' -o "$work/$archive" "$base_url/$archive" \
        || fail "DOWNLOAD FAILED" "could not fetch $base_url/$archive" "check the network and that release $version exists at --base-url, then re-run"
    curl -fsSL --proto '=https,file' -o "$work/$archive.sha256" "$base_url/$archive.sha256" \
        || fail "DOWNLOAD FAILED" "could not fetch $base_url/$archive.sha256" "check the network and that release $version exists at --base-url, then re-run"
    [[ "$(wc -l < "$work/$archive.sha256")" -eq 1 ]] || fail "CHECKSUM FAILED" "$archive.sha256 must hold one entry" "$tampered"
    read -r digest name extra < "$work/$archive.sha256"
    [[ -z "${extra:-}" && "$digest" =~ ^[0-9a-f]{64}$ && "$name" == "$archive" ]] \
        || fail "CHECKSUM FAILED" "$archive.sha256 does not name $archive" "$tampered"
    (cd "$work" && sha256sum --quiet -c "$archive.sha256") || fail "CHECKSUM FAILED" "$archive does not match its published checksum" "$tampered"
done

mkdir "$work/node" "$work/bundles"
tar -xzf "$work/$node_name.tar.gz" -C "$work/node" --no-same-owner
tar -xzf "$work/$bundles_name.tar.gz" -C "$work/bundles" --no-same-owner
for binary in ryeos ryeosd; do
    [[ -f "$work/node/$node_name/bin/$binary" && ! -L "$work/node/$node_name/bin/$binary" ]] \
        || fail "ARCHIVE INVALID" "the node archive has no bin/$binary" "$tampered"
done
[[ -d "$work/bundles/$bundles_name/.ryeos" ]] || fail "ARCHIVE INVALID" "the bundles archive has no .ryeos tree" "$tampered"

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

printf 'ryeos-install: installed RyeOS %s: %s/bin/ryeos, %s/bin/ryeosd, bundles in %s\n' \
    "$version" "$prefix" "$prefix" "$share"
printf 'ryeos-install: next, initialise a node:\n'
printf '  %s/bin/ryeos init --non-interactive --source %s --node-profile standard --host-class local\n' \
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
