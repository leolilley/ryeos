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

version=1.2.3
node="ryeos-node-${version}-x86_64-unknown-linux-gnu"
bundles="ryeos-bundles-${version}-x86_64"
mkdir -p "$tmp/src/$node/bin" "$tmp/src/$bundles/.ryeos/node" "$tmp/release"
printf '#!/bin/sh\necho ryeos\n' > "$tmp/src/$node/bin/ryeos"
printf '#!/bin/sh\necho ryeosd\n' > "$tmp/src/$node/bin/ryeosd"
printf 'schema: 1\n' > "$tmp/src/$bundles/.ryeos/node/marker.yaml"
tar -czf "$tmp/release/$node.tar.gz" -C "$tmp/src" "$node"
tar -czf "$tmp/release/$bundles.tar.gz" -C "$tmp/src" "$bundles"
(cd "$tmp/release" && sha256sum "$node.tar.gz" > "$node.tar.gz.sha256" && sha256sum "$bundles.tar.gz" > "$bundles.tar.gz.sha256")

# A good pair.
"$installer" --version "$version" --prefix "$tmp/prefix" --base-url "file://$tmp/release" > "$tmp/out.log"
[[ "$(stat -c %a "$tmp/prefix/bin/ryeos")" == 755 && "$(stat -c %a "$tmp/prefix/bin/ryeosd")" == 755 ]]
[[ -f "$tmp/prefix/share/ryeos/.ryeos/node/marker.yaml" ]]
[[ "$(stat -c %a "$tmp/prefix/share/ryeos/.ryeos/node/marker.yaml")" == 644 ]]
grep -Fq "init --non-interactive --source $tmp/prefix/share/ryeos --node-profile standard" "$tmp/out.log"
# A prefix under a temporary directory is not a root-owned tree: the closing
# message says host setup will refuse it and names the root-owned route.
grep -Fq "$tmp/prefix/bin is not a root-owned tree" "$tmp/out.log"
grep -Fq "install under a root-owned prefix" "$tmp/out.log"
if grep -Fq "node host setup --confirm" "$tmp/out.log"; then
    echo "a non-root prefix must not be offered host setup" >&2
    exit 1
fi

# An existing bundle tree is refused without --replace and replaced with it.
must_fail "$installer" --version "$version" --prefix "$tmp/prefix" --base-url "file://$tmp/release"
"$installer" --version "$version" --prefix "$tmp/prefix" --base-url "file://$tmp/release" --replace >/dev/null

# A checksum mismatch installs nothing.
cp -a "$tmp/release" "$tmp/bad"
printf 'tampered' >> "$tmp/bad/$bundles.tar.gz"
must_fail "$installer" --version "$version" --prefix "$tmp/prefix-bad" --base-url "file://$tmp/bad"
[[ ! -e "$tmp/prefix-bad" ]]

# A version with no archives, and a malformed version, install nothing.
must_fail "$installer" --version 9.9.9 --prefix "$tmp/prefix-missing" --base-url "file://$tmp/release"
[[ ! -e "$tmp/prefix-missing" ]]
must_fail "$installer" --version 'v1.2' --prefix "$tmp/prefix-missing" --base-url "file://$tmp/release"

echo "ryeos-install cases passed"
