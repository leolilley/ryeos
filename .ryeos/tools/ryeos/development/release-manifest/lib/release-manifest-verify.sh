#!/usr/bin/env bash
# ryeos:signed:2026-12-18T16:24:20Z:ea322873e61291e1b041d8a80d6885facfc4cb0513100f988e567dc7a76d6f88:ed25519.tmdRUv86fzxRlfZdmmOeGzYeHZPnu5YU/ho5pxFHF0ip4aN+IkNX1LTKoaUxwKRALSU2ksHvUy8gwIaTnEHuCQ==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked release helper in the development bundle; lib/ is
# excluded from Tool resolution, so this is signed source, not an admitted
# Tool. It grants no RyeOS authority.
#
# Verify a signed RyeOS release manifest with openssl, against the official
# publisher key held inline below. This file is safe to source: it does not
# change the caller's shell options. Its marked block is copied verbatim into
# deploy/install/ryeos-install.sh (the installer is fetched on its own), and
# tests hold the copy, the key and the compiled `OFFICIAL_PUBLIC_KEY` equal.
#
# The signature is detached: `<algorithm>:<base64>` over the context prefix
# `ryeos-release-manifest/1\n` followed by the manifest file's exact bytes.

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
