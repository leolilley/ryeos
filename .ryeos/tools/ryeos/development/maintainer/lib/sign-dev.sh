#!/usr/bin/env bash
# ryeos:signed:2026-12-21T17:08:35Z:6cd19939d1b8b5ec975c3dd47c365983a8262644ac18358b32a195fab8846fed:ed25519.iUeQc0gCF31gJL/ypJk7ESXEegqZuRRA7vX53u5PlmKjT5ZwKbWT5x8f4gwIbAsujlYEy81WLZaZ6lqY7M45AA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked host helper in the development bundle; lib/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority. Run it from a checkout of this repository.
# Canonical RyeOS per-item signing is meant to replace this second signer
# (see .ryeos/knowledge/ryeos/development/development-operation-ownership.md).
# Re-sign one or more source/bundle files with the local DEV publisher key
# (.dev-keys/PUBLISHER_DEV.pem) — the same key, fingerprint, and signing scheme
# `populate-bundles.sh` uses, but for individual files. Use this after editing a
# single signed item (e.g. a node/commands or kind-schema YAML) so you don't have
# to run a full `--populate` rebuild just to make one file's signature valid.
# Also use this per-item path for the repository-root development bundle.
# Whole-directory `build`/`bundle-sign` copies and exchanges its input root;
# it is for detached bundle trees, not this working Git checkout. Project
# snapshot exclusions are not publisher staging filters. This helper signs
# bytes only: validate them through the normal resolver/admission separately.
#
# Usage: .ryeos/tools/ryeos/development/maintainer/lib/sign-dev.sh <file> [<file> ...]
#        .ryeos/tools/ryeos/development/maintainer/lib/sign-dev.sh --check
# Env:   RYEOS_DEV_KEY  override the key path (default: .dev-keys/PUBLISHER_DEV.pem)
#
# `--check` signs nothing. It exits 0 only when the key file exists, parses as
# an Ed25519 key and its fingerprint equals the one in
# .dev-keys/PUBLISHER_DEV_TRUST.toml; otherwise it exits 1 with one line saying
# which of the three failed. It prints no key material.
#
# Envelope is chosen by extension: `# ryeos:signed:...` for
# .yaml/.yml/.toml, the same comment after a `.sh` or `.py` shebang, and
# `// ryeos:signed:...` for .ts, and `<!-- ryeos:signed:... -->` for .md.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../../../../../.." && pwd)"
KEY="${RYEOS_DEV_KEY:-$ROOT/.dev-keys/PUBLISHER_DEV.pem}"

# Fingerprint = sha256 of the raw 32-byte ed25519 public key (matches
# populate-bundles.sh `publisher_fingerprint`). Empty when the key does not
# parse as an Ed25519 key (an Ed25519 public key in DER is 44 bytes).
key_fingerprint() {
  local der_file
  der_file="$(mktemp)"
  if openssl pkey -in "$KEY" -pubout -outform DER > "$der_file" 2>/dev/null \
    && [[ "$(wc -c < "$der_file")" -eq 44 ]] \
    && openssl pkey -in "$KEY" -noout -text_pub 2>/dev/null | grep -qi 'ED25519'; then
    tail -c 32 "$der_file" | sha256sum | cut -d' ' -f1
  fi
  rm -f "$der_file"
}

if [[ "${1:-}" == "--check" ]]; then
  [[ $# -eq 1 ]] || { echo "sign-dev: --check takes no other argument" >&2; exit 2; }
  [[ -f "$KEY" ]] || { echo "sign-dev: check failed: the dev key file is missing" >&2; exit 1; }
  fp="$(key_fingerprint)"
  [[ -n "$fp" ]] || { echo "sign-dev: check failed: the dev key file is not an Ed25519 key" >&2; exit 1; }
  trusted="$(sed -n 's/^fingerprint *= *"\([0-9a-f]*\)".*/\1/p' "$ROOT/.dev-keys/PUBLISHER_DEV_TRUST.toml" 2>/dev/null | head -n 1)"
  [[ -n "$trusted" ]] || { echo "sign-dev: check failed: .dev-keys/PUBLISHER_DEV_TRUST.toml has no fingerprint" >&2; exit 1; }
  [[ "$fp" == "$trusted" ]] || { echo "sign-dev: check failed: the dev key's fingerprint is not the trusted dev fingerprint" >&2; exit 1; }
  exit 0
fi

[[ -f "$KEY" ]] || { echo "sign-dev: dev key not found: $KEY" >&2; exit 2; }
[[ $# -ge 1 ]] || { echo "Usage: .ryeos/tools/ryeos/development/maintainer/lib/sign-dev.sh <file> [<file> ...]" >&2; exit 2; }

base64_one_line() { base64 -w0 2>/dev/null || base64 | tr -d '\n'; }

PUBLISHER_FP="$(openssl pkey -in "$KEY" -pubout -outform DER 2>/dev/null \
  | tail -c 32 | sha256sum | cut -d' ' -f1)"

sign_file() {
  local file="$1" prefix suffix strip_re after_shebang
  [[ -f "$file" ]] || { echo "sign-dev: missing file: $file" >&2; return 1; }
  case "$file" in
    *.md)            prefix='<!-- '; suffix=' -->'; strip_re='^<!-- ryeos:signed:'; after_shebang=false ;;
    *.sh|*.py)       prefix='# '; suffix=''; strip_re='^# ryeos:signed:'; after_shebang=true ;;
    *.ts)            prefix='// '; suffix=''; strip_re='^// ryeos:signed:'; after_shebang=false ;;
    *.yaml|*.yml|*.toml) prefix='# '; suffix=''; strip_re='^# ryeos:signed:'; after_shebang=false ;;
    *)               echo "sign-dev: unknown envelope for $file (expected .yaml/.yml/.toml/.py/.sh/.ts/.md)" >&2; return 1 ;;
  esac

  local body_tmp signed_body_tmp hash_tmp tmp hash sig timestamp
  body_tmp="$(mktemp)"; signed_body_tmp="$(mktemp)"; hash_tmp="$(mktemp)"; tmp="$file.tmp.$$"
  # Body = file minus existing signature line(s). The hash covers the whole
  # body, shebang included; after_shebang only places the signature line below
  # the shebang. Sign the hex-hash string with the raw ed25519 key.
  sed "\|$strip_re|d" "$file" > "$body_tmp"
  if [[ "$after_shebang" == true ]] && head -n 1 "$body_tmp" | grep -q '^#!'; then
    tail -n +2 "$body_tmp" > "$signed_body_tmp"
  else
    cp "$body_tmp" "$signed_body_tmp"
  fi
  # Stamp lines (`<prefix>ryeos:stamp:`) directly after the signature line are
  # outside the hash: the hashed text is the body without those leading lines
  # of what follows the signature line.
  stamp_prefix="${prefix}ryeos:stamp:"
  # Count the leading stamp lines, then cut them with tail so the final line
  # keeps (or lacks) its newline exactly as the file has it.
  drop_leading_stamps() {
    local text count
    text="$(cat; printf x)"; text="${text%x}"
    count="$(printf '%s' "$text" | awk -v pfx="$stamp_prefix" 'index($0, pfx) == 1 { n++; next } { exit } END { print n + 0 }')"
    printf '%s' "$text" | tail -n +"$((count + 1))"
  }
  hashed_tmp="$(mktemp)"
  if [[ "$after_shebang" == true ]] && head -n 1 "$body_tmp" | grep -q '^#!'; then
    { head -n 1 "$body_tmp"; tail -n +2 "$body_tmp" | drop_leading_stamps; } > "$hashed_tmp"
  else
    drop_leading_stamps < "$body_tmp" > "$hashed_tmp"
  fi
  hash="$(sha256sum "$hashed_tmp" | cut -d' ' -f1)"
  timestamp="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  # The signature covers a domain-framed payload, not the bare hash: the same
  # framing and domain the verifiers build for an item line.
  printf 'ryeos-item-line-v1\n%s\n%s\n%s\ned25519\n' "$timestamp" "$hash" "$PUBLISHER_FP" > "$hash_tmp"
  sha256sum "$hash_tmp" | cut -d' ' -f1 | tr -d '\n' > "$hash_tmp.msg"
  sig="ed25519.$(openssl pkeyutl -sign -inkey "$KEY" -rawin -in "$hash_tmp.msg" 2>/dev/null | base64_one_line)"
  rm -f "$hash_tmp.msg" "$hashed_tmp"
  if [[ "$after_shebang" == true ]] && head -n 1 "$body_tmp" | grep -q '^#!'; then
    {
      head -n 1 "$body_tmp"
      printf '%sryeos:signed:%s:%s:%s:%s%s\n' "$prefix" "$timestamp" "$hash" "$sig" "$PUBLISHER_FP" "$suffix"
      cat "$signed_body_tmp"
    } > "$tmp"
  else
    {
      printf '%sryeos:signed:%s:%s:%s:%s%s\n' "$prefix" "$timestamp" "$hash" "$sig" "$PUBLISHER_FP" "$suffix"
      cat "$body_tmp"
    } > "$tmp"
  fi
  chmod --reference="$file" "$tmp"
  mv "$tmp" "$file"
  rm -f "$body_tmp" "$signed_body_tmp" "$hash_tmp"
  echo "signed: $file"
}

for f in "$@"; do sign_file "$f"; done
