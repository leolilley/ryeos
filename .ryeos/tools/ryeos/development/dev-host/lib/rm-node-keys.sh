#!/usr/bin/env bash
# ryeos:signed:2026-12-18T16:24:17Z:ab02cf66cfbc11fcfb9e338025dd9538d0664a2f698a57eb361e921d03782a1f:ed25519.59yDdk4/eAZtDYCdMvRNMSX7uY0NXnDxudLzCC/qHr+gtHQQwXke0JDOUCHUyFqFwDfsPUXWbK6VIkkfIM7wCg==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked host helper in the development bundle; lib/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority: creating a key admits it to nothing.
#
# rm-node-keys.sh <role> --keys-dir DIR
#
#   The standing test keys of a roadmap node. <role> is roadmap-operator,
#   test-person or test-stranger. DIR is an absolute directory you own, mode
#   0700, outside every git work tree. Creates DIR/<role>.pem (ed25519, mode
#   0600) when absent and never replaces an existing one; prints the role, the
#   fingerprint, the public key in grant form and whether the key was created.
set -euo pipefail

usage() { sed -n '/^# rm-node-keys.sh <role>/,/^#   fingerprint/p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
fail() { echo "rm-node-keys: $2" >&2; exit "$1"; }

[[ $# -eq 3 && $2 == --keys-dir ]] || usage
role=$1 dir=$3
case $role in
    roadmap-operator|test-person|test-stranger) ;;
    *) fail 2 "unknown role: $role" ;;
esac
[[ $dir == /* && -d $dir && -O $dir && ! -L $dir ]] || fail 3 "--keys-dir must be an existing absolute directory you own, not a link: $dir"
[[ $(stat -c %a -- "$dir") == 700 ]] || fail 3 "--keys-dir must be mode 0700: $dir"
# git's own answer, with no inherited repository selection: any work tree above
# the directory, including a linked worktree, counts.
if tree="$(env -u GIT_DIR -u GIT_WORK_TREE -u GIT_CEILING_DIRECTORIES git -C "$dir" rev-parse --show-toplevel 2>/dev/null)"; then
    fail 3 "--keys-dir is inside the git work tree $tree; test keys are kept outside every repository"
fi

key="$dir/$role.pem"
created=no
if [[ ! -e $key && ! -L $key ]]; then
    # Written under a private name and linked into place, so a second caller or
    # an interrupted run never leaves a partial or replaced key.
    tmp="$(mktemp "$dir/.$role.XXXXXX")"
    trap 'rm -f -- "$tmp"' EXIT
    # mktemp creates the file 0600, and the key is written under umask 077, so
    # no moment exists where the private key is readable by anyone else.
    (umask 077 && openssl genpkey -algorithm ed25519 -out "$tmp")
    if ln -- "$tmp" "$key" 2>/dev/null; then created=yes; fi
    # Drop the private name now, so the placed key has one link.
    rm -f -- "$tmp"
fi
[[ -f $key && ! -L $key && -O $key ]] || fail 3 "$key is not a regular file you own"
# A key hard-linked elsewhere could be read or replaced through the other name.
[[ $(stat -c %h -- "$key") == 1 ]] || fail 3 "$key has more than one hard link"
[[ $(stat -c %a -- "$key") == 600 ]] || fail 3 "$key must be mode 0600"

# The DER form of an ed25519 public key ends with its 32 raw bytes.
public="$(openssl pkey -in "$key" -pubout -outform DER | tail -c 32 | base64 -w0)" || fail 4 "$key is not a usable key"
[[ ${#public} -eq 44 ]] || fail 4 "$key is not an ed25519 key"
fingerprint="$(printf '%s' "$public" | base64 -d | sha256sum | cut -d' ' -f1)"
printf 'role %s fingerprint %s public_key ed25519:%s created %s\n' "$role" "$fingerprint" "$public" "$created"
