#!/usr/bin/env bash
# ryeos:signed:2026-12-18T16:24:20Z:611da03a26cd14c16d882b3998a47539f1eb0393f31978fe2ff8d58226bd7a86:ed25519.hQX3lei8kRzIvbbiDoa2viNsQNGwB14RUgIcf1z/BoeQmFYA1++o9M/e6QzQnEwByjxTSKQx/tW3dT6RU+9cAQ==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked release helper in the development bundle; lib/ is
# excluded from Tool resolution, so this is signed source, not an admitted
# Tool. It grants no RyeOS authority.
#
# Stage a release's archives for the jobs after the one that built them, and
# check them there, so the bytes a later job tests or publishes are the bytes
# the building job made.
#
#   staged-artifacts.sh stage OUT DIR...
#       Copy each DIR (regular files only) to OUT/<basename of DIR>/; a DIR
#       that does not exist fails (the building job always leaves one, built or,
#       on a retry, downloaded from the release and verified there). Refuse
#       any file, or any member of a .tar.gz, that carries a private-key
#       header, write OUT/SHA256SUMS over every staged file, and print the
#       digest of that list, the one value later jobs check against.
#   staged-artifacts.sh check DIR DIGEST
#       Recompute the list over DIR and fail unless it matches both
#       DIR/SHA256SUMS and DIGEST.

set -euo pipefail
export LC_ALL=C

key_header='-----BEGIN [A-Z ]*PRIVATE KEY-----'

fail() {
    printf 'staged-artifacts: %s\n' "$*" >&2
    exit 1
}

listing() {
    local dir="$1"
    (cd "$dir" && find . -type f ! -name SHA256SUMS -printf '%P\n' | sort | xargs -r -d '\n' sha256sum --)
}

case "${1:-}" in
    stage)
        out="${2:-}"
        shift 2 || true
        [[ -n "$out" && $# -gt 0 ]] || fail "usage: stage OUT DIR..."
        [[ ! -e "$out" ]] || fail "refusing to stage into an existing path: $out"
        mkdir -p "$out"
        for dir in "$@"; do
            name="$(basename "$dir")"
            [[ -d "$dir" && ! -L "$dir" ]] || fail "no archive directory at $dir"
            mkdir -p "$out/$name"
            if [[ -n "$(find "$dir" -mindepth 1 ! -type f ! -type d -print -quit)" ]]; then
                fail "$dir holds something that is not a regular file"
            fi
            (cd "$dir" && find . -type f -printf '%P\n') | while IFS= read -r file; do
                mkdir -p "$(dirname "$out/$name/$file")"
                cp -p -- "$dir/$file" "$out/$name/$file"
            done
        done
        while IFS= read -r file; do
            printf 'staged: %s\n' "${file#"$out"/}" >&2
            if grep -a -q -E -- "$key_header" "$file"; then
                fail "private-key header in $file"
            fi
            if [[ "$file" == *.tar.gz ]]; then
                # grep reads all of tar's output (no -q), so tar never stops
                # early on a closed pipe and both statuses are real.
                set +e
                tar -xzOf "$file" | grep -a -E -- "$key_header" >/dev/null
                statuses=("${PIPESTATUS[@]}")
                set -e
                ((statuses[0] == 0)) || fail "cannot read the archive $file"
                ((statuses[1] != 0)) || fail "private-key header inside $file"
                ((statuses[1] == 1)) || fail "could not scan $file"
            fi
        done < <(find "$out" -type f | sort)
        listing "$out" > "$out/SHA256SUMS"
        [[ -s "$out/SHA256SUMS" ]] || fail "nothing was staged"
        sha256sum -- "$out/SHA256SUMS" | awk '{print $1}'
        ;;
    check)
        dir="${2:-}"
        expected="${3:-}"
        [[ -d "$dir" && "$expected" =~ ^[0-9a-f]{64}$ ]] || fail "usage: check DIR DIGEST"
        [[ -f "$dir/SHA256SUMS" ]] || fail "no SHA256SUMS in $dir"
        actual="$(sha256sum -- "$dir/SHA256SUMS" | awk '{print $1}')"
        [[ "$actual" == "$expected" ]] || fail "staged list digest $actual is not the $expected the building job printed"
        diff <(listing "$dir") "$dir/SHA256SUMS" >&2 || fail "the staged files are not the ones the list names"
        printf 'staged-artifacts: %s matches %s\n' "$dir" "$expected"
        ;;
    *)
        fail "usage: stage OUT DIR... | check DIR DIGEST"
        ;;
esac
