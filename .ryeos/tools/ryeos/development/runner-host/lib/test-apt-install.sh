#!/usr/bin/env bash
# ryeos:signed:2026-12-18T16:24:22Z:6caf5247b1beededdd5b51ad3db8870dae18d0ba1e0515ba4d8d807e54fd94b5:ed25519.cq5eBdocu7gImMZlC6gWNchHed3zgiavwewm2obGplTRBsTNuZLXC+4AINnr5n/QBr1RwretaAlynS1SD0bwDQ==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI runner helper in the development bundle; lib/ is
# excluded from Tool resolution, so this is signed source, not an admitted
# Tool. It grants no RyeOS authority.
#
# Exercises apt-install.sh with stub update and apt-get commands, touching no
# real apt: an install that fails twice then succeeds ends with exit 0 after
# three refreshes; one that always fails ends with exit 1 after four; the
# packages reach apt-get unchanged.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
fails=0

cat > "$work/update" <<'STUB'
#!/usr/bin/env bash
echo update >> "$STUB_LOG"
STUB
cat > "$work/apt-get" <<'STUB'
#!/usr/bin/env bash
echo "install $*" >> "$STUB_LOG"
n=$(grep -c '^install' "$STUB_LOG")
[[ "$n" -gt "$STUB_FAILS" ]]
STUB
chmod 0755 "$work/update" "$work/apt-get"

run() {
    : > "$work/log"
    STUB_LOG="$work/log" STUB_FAILS="$1" APT_INSTALL_UPDATE="$work/update" \
        APT_INSTALL_APT_GET="$work/apt-get" APT_INSTALL_RETRY_SECONDS=0 APT_INSTALL_SUDO="" \
        APT_INSTALL_RECORD="$work/record" \
        "$here/apt-install.sh" libcap-dev libxkbcommon-dev >/dev/null 2>&1
}

check() {
    if eval "$2"; then echo "ok: $1"; else echo "FAIL: $1"; fails=$((fails + 1)); fi
}

run 2 && status=0 || status=$?
check "fails twice then succeeds: exit 0" "[[ $status == 0 ]]"
check "fails twice then succeeds: three refreshes, three installs" "[[ \$(grep -c '^update' $work/log) == 3 && \$(grep -c '^install' $work/log) == 3 ]]"
check "the packages reach apt-get unchanged" "grep -q '^install install -y --no-install-recommends libcap-dev libxkbcommon-dev$' $work/log"

check "a successful install records its packages" "[[ \$(cat $work/record) == \$'libcap-dev\\nlibxkbcommon-dev' ]]"

rm -f "$work/record"
run 9 && status=0 || status=$?
check "always fails: exit 1" "[[ $status == 1 ]]"
check "always fails: four attempts" "[[ \$(grep -c '^install' $work/log) == 4 ]]"
check "a failed install records nothing" "[[ ! -e $work/record ]]"

"$here/apt-install.sh" >/dev/null 2>&1 && status=0 || status=$?
check "no packages: usage, exit 2" "[[ $status == 2 ]]"

: > "$work/record.taken"
run 0 && status=0 || status=$?
check "an install after the cache read the record: refused, exit 3" "[[ $status == 3 ]]"
check "an install after the cache read the record: apt-get never runs" "[[ ! -s $work/log ]]"

rm -f "$work/record" "$work/record.taken"
: > "$work/log"
STUB_LOG="$work/log" STUB_FAILS=0 APT_INSTALL_UPDATE="$work/update" APT_INSTALL_APT_GET="$work/apt-get" \
    APT_INSTALL_RETRY_SECONDS=0 APT_INSTALL_SUDO="" APT_INSTALL_RECORD="$work/record" \
    "$here/apt-install.sh" --runtime-only tini >/dev/null 2>&1 && status=0 || status=$?
check "runtime-only: installed, exit 0" "[[ $status == 0 ]] && grep -q '^install install -y --no-install-recommends tini$' $work/log"
check "runtime-only: the record is unchanged" "[[ ! -e $work/record ]]"

for pkg in libfoo-dev mold binutils pkg-config; do
    : > "$work/log"
    STUB_LOG="$work/log" STUB_FAILS=0 APT_INSTALL_UPDATE="$work/update" APT_INSTALL_APT_GET="$work/apt-get" \
        APT_INSTALL_RETRY_SECONDS=0 APT_INSTALL_SUDO="" APT_INSTALL_RECORD="$work/record" \
        "$here/apt-install.sh" --runtime-only tini "$pkg" >/dev/null 2>&1 && status=0 || status=$?
    check "runtime-only $pkg: refused as a build input, exit 4, apt never runs" "[[ $status == 4 && ! -s $work/log ]]"
done

# Every --runtime-only use in the workflows, printed, each checked.
root="$(cd "$here/../../../../../.." && pwd)"
uses="$(grep -n -- 'apt-install.sh --runtime-only' "$root"/.github/workflows/*.yml || true)"
if [[ -n "$uses" ]]; then
    while IFS= read -r line; do
        packages="${line##*--runtime-only}"
        where="${line#"$root"/}"
        echo "runtime-only install: ${where%%:*}:$(cut -d: -f2 <<<"$where"):${packages}"
        # shellcheck disable=SC2086
        "$here/apt-install.sh" --check-runtime-only $packages && status=0 || status=$?
        check "workflow runtime-only use is not a build input:${packages}" "[[ $status == 0 ]]"
    done <<<"$uses"
else
    echo "runtime-only install: none in the workflows"
fi

if [[ "$fails" -ne 0 ]]; then echo "apt-install self-test: $fails failure(s)"; exit 1; fi
echo "apt-install self-test passed"
