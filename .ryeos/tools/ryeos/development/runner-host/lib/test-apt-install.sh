#!/usr/bin/env bash
# ryeos:signed:2026-12-02T09:53:48Z:efead41fb2cf4d8f6997be49651cdc9b62a6a071165d239aaf7d264a02c12bd3:ViO/Tw5JZcfmkbhRAU6mhZtgwTxm5Sl6UjcmO37jxzrlMvfjxrTnQq1veiNwWystAHINz28XUnt3eEeDj1srDw==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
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

if [[ "$fails" -ne 0 ]]; then echo "apt-install self-test: $fails failure(s)"; exit 1; fi
echo "apt-install self-test passed"
