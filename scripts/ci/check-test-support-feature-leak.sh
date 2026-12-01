#!/usr/bin/env bash
# Fail if any shipped build resolves a test-support feature (including
# handoff-test-support, crash-qualification-test-support and the loopback
# download and setup seams behind `test-support`) through normal or build
# dependency edges. Each package is printed with its resolved feature list,
# which also covers the root package's own features.
#
# Shipped builds checked: the fixed ryeosd and ryeos-cli feature sets below
# (the release image's dependency stage), and every package of every bundle
# set with exactly the features the signed payload ownership selects for it,
# which is what the release image's composition pairs (Dockerfile.release,
# through scripts/pkg/composition-features.sh) and the installer's populate
# (scripts/populate-bundles.sh) build, each also with latency-profiling where
# that profile applies.

set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"

# check <package> <features> [defaults|no-defaults] [shipped build]
check() {
    local package="$1" features="$2" defaults="${3:-no-defaults}" label="${4:-}" tree
    local -a selection=()
    if [ "$defaults" = no-defaults ]; then
        selection+=(--no-default-features)
    fi
    if [ -n "$features" ]; then
        selection+=(--features "$features")
    fi
    tree="$(cargo tree --locked -p "$package" "${selection[@]}" \
        --edges normal,build --prefix none --format '{p} [{f}]')"
    if grep -q 'test-support' <<<"$tree"; then
        echo "FAIL: a test-support feature is compiled into a shipped build." >&2
        echo "  package:  $package" >&2
        echo "  features: ${features:-<none>} ($defaults)" >&2
        if [ -n "$label" ]; then
            echo "  shipped as: $label" >&2
        fi
        echo "  resolved test-support entries:" >&2
        grep -E 'test-support' <<<"$tree" | sort -u | sed 's/^/    /' >&2
        echo "  Remove the test-support feature from this package's normal or build" >&2
        echo "  dependency edges; test-only features belong on dev-dependencies." >&2
        return 1
    fi
    echo "ok: $package [${features:-<none>}] ($defaults${label:+; $label})"
}

status=0
for features in "" scheduling model-provider-setup scheduling,model-provider-setup; do
    check ryeosd "$features" || status=1
    check ryeos-cli "$features" || status=1
done
# Lillux's `test-support` feature carries test-only controller launch
# (`spawn_controller_with_inherited_document`). No package that builds a
# binary may resolve it through a normal or build edge; dev-dependency edges
# and test-only feature chains of library crates are not shipped and are not
# followed here.
check_lillux() {
    local package="$1" tree
    tree="$(cargo tree --locked -p "$package" --edges normal,build --prefix none \
        --format '{p} [{f}]' -i lillux 2>/dev/null || true)"
    if grep -E '^lillux v' <<<"$tree" | grep -q 'test-support'; then
        echo "lillux test-support resolved through the normal edges of $package:" >&2
        grep -E '^lillux v' <<<"$tree" | sort -u >&2
        return 1
    fi
    echo "ok: $package resolves no lillux test-support"
}
binary_packages="$(cargo metadata --locked --no-deps --format-version 1 \
    | python3 -c '
import json, sys
for package in json.load(sys.stdin)["packages"]:
    if any("bin" in target["kind"] for target in package["targets"]):
        print(package["name"])
')"
for package in $binary_packages; do
    check_lillux "$package" || status=1
done
check ryeosd latency-profiling || status=1
check ryeosd scheduling,model-provider-setup,latency-profiling || status=1

# Every bundle set's build of every package, as the signed payload ownership
# selects it. The ownership is read without its signature check: this is a
# static feature check, and the builds themselves verify the signature.
selections="$(python3 -I -B - "$root" <<'PY'
import importlib.util
import sys
from pathlib import Path

root = Path(sys.argv[1])
spec = importlib.util.spec_from_file_location(
    "bundle_features", root / "scripts/pkg/bundle-features.py"
)
features = importlib.util.module_from_spec(spec)
spec.loader.exec_module(features)
raw = (root / features.OWNERSHIP_PATH).read_text(encoding="utf-8")
body = raw.split("\n", 1)[1] if raw.startswith("# ryeos:signed:") else raw
ownership = features.parse_yaml(body)["payload_ownership"]
records = features._records(ownership)
sets = sorted({name for record in records for name in record["bundle_sets"]})
packages = sorted(
    set(ownership["host_packages"])
    | {payload["cargo_package"] for record in records for payload in record.get("payloads", [])}
)
seen = {}
for set_name in sets:
    members = features.set_members(ownership, set_name)
    for package in packages:
        own = ",".join(
            entry.split("/", 1)[1]
            for entry in features.cargo_features(ownership, members, package)
        )
        seen.setdefault((package, own), []).append(set_name)
for (package, own), set_names in sorted(seen.items()):
    # `|` separates the fields: an empty feature list must stay a field, and
    # `read` would merge consecutive tabs.
    print(f"{package}|{own}|{','.join(set_names)}")
PY
)" || {
    echo "FAIL: cannot derive the bundle sets' feature selections from the payload ownership" >&2
    exit 1
}
while IFS='|' read -r package features set_names; do
    [ -n "$package" ] || continue
    label="bundle sets $set_names (release image and installer)"
    case "$package" in
        # The composition pairs build these two with no default features; the
        # installer's populate builds them with their defaults.
        ryeosd|ryeos-cli)
            check "$package" "$features" no-defaults "$label" || status=1
            check "$package" "$features" defaults "$label" || status=1
            ;;
        *)
            check "$package" "$features" defaults "$label" || status=1
            ;;
    esac
    case "$package" in
        # The latency-profiling build profile adds this feature to these two.
        ryeosd|ryeos-directive-runtime)
            check "$package" "${features:+$features,}latency-profiling" defaults \
                "$label, latency-profiling profile" || status=1
            ;;
    esac
done <<<"$selections"
exit "$status"
