#!/usr/bin/env bash
# Bake-log and post-build checks for the composition `*-pair` stages of
# Dockerfile.release. Sourced after bundle-sets.sh by a stage that has built
# its `features` array (entries such as `ryeosd/scheduling`, possibly
# comma-joined) from `ryeos_bundle_set_cargo_features`.
#
# `ryeos_build_daemon_pair <stage>` builds ryeosd and then ryeos-cli into
# /build/target-cache, each in its own Cargo invocation with its own unqualified
# features, and prints each invocation so the bake log shows what was selected.
# One multi-package build with package-qualified features (`-p ryeosd -p
# ryeos-cli --features ryeosd/scheduling,...`) produced a ryeosd compiled with
# none of them; populate-bundles.sh builds featured packages the same way.
#
# `ryeos_assert_compiled_features <stage> <ryeosd-binary>` fails unless the
# built daemon's `build-info --features` lists exactly the `ryeosd/` features
# in `features`. A daemon missing a feature (for example the handlers for an
# installed bundle's services) otherwise only fails at startup.

# The Cargo arguments that select one package's own features from `features`.
ryeos_pair_feature_args() {
  local package="$1" item feature
  local -a own parts
  own=()
  for item in "${features[@]}"; do
    IFS=, read -r -a parts <<<"$item"
    for feature in "${parts[@]}"; do
      if [[ "$feature" == "$package/"* ]]; then own+=("${feature#"$package/"}"); fi
    done
  done
  if [ "${#own[@]}" -gt 0 ]; then printf '%s\n' --features "$(IFS=,; printf '%s' "${own[*]}")"; fi
}

# The pair is built into RYEOS_PAIR_TARGET_DIR (default /build/target-cache, the
# release image's cache mount), so a package build places it where it wants.
ryeos_build_daemon_pair() {
  local stage="$1" package
  local -a args
  for package in ryeosd ryeos-cli; do
    mapfile -t args < <(ryeos_pair_feature_args "$package")
    echo "$stage: cargo build -p $package ${args[*]:-<no features>}"
    RYEOS_EXACT_BUILD_PROVENANCE=1 CARGO_TARGET_DIR="${RYEOS_PAIR_TARGET_DIR:-/build/target-cache}" \
      cargo build --release --locked --no-default-features -p "$package" "${args[@]}" || return 1
  done
}

# The unit and binary tests of the pair, each package with exactly the features
# it was built with. The daemon's integration tests need populated bundles and
# run in CI, not in a package build.
ryeos_test_daemon_pair() {
  local stage="$1" package
  local -a args
  for package in ryeosd ryeos-cli; do
    mapfile -t args < <(ryeos_pair_feature_args "$package")
    echo "$stage: cargo test -p $package ${args[*]:-<no features>}"
    CARGO_TARGET_DIR="${RYEOS_PAIR_TARGET_DIR:-/build/target-cache}" \
      cargo test --release --locked --no-default-features -p "$package" "${args[@]}" --lib --bins || return 1
  done
}

ryeos_assert_compiled_features() {
  local stage="$1" binary="$2" expected compiled item
  expected="$(
    for item in "${features[@]}"; do
      tr ',' '\n' <<<"$item"
    done | sed -n 's|^ryeosd/||p' | LC_ALL=C sort -u
  )"
  compiled="$("$binary" build-info --features | LC_ALL=C sort -u)" || {
    echo "$stage: $binary build-info --features failed" >&2
    return 1
  }
  if [ "$expected" != "$compiled" ]; then
    echo "$stage: ryeosd feature mismatch: the selector chose [$(tr '\n' ' ' <<<"$expected")] but the built daemon compiled [$(tr '\n' ' ' <<<"$compiled")]; the feature was lost between selection and the compiled binary" >&2
    return 1
  fi
  echo "$stage: ryeosd compiled features verified: [$(tr '\n' ' ' <<<"$compiled")]"
}

# `ryeos_record_daemon <target-dir>` writes <target-dir>/binaries.yaml: the
# signed record of the `ryeosd` in that directory, made with the key mounted
# as the `publisher-key` secret, which is the key that signed the build's
# bundles (its fingerprint is read from the bundles' own trust file). The
# directory's `ryeos` writes it, from a throwaway prefix that holds a copy of
# the daemon, so the record names exactly the bytes the image copies.
ryeos_record_daemon() {
  local dir="$1" fingerprint prefix
  test -s /run/secrets/publisher-key || return 1
  fingerprint="$(python3 -c 'import tomllib; print(tomllib.load(open("/build/bundles/.ryeos/PUBLISHER_TRUST.toml", "rb"))["fingerprint"])')" || return 1
  prefix="$(mktemp -d)" || return 1
  mkdir -p "$prefix/bin" || return 1
  install -m 0755 "$dir/ryeosd" "$prefix/bin/ryeosd" || return 1
  "$dir/ryeos" binaries record --prefix "$prefix" --signing-key /run/secrets/publisher-key --fingerprint "$fingerprint" || return 1
  install -m 0644 "$prefix/share/ryeos/binaries.yaml" "$dir/binaries.yaml" || return 1
  rm -rf "$prefix"
}
