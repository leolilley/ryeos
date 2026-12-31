#!/usr/bin/env bash
# Single source of truth for which bundles belong to each bundle set.
#
# Sourced by scripts/populate-bundles.sh (publish + bin staging),
# scripts/release/package-bundle-artifact.sh (official release archive), and
# scripts/pkg/install-local-direct.sh (ship + init). The AUR package consumes
# the resulting release artifact and installs its `standard` set, so authoring,
# release, and local installation cannot silently drift on bundle membership.
#
# `ryeos_bundle_set_names <set>` echoes the ordered bundle names for a set, one
# per line. `ryeos_bundle_set_node_init_profile <set>` echoes that
# distribution's default source-root init profile. A separately selected
# profile may map to the same exact bundle set through
# `ryeos_node_init_profile_bundle_set`; policy selection must not invent a
# duplicate distribution. Selection is publisher-authored bootstrap data
# supplied to `ryeos init`, never inferred from bundle presence.
#
# `central-auth` is optional application authentication above the workflow
# layer (knowledge, directive, graph), not
# native node/caller authority. Only explicitly composed app distributions
# include it; baseline and compute/authoring distributions omit it. It owns no
# compiled payloads and is published only when the selected set includes it.

ryeos_bundle_set_ids() {
  printf '%s\n' central-host standard standard-central-auth local-inference hosted-workflow bundle-source core core-scheduling core-workflow core-knowledge hosted-controller release-authority development
}

ryeos_bundle_set_names() {
  case "$1" in
    # The default local node: the workflow layer plus docs, UI, the hosted
    # Codex and opencode workers, and the web and browser tools.
    standard)        printf '%s
' core node-profiles scheduling knowledge directive graph ryeos-docs ryeos-ui codex opencode web browser ;;
    # A developer's node: every application bundle (standard plus central-auth
    # and environment-qualification), the Render sandbox adapter, so a
    # local-class origin can author snapshot bindings and measurements, and
    # the claude-code worker bundle.
    development)     printf '%s
' core node-profiles central-auth clients scheduling knowledge directive graph ryeos-docs environment-qualification web browser ryeos-ui codex opencode render-sandbox claude-code ;;
    central-host)    printf '%s
' core node-profiles central-auth scheduling knowledge directive graph ryeos-docs web ;;
    standard-central-auth) printf '%s
' core node-profiles scheduling knowledge directive graph ryeos-docs central-auth ;;
    local-inference) printf '%s
' core node-profiles scheduling knowledge directive graph ryeos-docs local-inference ;;
    hosted-workflow) printf '%s
' core node-profiles scheduling knowledge directive graph ryeos-docs codex opencode ;;
    core)            printf '%s
' core node-profiles ;;
    core-scheduling) printf '%s
' core node-profiles scheduling ;;
    # Core plus the graph kind and runtime only: no model providers, directive
    # or knowledge.
    core-workflow)   printf '%s
' core node-profiles graph ;;
    # Core plus the knowledge kind and runtime only.
    core-knowledge)  printf '%s
' core node-profiles knowledge ;;
    # Controller of remote Codex authoring leases. Graph and knowledge supply
    # the kinds codex and render-sandbox require; the controller runs no
    # schedules, so scheduling is absent.
    hosted-controller)  printf '%s
' core node-profiles graph knowledge codex render-sandbox ;;
    bundle-source)   printf '%s
' core node-profiles bundle-source ;;
    release-authority)
      printf '%s
' core node-profiles graph environment-qualification bundle-release
      ;;
    # Internal publication superset. This is not an installable bundle set and
    # deliberately has no node init profile: one release build publishes every
    # bundle needed by the native archive and release images, whose final
    # stages still select one exact deployable set above.
    release-artifacts)
      printf '%s
' core node-profiles central-auth clients scheduling knowledge directive graph ryeos-docs environment-qualification web browser ryeos-ui codex render-sandbox modal-sandbox opencode claude-code local-inference bundle-source bundle-release
      ;;
    *) return 1 ;;
  esac
}

# Bundles carried by the released bundle archive: the sorted unique union of the
# bundles of every installable distribution, i.e. every set in
# `ryeos_bundle_set_ids` (each has a node init profile). The internal
# `release-artifacts` publication superset is deliberately not iterated: it has
# no profile and is not installable. The archive therefore lets archive and AUR
# installs select any installable set. `modal-sandbox` belongs to no installable
# set, so it is published by the release build but not carried here.
ryeos_release_archive_bundle_names() {
  local set_name
  while IFS= read -r set_name; do
    ryeos_bundle_set_names "$set_name"
  done < <(ryeos_bundle_set_ids) | LC_ALL=C sort -u
}

# Select native capabilities from the same explicit distribution
# membership used for publication and installation. Cargo defaults remain empty;
# focused node/CLI rebuilds must carry the selected distribution's features too.
# The selection is derived from the signed payload-ownership item, which
# declares each bundle's payload features and daemon-linked host features.
RYEOS_BUNDLE_SETS_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

ryeos_bundle_set_cargo_features() {
  local set_name="$1" package="$2"
  python3 -I "$RYEOS_BUNDLE_SETS_ROOT/scripts/pkg/bundle-features.py" \
    --set "$set_name" cargo-features "$package"
}

# Exact publisher-authored node init-profile inventory carried by the shared
# source-root `.ryeos`. Keep this closed rather than discovering arbitrary YAML:
# anything named here becomes selectable authority after publisher signing.
ryeos_node_init_profile_names() {
  printf '%s\n' central-host standard standard-central-auth local-inference hosted-node hosted-workflow bundle-source core core-scheduling core-workflow core-knowledge hosted-controller contained-workflow development release-authority member
}

# Exact installed bundle set required by one publisher-authored profile.
# Profiles select policy, not payload membership: more than one closed policy
# generation may intentionally operate the same distribution.
ryeos_node_init_profile_bundle_set() {
  case "$1" in
    central-host|standard|standard-central-auth|local-inference|hosted-workflow|bundle-source|core|core-scheduling|core-workflow|core-knowledge|hosted-controller) printf '%s\n' "$1" ;;
    # The hosted-node profile is the core set under hosted admission policy.
    hosted-node) printf '%s\n' core ;;
    contained-workflow) printf '%s\n' hosted-workflow ;;
    # The member profile is the standard distribution on a durable hosted node.
    member) printf '%s\n' standard ;;
    development) printf '%s\n' development ;;
    release-authority) printf '%s\n' release-authority ;;
    *) return 1 ;;
  esac
}

ryeos_node_init_profile_file_names() {
  local name
  while IFS= read -r name; do
    printf '%s.yaml\n' "$name"
  done < <(ryeos_node_init_profile_names)
}

ryeos_node_init_profile_policy_names() {
  local profile_file="$1"
  sed -n '/^policies:/,$p' "$profile_file" \
    | sed -nE 's/^  ([^[:space:]][^:]*):.*$/\1/p'
}

# The source-root init namespace is a closed authority catalog. Profiles are
# the sole bootstrap input; legacy parallel seeds or arbitrary siblings must
# never be copied into an install or release artifact.
ryeos_validate_node_init_root() {
  local init_dir="$1"
  local actual

  [[ -d "$init_dir" && ! -L "$init_dir" ]] || {
    printf 'missing or unsafe node init root: %s\n' "$init_dir" >&2
    return 1
  }
  actual="$(find "$init_dir" -mindepth 1 -maxdepth 1 -printf '%y %f\n' | sort)"
  [[ "$actual" == "d profiles" ]] || {
    printf 'node init root contains unsupported authority inputs: %s\n' \
      "$init_dir" >&2
    return 1
  }
}

# Validate the packaging-level structure of one publisher-authored init profile.
# Rust's node-policy registry remains authoritative for the evolving section
# inventory and its cardinalities. This boundary deliberately does not
# duplicate those names: it proves that the profile cannot drift from its
# exact bundle set and that it carries a nonempty, canonical policy mapping
# before population signs it or an installer replaces live state.
ryeos_validate_node_init_profile() {
  local profile_name="$1"
  local profile_file="$2"
  local set_name expected_bundles actual_bundles actual_policies policy_name duplicates

  set_name="$(ryeos_node_init_profile_bundle_set "$profile_name")" || {
    printf 'unknown node init profile: %s\n' "$profile_name" >&2
    return 1
  }

  [[ -f "$profile_file" && ! -L "$profile_file" ]] || {
    printf 'missing or unsafe node init profile for %s: %s\n' \
      "$profile_name" "$profile_file" >&2
    return 1
  }
  [[ "$(grep -Ec '^schema: 1$' "$profile_file")" -eq 1 \
      && "$(grep -Ec '^exact_bundles:$' "$profile_file")" -eq 1 \
      && "$(grep -Ec '^policies:$' "$profile_file")" -eq 1 ]] || {
    printf 'node init profile has an invalid top-level schema for %s: %s\n' \
      "$profile_name" "$profile_file" >&2
    return 1
  }

  expected_bundles="$(ryeos_bundle_set_names "$set_name" | sort)" || return 1
  actual_bundles="$(
    awk '/^exact_bundles:$/ { in_list = 1; next } in_list && /^  - / { sub(/^  - /, ""); print; next } in_list { exit }' "$profile_file"
  )"
  [[ "$actual_bundles" == "$expected_bundles" ]] || {
    printf 'node init profile exact_bundles mismatch for %s\n' "$profile_name" >&2
    return 1
  }

  actual_policies="$(ryeos_node_init_profile_policy_names "$profile_file")"
  [[ -n "$actual_policies" ]] || {
    printf 'node init profile has an empty policy inventory for %s\n' "$profile_name" >&2
    return 1
  }
  while IFS= read -r policy_name; do
    [[ ${#policy_name} -le 128 \
        && "$policy_name" =~ ^[a-z]([a-z0-9_-]*[a-z0-9])?$ \
        && "$policy_name" != *"__"* \
        && "$policy_name" != *"--"* ]] || {
      printf 'node init profile has a noncanonical policy name for %s: %s\n' \
        "$profile_name" "$policy_name" >&2
      return 1
    }
  done <<< "$actual_policies"
  duplicates="$(printf '%s\n' "$actual_policies" | sort | uniq -d)"
  [[ -z "$duplicates" ]] || {
    printf 'node init profile has duplicate policy names for %s: %s\n' \
      "$profile_name" "$duplicates" >&2
    return 1
  }
}

ryeos_bundle_set_node_init_profile() {
  case "$1" in
    central-host|standard|standard-central-auth|local-inference|hosted-workflow|bundle-source|core|core-scheduling|core-workflow|core-knowledge|hosted-controller|release-authority|development)
      printf '%s\n' "$1"
      ;;
    *) return 1 ;;
  esac
}

# Bundles in a set that own compiled binaries populate must stage/clean —
# every set member except `central-auth` (Python tool-support source, committed).
ryeos_bundle_set_bin_managed_names() {
  local name
  ryeos_bundle_set_names "$1" | while IFS= read -r name; do
    # scheduling (service/command content), central-auth (Python tool
    # support) and ryeos-docs (knowledge) own no compiled binaries;
    # local-inference owns separately built payloads.
    [[ "$name" == "scheduling" || "$name" == "ryeos-docs" || "$name" == "central-auth" || "$name" == "clients" || "$name" == "local-inference" || "$name" == "bundle-source" || "$name" == "node-profiles" || "$name" == "bundle-release" || "$name" == "environment-qualification" ]] && continue
    printf '%s\n' "$name"
  done
}

# Standalone service-support executables are host deployment artifacts, not
# signed bundle payloads and not part of the generic node image. The
# release-authority distribution carries the publisher executable solely as
# the exact local measurement copy used by authority measurement; the
# independently operated publisher process receives the same measured bytes
# through its own deployment lifecycle.
ryeos_bundle_set_host_support_bins() {
  case "$1" in
    release-authority) printf '%s\n' ryeos-bundle-publisher ;;
    central-host|standard|standard-central-auth|local-inference|hosted-workflow|bundle-source|core|core-scheduling|core-workflow|core-knowledge|hosted-controller|release-artifacts|development)
      return 0
      ;;
    *) return 1 ;;
  esac
}

# The policy files one init of `profile_file` must leave in `app_root`: one
# per section the profile names, plus the signed operator-sections record.
# Prints the difference and returns 1 when they do not match.
ryeos_node_init_generation_matches() {
  local profile_file="$1" app_root="$2"
  local policy_directory="$app_root/.ryeos/node/policies" expected actual
  [[ -d "$policy_directory" && ! -L "$policy_directory" ]] || {
    printf 'no safe policy generation under %s\n' "$app_root" >&2
    return 1
  }
  [[ -z "$(find "$policy_directory" -mindepth 1 -maxdepth 1 ! -type f -print -quit)" ]] || {
    printf 'unsafe entry in the policy generation under %s\n' "$app_root" >&2
    return 1
  }
  expected="$(
    {
      ryeos_node_init_profile_policy_names "$profile_file" | sed 's/$/.yaml/'
      printf '%s\n' _operator-sections.yaml
    } | LC_ALL=C sort
  )"
  actual="$(find "$policy_directory" -mindepth 1 -maxdepth 1 -type f -printf '%f\n' | LC_ALL=C sort)"
  [[ "$actual" == "$expected" ]] || {
    printf 'wrong policy generation under %s\n' "$app_root" >&2
    diff <(printf '%s\n' "$expected") <(printf '%s\n' "$actual") >&2 || true
    return 1
  }
}

# Lay out a copy of the `ryeos` binary the way a person's install does, and print
# the path of the copy. `ryeos init` and the other lifecycle verbs are command
# items of the installed package, which the binary finds at `<prefix>/share/ryeos`
# beside its own `<prefix>/bin`; a bare build-directory binary finds no package
# and refuses them. The copy is a real file (the binary resolves its own path, so
# a link to it would look in the build directory) and `share/ryeos` links to the
# tree standing in for the package.
#
# Usage: ryeos_installed_layout <ryeos-bin> <package-tree> <prefix>
ryeos_installed_layout() {
  local ryeos_bin="$1" package_tree="$2" prefix="$3" tree
  tree="$(cd "$package_tree" && pwd)" || return 1
  mkdir -p "$prefix/bin" "$prefix/share" || return 1
  install -m 0755 -- "$ryeos_bin" "$prefix/bin/ryeos" || return 1
  ln -sfn -- "$tree" "$prefix/share/ryeos" || return 1
  printf '%s\n' "$prefix/bin/ryeos"
}

# Run the real `ryeos init` for every node profile `source_dir` ships, under
# every host class that profile declares, each on a fresh app root under
# `work`, and check each generation it publishes. Profiles and host classes
# are read from the signed source tree, never listed here, so a new profile or
# class is covered the day it ships.
#
#   trust_file    a publisher trust file, or empty for the binary's compiled-in
#                 pin (a release build passes none).
#   missing_mode  `skip` reports a pair whose bundles the source lacks and goes
#                 on; `fail` fails it.
#
# A pair a host refuses only because it cannot provide the enforced sandbox
# (`enforced_lane_admission_refused` at admission, or `init_host_check_refused`
# when the host's user-namespace probe fails first) is reported by name and
# never counted as initialised; any other refusal fails. With `host_refusal_mode`
# `fail` a host refusal fails too, for a host that must provide the sandbox (CI's
# prepared runner); the default `allow` is for a release host that may not.
# Returns 1 when any pair failed or
# none initialised.
ryeos_init_every_profile() {
  local ryeos_bin="$1" source_dir="$2" work="$3" substrate_digest="$4"
  local trust_file="$5" missing_mode="$6" host_refusal_mode="${7:-allow}"
  local profile_dir="$source_dir/.ryeos/node/init/profiles"
  local pairs profile host_class bundles bundle missing label app_root log
  local passed=0 host_refused=0 skipped=0 failed=0 n=0
  local -a trust_args=()
  [[ -z "$trust_file" ]] || trust_args=(--trust-file "$trust_file")
  # Every init below runs from an installed layout over `source_dir` as the
  # package, as a person's does, whatever binary the caller names.
  ryeos_bin="$(ryeos_installed_layout "$ryeos_bin" "$source_dir" "$work/installed-ryeos")" || {
    printf 'ryeos_init_every_profile: could not lay out an installed ryeos\n' >&2
    return 2
  }
  [[ "$missing_mode" == skip || "$missing_mode" == fail ]] || {
    printf 'ryeos_init_every_profile: missing_mode must be skip or fail\n' >&2
    return 2
  }
  [[ "$host_refusal_mode" == allow || "$host_refusal_mode" == fail ]] || {
    printf 'ryeos_init_every_profile: host_refusal_mode must be allow or fail\n' >&2
    return 2
  }
  pairs="$(python3 -I - "$profile_dir" <<'PY'
import sys, pathlib, yaml
for path in sorted(pathlib.Path(sys.argv[1]).glob("*.yaml")):
    doc = yaml.safe_load(path.read_text())
    classes = (((doc.get("policies") or {}).get("isolation") or {}).get("policy") or {}).get("host_classes") or {}
    for name in sorted(classes):
        print(path.stem, name, *doc.get("exact_bundles", []))
PY
)" || return 1
  [[ -n "$pairs" ]] || {
    printf 'no profile declares a host class\n' >&2
    return 1
  }
  while read -r profile host_class bundles; do
    n=$((n + 1))
    label="$profile/$host_class"
    missing=""
    for bundle in $bundles; do
      [[ -d "$source_dir/$bundle/.ryeos" ]] || missing+=" $bundle"
    done
    if [[ -n "$missing" ]]; then
      if [[ "$missing_mode" == skip ]]; then
        printf 'skip %s: bundle not present in this source:%s\n' "$label" "$missing"
        skipped=$((skipped + 1))
      else
        printf 'FAIL %s: bundle not present in this source:%s\n' "$label" "$missing" >&2
        failed=$((failed + 1))
      fi
      continue
    fi
    app_root="$work/node-$n"
    log="$work/init-$n.log"
    if timeout 300 "$ryeos_bin" init \
        --non-interactive \
        --confirm-plan \
        --app-root "$app_root" \
        --source "$source_dir" \
        "${trust_args[@]+"${trust_args[@]}"}" \
        --substrate-image-digest "$substrate_digest" \
        --substrate-protocol 1 \
        --node-profile "$profile" \
        --host-class "$host_class" >"$log" 2>&1; then
      if ryeos_node_init_generation_matches "$profile_dir/$profile.yaml" "$app_root"; then
        printf 'ok   %s\n' "$label"
        passed=$((passed + 1))
      else
        printf 'FAIL %s: init published the wrong policy generation\n' "$label" >&2
        failed=$((failed + 1))
      fi
    elif grep -q 'storage:durable_root' "$log"; then
      printf 'FAIL %s: refused at the durable-root gate\n' "$label" >&2
      sed 's/^/    /' "$log" >&2
      failed=$((failed + 1))
    elif grep -Eq '(enforced_lane_admission_refused|init_host_check_refused):' "$log"; then
      printf 'host %s: this host cannot provide the enforced sandbox (not counted as initialised)\n' "$label"
      host_refused=$((host_refused + 1))
    else
      printf 'FAIL %s\n' "$label" >&2
      sed 's/^/    /' "$log" >&2
      failed=$((failed + 1))
    fi
    rm -rf "$app_root" "$log"
  done <<<"$pairs"
  printf 'profiles x host classes: %d; initialised %d; sandbox refused by host %d; skipped %d; failed %d\n' \
    "$n" "$passed" "$host_refused" "$skipped" "$failed"
  ((failed == 0)) || return 1
  if [[ "$host_refusal_mode" == fail ]] && ((host_refused > 0)); then
    printf 'this host refused %d pair(s) for want of the enforced sandbox; a prepared host must provide it\n' "$host_refused" >&2
    return 1
  fi
  ((passed > 0)) || {
    printf 'no profile was initialised\n' >&2
    return 1
  }
}

# The glibc release the node requires, read from the Lillux constant that
# `ryeos init` judges hosts against (`GLIBC_FLOOR` in host_floor.rs), so the
# build check cannot drift from the floor the node enforces. Prints MAJOR.MINOR.
# Usage: ryeos_glibc_floor <source-root>
ryeos_glibc_floor() {
  local file="$1/crates/kernel/lillux/src/host_floor.rs" floor
  [[ -f "$file" ]] || { printf 'ryeos_glibc_floor: missing %s\n' "$file" >&2; return 1; }
  floor="$(sed -n '/^pub const GLIBC_FLOOR/,/^};/p' "$file" | tr -d ' \n' | sed 's/.*major:\([0-9]*\),minor:\([0-9]*\),.*/\1.\2/')"
  [[ "$floor" =~ ^[0-9]+\.[0-9]+$ ]] || {
    printf 'ryeos_glibc_floor: could not parse GLIBC_FLOOR in %s\n' "$file" >&2
    return 1
  }
  printf '%s\n' "$floor"
}

# Refuse a dynamic-symbol listing (`objdump -T` output on stdin) that names a
# GLIBC_x.y version newer than the floor. Versions compare with `sort -V`,
# never as strings (2.4 is older than 2.34). A listing with no versioned glibc
# symbol passes.
# Usage: ryeos_assert_glibc_listing <floor> <label> < listing
ryeos_assert_glibc_listing() {
  local floor="$1" label="$2" needed highest
  needed="$({ grep -o 'GLIBC_[0-9][0-9.]*' || true; } | sed 's/^GLIBC_//' | sort -uV | tail -1)"
  printf '%s needs glibc %s (floor %s)\n' "$label" "${needed:-none}" "$floor"
  [[ -n "$needed" ]] || return 0
  highest="$(printf '%s\n%s\n' "$needed" "$floor" | sort -V | tail -1)"
  # Per file: at most the floor. That the highest need across every file EQUALS
  # the floor is asserted once, over the whole release, in ryeos_assert_glibc_floor.
  [[ "$highest" == "$floor" ]] || {
    printf '%s needs glibc %s, newer than the node floor %s\n' "$label" "$needed" "$floor" >&2
    return 1
  }
}

# The one glibc floor check for a release, in both directions. It covers every
# ELF the release ships: the named node binaries, which must each name a GLIBC
# version, and every regular file under the bundle tree's .ryeos/bin/
# directories whose first bytes are the ELF magic, executable or not (non-ELF
# files, and static or musl ELF files that carry no versioned glibc symbol, are
# skipped). Each file's need must be at most the floor, and the highest need
# across all of them must EQUAL the floor, so the constant can sit neither
# below nor above what the binaries need. Prints each file's need and, last,
# the single highest need and its binary.
# Fails closed: a floor that is not MAJOR.MINOR, objdump missing, a node binary
# missing or naming no GLIBC version, an ELF objdump cannot read, no binary
# naming any version, any need above the floor, or the highest need below it.
# Usage: ryeos_assert_glibc_floor <floor> <bundle-tree> <node-binary>...
ryeos_assert_glibc_floor() {
  local floor="$1" tree="$2" bin needed top="" top_bin="" shipped=0 bad=0 hdr
  local -a nodes=() files=()
  [[ "$floor" =~ ^[0-9]+\.[0-9]+$ ]] || { printf 'glibc floor check: the floor %q is not MAJOR.MINOR\n' "$floor" >&2; return 1; }
  shift 2
  nodes=("$@")
  command -v objdump >/dev/null 2>&1 || { printf 'objdump is required for the glibc floor check\n' >&2; return 1; }
  [[ ${#nodes[@]} -gt 0 ]] || { printf 'no node binaries named for the glibc floor check\n' >&2; return 1; }
  [[ -d "$tree" ]] || { printf 'glibc floor check: missing bundle tree %s\n' "$tree" >&2; return 1; }
  for bin in "${nodes[@]}"; do
    [[ -f "$bin" ]] || { printf 'glibc floor check: missing binary %s\n' "$bin" >&2; return 1; }
  done
  files=("${nodes[@]}")
  while IFS= read -r -d '' bin; do files+=("$bin"); done \
    < <(find "$tree" -path '*/.ryeos/bin/*' -type f -print0 | sort -z)
  for bin in "${files[@]}"; do
    if [[ "$(od -An -tx1 -N4 "$bin" 2>/dev/null | tr -d ' \n')" != 7f454c46 ]]; then
      if [[ " ${nodes[*]} " == *" $bin "* ]]; then
        printf '%s is not an ELF file\n' "$bin" >&2
        return 1
      fi
      continue
    fi
    if ! needed="$(objdump -T "$bin" 2>/dev/null)"; then
      # No readable dynamic symbol table: fine for a static or musl payload,
      # an error for a node binary or an ELF objdump cannot read at all.
      hdr="$(objdump -h "$bin")" || { printf 'objdump failed on %s\n' "$bin" >&2; return 1; }
      if grep -q '\.dynsym' <<<"$hdr"; then
        printf 'objdump failed on %s\n' "$bin" >&2
        return 1
      fi
      needed=""
    fi
    if [[ "$needed" != *GLIBC_[0-9]* ]]; then
      if [[ " ${nodes[*]} " == *" $bin "* ]]; then
        printf '%s names no GLIBC version\n' "$bin" >&2
        return 1
      fi
      continue
    fi
    ryeos_assert_glibc_listing "$floor" "${bin#/}" <<<"$needed" || bad=1
    needed="$(grep -o 'GLIBC_[0-9][0-9.]*' <<<"$needed" | sed 's/^GLIBC_//' | sort -uV | tail -n1)"
    shipped=$((shipped + 1))
    if [[ -z "$top" || "$(printf '%s\n%s\n' "$needed" "$top" | sort -V | tail -n1)" == "$needed" ]]; then
      top="$needed"
      top_bin="$bin"
    fi
  done
  ((shipped > 0)) || { printf 'glibc floor check: no shipped binary names a GLIBC version\n' >&2; return 1; }
  printf 'highest glibc need across %s shipped ELF files: %s by %s (floor %s)\n' "$shipped" "$top" "$top_bin" "$floor"
  ((bad == 0)) || return 1
  [[ "$top" == "$floor" ]] || {
    printf 'the glibc floor %s is above the highest need %s (by %s): lower GLIBC_FLOOR in crates/kernel/lillux/src/host_floor.rs to %s\n' "$floor" "$top" "$top_bin" "$top" >&2
    return 1
  }
}
