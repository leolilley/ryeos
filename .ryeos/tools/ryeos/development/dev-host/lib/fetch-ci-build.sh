#!/usr/bin/env bash
# ryeos:signed:2026-12-18T16:24:17Z:593796de9b779430aaeb781f5321f960a68204bc268021d45ba2bf19a315612f:ed25519.Ts8FZrS0kV9JyJ/5E+qnZ3WULoBgCOTRahks+wf5ytbv7kT6cr5CyhsHqfPV8n674OkCDbmKBGvMPTiPAYItDg==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked host helper in the development bundle; lib/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# fetch-ci-build.sh <run-id> <stage-id> [--release-tag v<version>]      Run as the developer user, never as root.
#
# Turns one "Remote node build" CI run into a staged build that `sudo -n ryeos-rm-node install <track> <stage-id>`
# installs. It reproduces the layout scripts/pkg/install-local-direct.sh --prefix writes:
#   bin/<ryeosd ryeos lillux + the set's host-support binaries + any extra_bins>
#   share/ryeos/.ryeos                      (the source-root seed data: bundles/.ryeos)
#   share/ryeos/<bundle>/{.ryeos,specs,PUBLISHER_TRUST.toml,README.md}   for each bundle in the run's bundle set
#   BUILD-SOURCE.json                    (the run's own manifest.json: commit, bundle set, ref, run id, hashes)
#   SHA256SUMS                           (every file above)
# The binaries are checked against the hashes the run recorded in its manifest, the manifest's run id must be
# the run asked for, and the bundle state is unpacked into a clean checkout of exactly the run's commit.
#
# --release-tag stages a published release instead of the run's development-signed bundles, without touching
# any key: share/ryeos is the release's officially signed bundles archive for the run's bundle set, verified and
# laid out by scripts/release/materialize-release-bundles.sh (checksum, path safety, private-key scan, official
# publisher on every trust document); bin/ryeos and bin/ryeosd come from the release's node archive after its
# checksum; the run supplies only the binaries a release does not ship (lillux, the set's host-support
# binaries), installed by name; any other binary in the run is refused. The run's commit (its manifest and its
# head sha, which must agree) must be the commit origin's tag names; a local tag of that name pointing elsewhere
# is refused. BUILD-SOURCE.json records under "release" the tag, both archive digests and each run-sourced
# binary's digest.
# Limit: the .sha256 files come from the same release as the archives, so ryeos and ryeosd rest on the
# repository's release custody, not on a signature checked here. The bundles rest on the official publisher
# signatures `ryeos init` checks when the node is initialised without development trust (--no-dev-trust).
set -euo pipefail
# The checkout this helper lives in; the build's commit is checked out from it.
REPO="$(cd "$(dirname "$0")/../../../../../.." && pwd)"
GH_REPO=leolilley/ryeos
BASE=/var/tmp/ryeos-rm   # on the root disk: /home is short of room; the wrapper requires it owned by leo, mode 0755
usage="usage: fetch-ci-build.sh <run-id> <stage-id> [--release-tag v<version>]"
run=${1:?$usage}; id=${2:?$usage}; shift 2
tag=""
case "${1:-}" in
  "") ;;
  --release-tag) tag=${2:?$usage}; [ "$#" -eq 2 ] || { echo "$usage" >&2; exit 2; } ;;
  *) echo "$usage" >&2; exit 2 ;;
esac
if [ -n "$tag" ]; then
  case "$tag" in v[0-9]*) ;; *) echo "release tag must be v<version>" >&2; exit 2;; esac
  case "${tag#v}" in *[!0-9A-Za-z.-]*) echo "bad release tag: $tag" >&2; exit 2;; esac
fi
case "$run" in ""|*[!0-9]*) echo "run id must be a number" >&2; exit 2;; esac
case "$id" in ""|*[!a-z0-9-]*|-*|*-|[0-9]*) echo "bad stage id: lowercase letter, then letters, digits or dashes" >&2; exit 2;; esac
[ "${#id}" -ge 2 ] && [ "${#id}" -le 32 ] || { echo "stage id must be 2 to 32 characters" >&2; exit 2; }
dst=$BASE/stage/$id
[ ! -e "$dst" ] || { echo "$dst exists; a stage id is never reused" >&2; exit 2; }
install -d -m 0755 "$BASE" "$BASE/stage"
work=$(mktemp -d "$BASE/fetch.XXXXXXXX")
src=$work/src
cleanup() { git -C "$REPO" worktree remove --force "$src" >/dev/null 2>&1 || true; rm -rf "$work"; }
trap cleanup EXIT

conclusion=$(gh run view "$run" --repo "$GH_REPO" --json conclusion,workflowName -q '.workflowName+"|"+.conclusion')
[ "$conclusion" = "Remote node build|success" ] || { echo "run $run is not a successful Remote node build ($conclusion)" >&2; exit 2; }
head_sha=$(gh run view "$run" --repo "$GH_REPO" --json headSha -q .headSha)
gh run download "$run" --repo "$GH_REPO" -D "$work/dl"
mapfile -t archives < <(find "$work/dl" -type f -name 'ryeos-node-*.tar.zst')
[ "${#archives[@]}" -eq 1 ] || { echo "expected exactly one ryeos-node-*.tar.zst in run $run, found ${#archives[@]}" >&2; exit 2; }
mkdir "$work/x"; tar --zstd -xf "${archives[0]}" -C "$work/x"
m=$work/x/manifest.json
[ "$(jq -r .run_id "$m")" = "$run" ] || { echo "the artifact's manifest names another run" >&2; exit 2; }
commit=$(jq -r .commit "$m"); set=$(jq -r .bundle_set "$m")
case "$commit" in *[!0-9a-f]*|"") echo "bad commit in manifest" >&2; exit 2;; esac
[ "$commit" = "$head_sha" ] || { echo "the artifact's manifest names commit $commit, but run $run built $head_sha" >&2; exit 2; }
# Every shipped binary must be listed in the manifest with the hash it has now, and nothing may be unlisted.
jq -r '.binaries | to_entries[] | "\(.value)  \(.key)"' "$m" | sort -k2 > "$work/want"
( cd "$work/x/target/release" && sha256sum -- * | sort -k2 ) > "$work/got"
cmp -s "$work/want" "$work/got" || { echo "the binaries do not match the hashes the run recorded" >&2; exit 2; }

# A clean checkout of exactly that commit, with the run's populated bundle state on top.
git -C "$REPO" fetch -q origin "$commit" 2>/dev/null || git -C "$REPO" fetch -q origin
git -C "$REPO" worktree add -q --detach "$src" "$commit"
# shellcheck disable=SC1091
source "$src/scripts/pkg/bundle-sets.sh"
mapfile -t names < <(ryeos_bundle_set_names "$set")
[ "${#names[@]}" -gt 0 ] || { echo "unknown bundle set: $set" >&2; exit 2; }

out=$work/stage; mkdir -p "$out/bin"
cp "$m" "$out/BUILD-SOURCE.json"
if [ -n "$tag" ]; then
  version=${tag#v}
  # The tag's commit as origin names it: the peeled entry of an annotated tag, else the tag itself.
  remote=$(git -C "$REPO" ls-remote origin "refs/tags/$tag" "refs/tags/$tag^{}")
  tag_commit=$(awk -v t="refs/tags/$tag^{}" '$2==t{print $1}' <<<"$remote")
  [ -n "$tag_commit" ] || tag_commit=$(awk -v t="refs/tags/$tag" '$2==t{print $1}' <<<"$remote")
  [ -n "$tag_commit" ] || { echo "origin has no tag $tag" >&2; exit 2; }
  if local_commit=$(git -C "$REPO" rev-parse -q --verify "refs/tags/$tag^{commit}"); then
    [ "$local_commit" = "$tag_commit" ] || { echo "the local tag $tag ($local_commit) differs from origin's ($tag_commit)" >&2; exit 2; }
  fi
  [ "$tag_commit" = "$commit" ] || { echo "run $run built $commit, but origin's $tag is $tag_commit" >&2; exit 2; }
  # From the run, only what a release does not ship, by name; anything else it ships is refused.
  mapfile -t support < <(ryeos_bundle_set_host_support_bins "$set")
  run_bins=()
  for bin in "$work/x/target/release"/*; do
    b=$(basename "$bin")
    case " ryeos ryeosd " in *" $b "*) continue ;; esac
    if [ "$b" = lillux ] || printf '%s\n' "${support[@]}" | grep -qxF -- "$b"; then
      run_bins+=("$b")
    else
      echo "run $run ships $b, which a release-tag stage does not take from a run" >&2; exit 2
    fi
  done
  for b in "${run_bins[@]}"; do install -m 0755 "$work/x/target/release/$b" "$out/bin/$b"; done
  rel=$work/release; mkdir "$rel"
  bundles_archive=ryeos-bundles-$version-x86_64.tar.gz
  node_archive=ryeos-node-$version-x86_64-unknown-linux-gnu.tar.gz
  gh release download "$tag" --repo "$GH_REPO" -D "$rel" \
    -p "$bundles_archive" -p "$bundles_archive.sha256" -p "$node_archive" -p "$node_archive.sha256"
  ( cd "$rel" && sha256sum --check --quiet "$node_archive.sha256" )
  node_root=ryeos-node-$version-x86_64-unknown-linux-gnu
  listing=$(printf '%s\n' "$node_root/" "$node_root/LICENSE" "$node_root/bin/" "$node_root/bin/ryeos" "$node_root/bin/ryeosd")
  [ "$(tar -tzf "$rel/$node_archive" | LC_ALL=C sort)" = "$(LC_ALL=C sort <<<"$listing")" ] \
    || { echo "the release's node archive has unexpected contents" >&2; exit 2; }
  mkdir "$rel/node"; tar --no-same-owner -xzf "$rel/$node_archive" -C "$rel/node"
  install -m 0755 "$rel/node/$node_root/bin/ryeos" "$rel/node/$node_root/bin/ryeosd" -t "$out/bin"
  # Verifies the archive in full and refuses any trust document that does not name the official publisher.
  "$src/scripts/release/materialize-release-bundles.sh" --version "$version" \
    --archive "$rel/$bundles_archive" --checksum "$rel/$bundles_archive.sha256" \
    --set "$set" --output "$out/share/ryeos" >/dev/null
  run_digests=$( (cd "$out/bin" && for b in "${run_bins[@]}"; do sha256sum -- "$b"; done) \
    | jq -R -s 'split("\n") | map(select(length > 0) | split("  ") | {(.[1]): .[0]}) | add // {}')
  jq --arg tag "$tag" --arg bundles "$(cut -d' ' -f1 "$rel/$bundles_archive.sha256")" \
    --arg node "$(cut -d' ' -f1 "$rel/$node_archive.sha256")" --argjson run_bins "$run_digests" \
    '. + {release: {tag: $tag, bundles_archive_sha256: $bundles, node_archive_sha256: $node, run_binaries_sha256: $run_bins}}' \
    "$m" > "$out/BUILD-SOURCE.json"
else
install -m 0755 "$work/x/target/release"/* -t "$out/bin"
( cd "$src" && ./scripts/ci/unpack-bundle-state.sh "$work/x/bundle-state.tar.zst" )
mkdir -p "$out/share/ryeos"
[ -d "$src/bundles/.ryeos" ] && [ ! -L "$src/bundles/.ryeos" ] || { echo "missing source-root seed data bundles/.ryeos" >&2; exit 2; }
cp -a "$src/bundles/.ryeos" "$out/share/ryeos/.ryeos"
for name in "${names[@]}"; do
  b=$src/bundles/$name
  [ -d "$b/.ryeos" ] || { echo "missing bundles/$name/.ryeos" >&2; exit 2; }
  mkdir -p "$out/share/ryeos/$name"
  cp -a "$b/.ryeos" "$out/share/ryeos/$name/.ryeos"
  [ -d "$b/specs" ] && [ ! -L "$b/specs" ] && cp -a "$b/specs" "$out/share/ryeos/$name/specs"
  [ -f "$b/PUBLISHER_TRUST.toml" ] && install -m 0644 "$b/PUBLISHER_TRUST.toml" "$out/share/ryeos/$name/PUBLISHER_TRUST.toml"
  [ -f "$b/README.md" ] && install -m 0644 "$b/README.md" "$out/share/ryeos/$name/README.md"
done
fi
odd=$(find "$out" ! -type f ! -type d -print -quit)
[ -z "$odd" ] || { echo "the staged tree holds something that is not a plain file or directory: $odd" >&2; exit 2; }
( cd "$out" && find . -type f ! -name SHA256SUMS | sed 's|^\./||' | LC_ALL=C sort | xargs -d '\n' sha256sum -- ) > "$out/SHA256SUMS"
mkdir -p "$BASE/stage"; mv "$out" "$dst"
echo "staged run $run (commit ${commit:0:12}, set $set${tag:+, bundles and node pair from release $tag}) at $dst"
echo "  files: $(find "$dst" -type f | wc -l)   size: $(du -sh "$dst" | cut -f1)   sums: $(sha256sum "$dst/SHA256SUMS" | cut -c1-16)"
echo "install it with: sudo -n /usr/local/sbin/ryeos-rm-node install <track> $id"
