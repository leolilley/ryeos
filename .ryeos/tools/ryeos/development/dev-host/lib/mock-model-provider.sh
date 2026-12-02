#!/usr/bin/env bash
# ryeos:signed:2026-12-02T13:39:51Z:5fe31733a54bdff24c9636ec3c22b3fd01c7fce2bb4347747e2e91622459b1b5:fy5LgeVJgVp8OchL8KoWpqWEOReANwCzNBv+C5jeUWdUZwkRrD1D7PBHntY5ro174yKx6GubE8Nv1YoQBZqBBg==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked host helper in the development bundle; lib/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# mock-model-provider.sh: a scripted model provider with a spend tariff for a
# throwaway roadmap node.
#
#   mock-model-provider.sh <track> --node-root DIR --node-table PATH --script FILE --record FILE [options]
#     --node-root DIR   the directory that holds each track's folder (required)
#     --node-table PATH the node table (required): an absolute path to a file you own;
#                       the track's row must say yes in its Throwaway cell
#     --script FILE     the stub's scripted replies (YAML or JSON), set by the caller
#     --record FILE     the stub appends every request it receives here, one JSON line each
#     --name ID         the provider id and bundle name (default mock-tariff)
#     --model NAME      the one model it serves (default mock-model)
#     --port N          bind this loopback port (default: a free one, never 8000)
#     --bundle-only     write and sign the provider bundle and the state file, and
#                       start nothing and touch no node
#
# It picks a free loopback port, writes <node-root>/<track>/mock-provider/state.json
# ({"port", "base_url", "bundle_dir", "name", "model"}) and a signed local bundle
# under <node-root>/<track>/mock-provider/bundle holding one provider record:
# remote_http to the stub, no credential, a signed spend tariff, and setup_tiers,
# so `ryeos setup` lists it as a tier. The provider record carries no routing;
# `ryeos setup` writes the node's route. It refuses unless the track's node
# table row says yes in its Throwaway cell, so it never writes a provider into
# a node that is not a throwaway.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=rm-node-table.sh
. "$here/rm-node-table.sh"

usage() { sed -n '/^#   mock-model-provider.sh/,/^# a node that is not a throwaway/p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
[[ $# -ge 1 ]] || usage
track=$1; shift
node_root= node_table= script= record= name=mock-tariff model=mock-model port= bundle_only=0
while [[ $# -gt 0 ]]; do
    case $1 in
        --node-root) node_root=${2:?}; shift 2 ;;
        --node-table) node_table=${2:?}; shift 2 ;;
        --script) script=${2:?}; shift 2 ;;
        --record) record=${2:?}; shift 2 ;;
        --name) name=${2:?}; shift 2 ;;
        --model) model=${2:?}; shift 2 ;;
        --port) port=${2:?}; shift 2 ;;
        --bundle-only) bundle_only=1; shift ;;
        *) usage ;;
    esac
done
fail() { echo "mock-model-provider: $1" >&2; exit "${2:-2}"; }
[[ $track =~ ^[a-z][a-z0-9-]{0,30}[a-z0-9]$ && $track != stage ]] || fail "bad track name: $track"
[[ $name =~ ^[a-z][a-z0-9_-]{0,62}[a-z0-9]$ ]] || fail "bad provider id: $name"
[[ $model =~ ^[A-Za-z0-9._-]{1,64}$ ]] || fail "bad model name: $model"
[[ -n $node_root ]] || fail "--node-root DIR is required"
[[ -n $node_table ]] || fail "--node-table PATH is required: the node table that records each track"
[[ -n $script && -n $record ]] || fail "--script FILE and --record FILE are required"
private_file "mock-model-provider: --node-table" "$node_table" || exit 2
throwaway="$(node_table_cell "$node_table" "$track" "Throwaway")" || fail "refusing: track $track has no usable row in the node table" 3
[[ $throwaway == yes ]] || fail "refusing: the node table row for $track does not say yes in its Throwaway cell" 3
track_dir="$node_root/$track"
[[ -d $track_dir ]] || fail "no folder for track $track under $node_root" 3
[[ -f $script ]] || fail "no script file: $script"

if [[ -z $port ]]; then
    port="$(python3 -I -c 'import socket
s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')"
fi
[[ $port =~ ^[0-9]+$ ]] && (( port >= 1024 && port <= 65535 && port != 8000 )) || fail "the port must be 1024-65535 and not 8000: $port"

state_dir="$track_dir/mock-provider"
bundle_dir="$state_dir/bundle"
config_dir="$bundle_dir/.ryeos/config/ryeos-runtime/model-providers"
rm -rf "$bundle_dir"
mkdir -p "$config_dir"

cat >"$bundle_dir/.ryeos/manifest.source.yaml" <<EOF
name: $name
version: "0.1.0"
description: "A scripted model provider with a spend tariff for a throwaway node"
requires_kinds:
  - config
uses_kinds: []
EOF

# The provider record is the shipped no-credential local-openai record with
# the base URL, a usage mapping and a signed spend tariff, so it validates as
# the shipped providers do.
repo="$(cd "$here/../../../../../.." && pwd)"
python3 -I - "$repo/bundles/directive/.ryeos/config/ryeos-runtime/model-providers/local-openai.yaml" "$config_dir/$name.yaml" "$port" "$model" <<'PY'
import sys
source, target, port, model = sys.argv[1:5]
lines = [l for l in open(source, encoding="utf-8").read().split("\n") if not l.startswith("# ryeos:signed:")]
head = []
for line in lines:
    if line.startswith("# Local open-weights models are free to run"):
        break
    head.append(line)
text = "\n".join(head)
assert text.count('base_url: "http://127.0.0.1:8000/v1"') == 1
text = text.replace('base_url: "http://127.0.0.1:8000/v1"', f'base_url: "http://127.0.0.1:{port}/v1"')
assert text.count("\nschemas:\n") == 1 and text.count("    metadata:\n") == 1
text = text.replace("\nschemas:\n", "\nschemas:\n  accounting: {require_usage: true}\n", 1)
text = text.replace(
    "    metadata:\n",
    "    metadata:\n      usage:\n        path: usage\n        input_tokens_path: prompt_tokens\n        output_tokens_path: completion_tokens\n        aggregation: latest_snapshot\n",
    1,
)
tail = f"""
profiles:
  - name: {model}
    match: ["{model}"]
    spend_authority:
      billing_principal: mock-provider-account
      credential_authority_generation: gen-1
      pricing_contract_subject: mock-tariff-2026-12
      tariff:
        schema_version: 1
        currency: usd
        pricing_generation: mock-2026-12
        input_per_million: "1"
        output_per_million: "2"
        covered_dimensions: [input_tokens, output_tokens]
pricing:
  models:
    {model}:
      input_per_million: "1"
      output_per_million: "2"
setup_tiers:
  general: {model}
  high: {model}
extra:
  stream_url: "/chat/completions"
  setup:
    display_name: Mock tariff provider
    priority: 99
    credential: null
    models:
      - {{name: {model}, display_name: Mock model, context_window: 32000}}
"""
open(target, "w", encoding="utf-8").write(text.rstrip("\n") + "\n" + tail)
PY

"$here/../../maintainer/lib/sign-dev.sh" "$config_dir/$name.yaml" "$bundle_dir/.ryeos/manifest.source.yaml" >/dev/null

python3 -I - "$state_dir/state.json" "$port" "$bundle_dir" "$name" "$model" <<'PY'
import json, sys
path, port, bundle, name, model = sys.argv[1:6]
json.dump({"port": int(port), "base_url": f"http://127.0.0.1:{port}/v1", "bundle_dir": bundle, "name": name, "model": model}, open(path, "w"))
PY
echo "$state_dir/state.json"
if [[ $bundle_only == 1 ]]; then exit 0; fi
fail "the node steps (manifest, stub, install) are not built yet: pass --bundle-only" 2
