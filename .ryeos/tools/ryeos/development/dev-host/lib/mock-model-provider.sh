#!/usr/bin/env bash
# ryeos:signed:2026-12-06T11:11:07Z:89132a4991960cdc8cd92b99d641f754981ea0ae3946eb7f8f355982ff531566:/LKK2Ib/eysL/YMeO7fMdhUkBAe8B3EYgHtt2lMAjwZl2stI2Mf6rzfc17EXUcGi6aFWTEixhEhev0JQnB/cBg==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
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
#                       the track's row must say yes in its Throwaway cell or in its
#                       Mock model cell
#     --script FILE     the stub's scripted replies (YAML or JSON), set by the caller
#     --record FILE     the stub appends every request it receives here, one JSON line each
#     --name ID         the provider id and bundle name (default mock-tariff)
#     --model NAME      the one model it serves (default mock-model)
#     --port N          bind this loopback port (default: a free one, never 8000)
#     --core-tools PATH ryeos-core-tools (default: the one in the track's /opt install);
#                       it generates the signed bundle manifest
#     --down            stop the stub this helper started for the track (pid in state.json)
#     --bundle-only     write and sign the provider bundle and the state file, and
#                       start nothing and touch no node
#
# It picks a free loopback port, writes <node-root>/<track>/mock-provider/state.json
# ({"port", "base_url", "bundle_dir", "name", "model"}) and a signed local bundle
# under <node-root>/<track>/mock-provider/bundle holding one provider record:
# remote_http to the stub, no credential, a signed spend tariff, and setup_tiers,
# so `ryeos setup` lists it as a tier. The provider record carries no routing;
# `ryeos setup` writes the node's route. It refuses unless the track's node
# table row says yes in its Throwaway cell or in its Mock model cell (a node
# that is not a throwaway but must record with the mock), so it never writes a
# provider into a node the table does not name for it.
#
# Without --bundle-only it then, against the track's node installed by rm-node-up:
# generates the signed manifest (ryeos-core-tools manifest-sign, signing key =
# the dev publisher key in a scratch app root), stops the node if it runs,
# installs the bundle with the node's own `bundle install` (--replace when it is
# already installed), starts ryeos-chat-stub from the track's bin/ on the picked
# port with --script and --record, starts the node again, and prints the state
# file path. Run `ryeos setup` afterwards: the provider is then a setup tier.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=rm-node-table.sh
. "$here/rm-node-table.sh"

usage() { sed -n '/^#   mock-model-provider.sh/,/^# provider into a node the table does not name for it/p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
[[ $# -ge 1 ]] || usage
track=$1; shift
node_root= node_table= script= record= name=mock-tariff model=mock-model port= bundle_only=0 core_tools= down=0
while [[ $# -gt 0 ]]; do
    case $1 in
        --node-root) node_root=${2:?}; shift 2 ;;
        --node-table) node_table=${2:?}; shift 2 ;;
        --script) script=${2:?}; shift 2 ;;
        --record) record=${2:?}; shift 2 ;;
        --name) name=${2:?}; shift 2 ;;
        --model) model=${2:?}; shift 2 ;;
        --port) port=${2:?}; shift 2 ;;
        --core-tools) core_tools=${2:?}; shift 2 ;;
        --down) down=1; shift ;;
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
[[ $down == 1 || ( -n $script && -n $record ) ]] || fail "--script FILE and --record FILE are required"
private_file "mock-model-provider: --node-table" "$node_table" || exit 2
throwaway="$(node_table_cell "$node_table" "$track" "Throwaway")" || fail "refusing: track $track has no usable row in the node table" 3
mock_cell="$(node_table_cell "$node_table" "$track" "Mock model")" || fail "refusing: track $track has no usable row in the node table" 3
[[ $throwaway == yes || $mock_cell == yes ]] || fail "refusing: the node table row for $track says yes in neither its Throwaway cell nor its Mock model cell" 3
track_dir="$node_root/$track"
[[ -d $track_dir ]] || fail "no folder for track $track under $node_root" 3
if [[ $down == 1 ]]; then
    state_file="$track_dir/mock-provider/state.json"
    [[ -f $state_file ]] || fail "no state file for $track: $state_file" 3
    pid="$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1])).get("stub_pid", ""))' "$state_file")"
    if [[ -n $pid ]] && kill -0 "$pid" 2>/dev/null && grep -q ryeos-chat-stub "/proc/$pid/cmdline" 2>/dev/null; then
        kill "$pid"
        echo "mock-model-provider[$track]: stopped the stub (pid $pid)"
    else
        echo "mock-model-provider[$track]: no running stub recorded"
    fi
    exit 0
fi
[[ -f $script ]] || fail "no script file: $script"

previous_port=
if [[ -f $track_dir/mock-provider/state.json ]]; then
    previous_port="$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1])).get("port", ""))' "$track_dir/mock-provider/state.json" 2>/dev/null || true)"
fi
if [[ -z $port ]]; then
    # A second run never reuses the port the first one recorded.
    for _ in $(seq 1 20); do
        port="$(python3 -I -c 'import socket
s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')"
        [[ $port != "$previous_port" ]] && break
    done
    [[ $port != "$previous_port" ]] || fail "could not pick a free port other than the previous run's: $port"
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
        schema_version: 2
        unit: usd
        pricing_generation: mock-2026-12
        input_per_million: "1"
        output_per_million: "2"
        covered_dimensions: [input_tokens, output_tokens]
pricing:
  unit: usd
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
if [[ $bundle_only == 1 && -z $core_tools ]]; then echo "$state_dir/state.json"; exit 0; fi

install_dir="/opt/ryeos-rm-$track"
ryeos="$install_dir/bin/ryeos"
app_root="$track_dir/app"
log="$track_dir/lifecycle.log"
[[ -f $log && -x $ryeos ]] || fail "$track is not a node installed by rm-node-up" 2
mark() { printf '%s %s\n' "$(date -u +%FT%TZ)" "$1" >> "$log"; echo "mock-model-provider[$track]: $1"; }
if [[ -z $core_tools ]]; then
    core_tools="$(find "$install_dir" -name ryeos-core-tools -type f -perm -u+x 2>/dev/null | head -n1)"
fi
[[ -n $core_tools && -x $core_tools ]] || fail "no ryeos-core-tools found under $install_dir (pass --core-tools PATH)" 2

# The manifest is signed with the dev publisher key, which the node's trust
# registry holds for a development-set node: a scratch app root carries it as
# the signing key, as populate-bundles does.
scratch="$(mktemp -d)"; trap 'rm -rf "$scratch"' EXIT
mkdir -p "$scratch/.ryeos/node/operator/signing"
cp "$repo/.dev-keys/PUBLISHER_DEV.pem" "$scratch/.ryeos/node/operator/signing/private_key.pem"
chmod 0600 "$scratch/.ryeos/node/operator/signing/private_key.pem"
RYEOS_APP_ROOT="$scratch" "$core_tools" manifest-sign "$bundle_dir" >/dev/null
mark "mock bundle manifest signed ($name)"
if [[ $bundle_only == 1 ]]; then echo "$state_dir/state.json"; exit 0; fi

export RYEOS_APP_ROOT="$app_root"
unset RYEOS_CLIENT_KEY || true
status="$("$ryeos" node status --app-root "$app_root" 2>&1)" || true
if head -n1 <<<"$status" | grep -q '^running'; then
    "$ryeos" stop --app-root "$app_root"
    mark "node stopped for the bundle install"
fi
if [[ -e $app_root/.ryeos/node/bundles/$name.yaml ]]; then
    "$ryeos" bundle install "$name" "$bundle_dir" --replace
else
    "$ryeos" bundle install "$name" "$bundle_dir"
fi
mark "mock bundle installed ($name)"

stub="$install_dir/bin/ryeos-chat-stub"
[[ -x $stub ]] || fail "the build has no $stub (dispatch the node build with extra_bins=ryeos-chat-stub)" 2
setsid "$stub" "$script" --port "$port" --record "$record" >"$state_dir/stub.log" 2>&1 &
stub_pid=$!
for _ in $(seq 1 50); do
    python3 -I -c 'import socket,sys; s=socket.socket(); s.settimeout(0.2); sys.exit(0 if s.connect_ex(("127.0.0.1", int(sys.argv[1]))) == 0 else 1)' "$port" && break
    sleep 0.1
done
kill -0 "$stub_pid" 2>/dev/null || fail "the stub did not stay up: $(tail -n 3 "$state_dir/stub.log")" 1
python3 -I - "$state_dir/state.json" "$stub_pid" <<'PY'
import json, sys
path, pid = sys.argv[1:3]
state = json.load(open(path))
state["stub_pid"] = int(pid)
json.dump(state, open(path, "w"))
PY
mark "stub listening on 127.0.0.1:$port (pid $stub_pid)"

"$ryeos" node allow-restart --app-root "$app_root" || true
"$ryeos" start --app-root "$app_root"
mark "node started with the mock provider"
echo "$state_dir/state.json"
