#!/usr/bin/env bash
# ryeos:signed:2026-12-25T07:48:45Z:80e239e22ef78b96c97445b4e0b03f9e865a18df08604ba85842b38520c526a4:ed25519.Nk5OhTzQlzVnx2PM51HjLCO566fwG/7lFVv0SJwsJUcuq8JWC8ZtzV6dnZdxk5NaDgbAOS1N0913KymgMN2ZDg==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no ryeos authority.
#
# The person's own commands still work: the shipped command line, run as the
# operator against a real node over its operator socket, is the person's own
# request for acts that a run cannot make (the services state
# `requires_fresh_act`). Each is run for real and must succeed:
#   1. `ryeos renew-key`: a key node 1 authorized is renewed;
#   2. `ryeos remote configure`: node 1 pins node 2 from node 2's signed
#      descriptor (a remote act);
#   3. `ryeos endorse --standing`: the operator endorses a kind of item in a
#      project (an endorsement act).
#
# Reads NODE_PROOF_NODES (at least 2), NODE_PROOF_<n>_BIND,
# NODE_PROOF_<n>_APP_ROOT, NODE_PROOF_RYEOS and NODE_PROOF_LOGS. Writes its
# transcript to $NODE_PROOF_LOGS/ar49-cli-acts.txt.

set -euo pipefail
export LC_ALL=C

nodes="${NODE_PROOF_NODES:?NODE_PROOF_NODES is not set}"
ryeos="${NODE_PROOF_RYEOS:?NODE_PROOF_RYEOS is not set}"
logs="${NODE_PROOF_LOGS:?NODE_PROOF_LOGS is not set}"
[[ "$nodes" =~ ^[1-9][0-9]*$ ]] || { printf 'NODE_PROOF_NODES must be a whole number\n' >&2; exit 2; }
((nodes >= 2)) || { printf 'this proof needs two nodes; NODE_PROOF_NODES is %s\n' "$nodes" >&2; exit 2; }
[[ -x "$ryeos" ]] || { printf 'no ryeos binary at %s\n' "$ryeos" >&2; exit 2; }
bind2="${NODE_PROOF_2_BIND:?NODE_PROOF_2_BIND is not set}"
root1="${NODE_PROOF_1_APP_ROOT:?NODE_PROOF_1_APP_ROOT is not set}"
root2="${NODE_PROOF_2_APP_ROOT:?NODE_PROOF_2_APP_ROOT is not set}"
transcript="$logs/ar49-cli-acts.txt"
: >"$transcript"

note() { printf '%s\n' "$*" | tee -a "$transcript"; }
failed=0
pass() { note "PASS $*"; }
fail_check() { note "FAIL $*"; failed=1; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# on NODE-ROOT ARGS...: the CLI as NODE-ROOT's operator; stdout to $work/out,
# stderr to $work/err, the exit status in $rc.
rc=0
on() {
    local root="$1"
    shift
    rc=0
    RYEOS_APP_ROOT="$root" timeout 300 "$ryeos" "$@" >"$work/out" 2>"$work/err" </dev/null || rc=$?
}
detail() { printf 'exit %s: %s %s' "$rc" "$(tr -d '\n' <"$work/out" | cut -c1-240)" "$(tail -c 300 "$work/err" | tr -d '\n')"; }
public_field() { curl -fsS "http://$1/public-key" | python3 -I -c 'import json,sys; print(json.load(sys.stdin)[sys.argv[1]])' "$2"; }

note "ar49 cli acts: renew-key, remote configure and endorse, as the operator, over the operator socket"
note "commit: $(git -C "$(dirname "$0")" rev-parse HEAD); run: ${GITHUB_RUN_ID:-local}/${GITHUB_RUN_ATTEMPT:-1}"

# 1. renew-key: authorize a key on node 1, then renew its grant.
openssl genpkey -algorithm ed25519 -out "$work/renewed.pem" 2>/dev/null
chmod 600 "$work/renewed.pem"
public_b64="$(openssl pkey -in "$work/renewed.pem" -pubout -outform DER 2>/dev/null | tail -c 32 | base64 -w0)"
fp="$(openssl pkey -in "$work/renewed.pem" -pubout -outform DER 2>/dev/null | tail -c 32 | sha256sum | cut -c1-64)"
on "$root1" authorize-client --custody file --public-key "$public_b64" \
    --scopes "ryeos.execute.service.threads/get" --label ar49-cli-acts
((rc == 0)) || { note "FAIL setup: authorize-client $(detail)"; exit 1; }
on "$root1" renew-key --fingerprint "$fp" --lifetime-secs 7200
if ((rc == 0)); then
    pass "1. ryeos renew-key succeeded: $(detail)"
else
    fail_check "1. ryeos renew-key $(detail)"
fi

# 2. remote configure: pin node 2 from its signed descriptor.
fp2="$(public_field "$bind2" fingerprint)" || { note "FAIL setup: node 2 serves no /public-key"; exit 1; }
on "$root2" execute service:remote/descriptor --no-project --no-stream \
    --input "$(python3 -I -c 'import json,sys; print(json.dumps({"name": sys.argv[1], "url": "http://" + sys.argv[2]}))' ar49-remote "$bind2")"
((rc == 0)) || { note "FAIL setup: node 2's descriptor $(detail)"; exit 1; }
python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); d=d.get("result", d); sys.stdout.write(d["yaml"])' "$work/out" >"$work/descriptor.yaml" \
    || { note "FAIL setup: node 2's descriptor answer carries no yaml"; exit 1; }
chmod 0644 "$work/descriptor.yaml"
on "$root1" remote configure ar49-remote --url "http://$bind2" --descriptor "$work/descriptor.yaml" --expect-fingerprint "$fp2"
if ((rc == 0)); then
    pass "2. ryeos remote configure succeeded: $(detail)"
else
    fail_check "2. ryeos remote configure $(detail)"
fi

# 3. endorse: the operator endorses a kind of item in a project.
project="$work/project"
mkdir -p "$project/.ryeos"
printf 'name: ar49-cli-acts-proof\nversion: "0.1.0"\n' >"$project/.ryeos/manifest.source.yaml"
rc=0
(cd "$project" && RYEOS_APP_ROOT="$root1" timeout 300 "$ryeos" --project "$project" endorse --standing --kind knowledge --lifetime-secs 3600 \
    >"$work/out" 2>"$work/err" </dev/null) || rc=$?
if ((rc == 0)); then
    pass "3. ryeos endorse succeeded: $(detail)"
else
    fail_check "3. ryeos endorse $(detail)"
fi

if ((failed)); then
    note "ar49 cli acts proof FAILED"
    exit 1
fi
note "ar49 cli acts proof PASSED"
