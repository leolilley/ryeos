#!/usr/bin/env bash
# ryeos:signed:2026-12-25T11:16:06Z:822954b472ed654b78daba9a134c81c590be022bc00b25723f9fb2db103dc2f3:ed25519.IbCRPCgO1PDoNWYLpxLI9EIRAJ8W2tPr3BXf9YYdVdC49SJ3Lqpxpx0syiu+8ldP6kXciBJVlG5ptpI9mNYHCw==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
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
# Then, with node 1 stopped, the stopped-node acts still work:
#   4. `ryeos authorize-client --custody file` authorizes a new client key;
#   5. `ryeos admission-token` mints an admission token for a role;
# and after node 1 starts again:
#   6. `ryeos admission claim` with that token admits the key (a claim by
#      token).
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
node_work="${NODE_PROOF_1_WORK:?NODE_PROOF_1_WORK is not set}"
here="$(cd "$(dirname "$0")" && pwd)"
transcript="$logs/ar49-cli-acts.txt"
: >"$transcript"

note() { printf '%s\n' "$*" | tee -a "$transcript"; }
failed=0
pass() { note "PASS $*"; }
fail_check() { note "FAIL $*"; failed=1; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
app_root="$root1"
# shellcheck source=../lib/member.sh
. "$here/../lib/member.sh"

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
printf 'name: ar49-cli-acts-proof\n' >"$project/.ryeos/manifest.yaml"
rc=0
(cd "$project" && RYEOS_APP_ROOT="$root1" timeout 300 "$ryeos" --project "$project" endorse --standing --kind knowledge --lifetime-secs 3600 \
    >"$work/out" 2>"$work/err" </dev/null) || rc=$?
if ((rc == 0)); then
    pass "3. ryeos endorse succeeded: $(detail)"
else
    fail_check "3. ryeos endorse $(detail)"
fi

# 4 to 6. Stopped-node acts, then a claim by token on the started node.
"$here/../lib/node-stop.sh" --work "$node_work" >"$work/stop.log" 2>&1 \
    || { note "FAIL setup: node 1 did not stop: $(tail -c 400 "$work/stop.log")"; exit 1; }
member_role "ryeos.execute.service.threads/get" >/dev/null 2>"$work/role.err" \
    || { note "FAIL setup: member role: $(tail -c 400 "$work/role.err")"; exit 1; }
log_member_role || exit 1
# The role is a logged act only once the node starts and applies it; a stopped
# node reads roles that are already logged, so start and stop it once more.
"$here/../lib/node-start.sh" --work "$node_work" >"$work/start-role.log" 2>&1 \
    || { note "FAIL setup: node 1 did not start with the member role: $(tail -c 600 "$work/start-role.log")"; exit 1; }
"$here/../lib/node-stop.sh" --work "$node_work" >"$work/stop-role.log" 2>&1 \
    || { note "FAIL setup: node 1 did not stop again: $(tail -c 400 "$work/stop-role.log")"; exit 1; }
openssl genpkey -algorithm ed25519 -out "$work/stopped.pem" 2>/dev/null
chmod 600 "$work/stopped.pem"
stopped_b64="$(openssl pkey -in "$work/stopped.pem" -pubout -outform DER 2>/dev/null | tail -c 32 | base64 -w0)"
on "$root1" authorize-client --custody file --public-key "$stopped_b64" \
    --scopes "ryeos.execute.service.threads/get" --label ar49-stopped-node
if ((rc == 0)); then
    pass "4. stopped-node ryeos authorize-client succeeded: $(detail)"
else
    fail_check "4. stopped-node ryeos authorize-client $(detail)"
fi
on "$root1" admission-token --class local_client --role member \
    --scopes "ryeos.execute.service.threads/get" --label ar49-token --ttl-secs 600
if ((rc == 0)); then
    cp "$work/out" "$work/token.json"
    pass "5. stopped-node ryeos admission-token succeeded: $(detail | cut -c1-120)"
else
    fail_check "5. stopped-node ryeos admission-token $(detail)"
fi
"$here/../lib/node-start.sh" --work "$node_work" >"$work/start.log" 2>&1 \
    || { note "FAIL setup: node 1 did not start again: $(tail -c 600 "$work/start.log")"; exit 1; }
if [[ -s "$work/token.json" ]]; then
    openssl genpkey -algorithm ed25519 -out "$work/claimer.pem" 2>/dev/null
    chmod 600 "$work/claimer.pem"
    rc=0
    RYEOS_APP_ROOT="$root1" RYEOS_CLIENT_KEY="$work/claimer.pem" timeout 120 "$ryeos" admission claim \
        --token-file "$work/token.json" --custody file >"$work/out" 2>"$work/err" </dev/null || rc=$?
    if ((rc == 0)); then
        pass "6. ryeos admission claim by token succeeded: $(detail | cut -c1-200)"
    else
        fail_check "6. ryeos admission claim $(detail)"
    fi
else
    fail_check "6. no token to claim"
fi

if ((failed)); then
    note "ar49 cli acts proof FAILED"
    exit 1
fi
note "ar49 cli acts proof PASSED"
