#!/usr/bin/env bash
# ryeos:signed:2026-12-18T16:24:19Z:c2cbce0813b84392e2fb9735679a82a48e8495a99731eca63ecd929333eb4331:ed25519.7D1nPISedvnfrahLqKNSqqjabjRCUMmvHMFjSJuIA9NzJNgQQIlb+wfD22Jxh0fVoWIKHC0b3Qo3YTt/aTXHDg==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# A node's first grant comes from its genesis, and more than one identity may
# hold it. This proof brings up its own nodes with `ryeos init --holder`, so
# that genesis names two holders of the full role: the operator init makes and
# a second identity, `holder`, by its public key with custody `file`.
#
#   genesis      the record names both holders with role full and the node's
#                own key with role node-own; the grants directory holds a
#                grant for each before anything else writes one;
#   each holder  the authority answer table (authority-answer-table.sh) is
#                replayed with that holder as the full-role shape, and every
#                answer equals the table's. The table pins a principal record
#                on its node, so each holder's replay gets a fresh node of its
#                own, initialised the same way;
#   passing on   `holder` authorises a third key, stating its custody, for one
#                capability; the third key acts with it, and is refused a
#                capability it was not given.
#
# Local host class only. Reads NODE_PROOF_RYEOS_BIN, NODE_PROOF_RYEOSD_BIN,
# NODE_PROOF_PROFILE, NODE_PROOF_HOST_CLASS, NODE_PROOF_BIND_HOST,
# NODE_PROOF_NODE_MEMORY_BYTES, NODE_PROOF_CONTROLLER_RESERVE_BYTES and
# NODE_PROOF_LOGS. Writes its transcript to $NODE_PROOF_LOGS/genesis-holders.txt
# and each replay's to $NODE_PROOF_LOGS/genesis-holders-<holder>.txt.

set -euo pipefail
export LC_ALL=C

ryeos="${NODE_PROOF_RYEOS_BIN:?NODE_PROOF_RYEOS_BIN is not set}"
ryeosd="${NODE_PROOF_RYEOSD_BIN:?NODE_PROOF_RYEOSD_BIN is not set}"
profile="${NODE_PROOF_PROFILE:?NODE_PROOF_PROFILE is not set}"
host_class="${NODE_PROOF_HOST_CLASS:?NODE_PROOF_HOST_CLASS is not set}"
bind_host="${NODE_PROOF_BIND_HOST:?NODE_PROOF_BIND_HOST is not set}"
logs="${NODE_PROOF_LOGS:?NODE_PROOF_LOGS is not set}"
[[ -x "$ryeos" && -x "$ryeosd" ]] || { printf 'no ryeos or ryeosd binary\n' >&2; exit 2; }
[[ "$host_class" != hosted ]] || { printf 'genesis-holders runs in local host class only\n' >&2; exit 2; }
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(git -C "$here" rev-parse --show-toplevel)"
transcript="$logs/genesis-holders.txt"
: >"$transcript"

note() { printf '%s\n' "$*" | tee -a "$transcript"; }
failed=0
pass() { note "PASS $*"; }
fail_check() { note "FAIL $*"; failed=1; }

# The nodes live under TMPDIR, the loop volume the runner was prepared with.
work="$(mktemp -d -- "${TMPDIR:-/tmp}/genesis-holders.XXXXXX")"
nodes=()
cleanup() {
    for node_work in "${nodes[@]}"; do
        "$here/../lib/node-down.sh" --work "$node_work" --logs "$logs" >/dev/null 2>&1 || true
    done
    # A node's state can hold files its service user wrote; removing the
    # scratch tree never decides the proof's answer.
    rm -rf "$work" 2>/dev/null || sudo -n rm -rf "$work" 2>/dev/null || true
}
trap cleanup EXIT
# shellcheck source=../lib/member.sh
. "$here/../lib/member.sh"

note "genesis holders: two identities hold the first grant; each answers as the full role"
note "commit: $(git -C "$repo" rev-parse HEAD); run: ${GITHUB_RUN_ID:-local}/${GITHUB_RUN_ATTEMPT:-1}"
for bin in "$ryeos" "$ryeosd"; do
    note "sha256 $(sha256sum -- "$bin" | awk '{print $1}') $(basename "$bin")"
done

# The second holder's key, and its public half as the file init reads.
make_key holder
openssl pkey -in "$work/holder.pem" -pubout -out "$work/holder.pub.pem" 2>/dev/null
holder_fp="$(openssl pkey -in "$work/holder.pem" -pubout -outform DER 2>/dev/null | tail -c 32 \
    | python3 -I -c 'import hashlib,sys; print(hashlib.sha256(sys.stdin.buffer.read()).hexdigest())')"
note "holder key fingerprint: $holder_fp"

# node_up NAME PORT: a node initialised with genesis naming both holders.
# Prints its app root.
node_up() {
    local name="$1" port="$2" node_work="$work/$1" line tag up_name up_bind up_app_root
    install -d -m 0700 "$node_work"
    nodes+=("$node_work")
    line="$("$here/../lib/node-up.sh" \
        --name "$name" \
        --bind "$bind_host:$port" \
        --profile "$profile" \
        --host-class "$host_class" \
        --source "$repo/bundles" \
        --trust-file "$repo/bundles/.ryeos/PUBLISHER_TRUST.toml" \
        --ryeos "$ryeos" \
        --ryeosd "$ryeosd" \
        --node-memory-bytes "${NODE_PROOF_NODE_MEMORY_BYTES:-}" \
        --controller-reserve-bytes "${NODE_PROOF_CONTROLLER_RESERVE_BYTES:-}" \
        --work "$node_work" \
        --init-arg --holder --init-arg "$work/holder.pub.pem=file")" || return 1
    read -r tag up_name up_bind up_app_root <<<"$line"
    [[ "$tag" == NODE-UP && "$up_name" == "$name" ]] || return 1
    printf '%s\n' "$up_app_root"
}

# genesis_names APP_ROOT: what the node's genesis record names, one line per
# entry: `<role> <fingerprint>` for each holder and `node <role>`.
genesis_names() {
    sudo -n cat -- "$1/.ryeos/node/genesis.json" | python3 -I -c '
import json, sys
record = json.load(sys.stdin)
body = record.get("body", record)
for holder in body["holders"]:
    print(holder["role"], holder["key"].removeprefix("fp:"), holder.get("custody", ""))
print("node", body["node"]["role"])
'
}

# replay HOLDER PORT: a fresh node, its genesis checked, then the table
# replayed with HOLDER as the full-role shape (`operator` is the key init made).
replay() {
    local holder="$1" port="$2" app_root names full_key="" expected=""
    if ! app_root="$(node_up "holders-$holder" "$port")"; then
        fail_check "$holder: node with two genesis holders did not come up"
        return
    fi
    names="$(genesis_names "$app_root" 2>&1)" || { fail_check "$holder: genesis unreadable: $names"; return; }
    note "$holder: genesis names: $(tr '\n' ';' <<<"$names")"
    local full_holders
    full_holders="$(awk '$1 == "full"' <<<"$names" | wc -l)"
    [[ "$full_holders" == 2 ]] && pass "$holder: genesis names two holders of the full role" \
        || fail_check "$holder: genesis names $full_holders holders of the full role"
    grep -q "^full $holder_fp file$" <<<"$names" && pass "$holder: genesis names the second holder, custody file" \
        || fail_check "$holder: genesis does not name the second holder with custody file"
    grep -q "^node node-own$" <<<"$names" && pass "$holder: the node's own key holds node-own" \
        || fail_check "$holder: the node's own grant is not node-own"
    sudo -n test -f "$app_root/.ryeos/node/auth/authorized_keys/$holder_fp.toml" \
        && pass "$holder: the second holder's grant was written at init" \
        || fail_check "$holder: no grant for the second holder after init"

    if [[ "$holder" != operator ]]; then
        full_key="$work/$holder.pem"
        expected="$work/expected-$holder.tsv"
        second_holder_differences >"$expected"
    fi
    if NODE_PROOF_1_BIND="$bind_host:$port" NODE_PROOF_1_APP_ROOT="$app_root" \
        NODE_PROOF_1_WORK="$work/holders-$holder" NODE_PROOF_RYEOS="$ryeos" \
        ANSWER_TABLE_FULL_KEY="$full_key" ANSWER_TABLE_EXPECTED="$expected" \
        ANSWER_TABLE_TRANSCRIPT="genesis-holders-$holder.txt" \
        "$here/authority-answer-table.sh" >"$work/replay-$holder.out" 2>&1; then
        pass "$holder: the answer table replayed with $holder as the full role equals the table"
    else
        fail_check "$holder: the answer table replay differs (see genesis-holders-$holder.txt): $(tail -n 5 "$work/replay-$holder.out" | tr '\n' ' ' | cut -c1-600)"
    fi
    if [[ "$holder" == holder ]]; then
        pass_on "$app_root" "$port"
    fi
}

# second_holder_differences: the full-role rows a second genesis holder is
# refused although the table records the operator's admit. Each is refused by
# a check inside the handler that asks for the node's operator key, not by the
# gate; the last column names the check and the row that deletes it. A line
# goes when that check does; the replay fails if a listed row admits early.
second_holder_differences() {
    printf '%s\t%s\t%s\t%s\n' remote/doctor g01_full refuse:operator_key_required \
        'ryeos-api handlers/remote_doctor.rs DESCRIPTOR handler: require_admitted_operator; deleted by AR-22c'
    printf '%s\t%s\t%s\t%s\n' sync/jobs/list g01_full refuse:operator_key_required \
        'ryeos-api handlers/sync_jobs_list.rs handle_for_operator: require_admitted_operator; deleted by AR-22c'
    printf '%s\t%s\t%s\t%s\n' external-content/stranded g01_full refuse:local_operator_required \
        'ryeos-app operator_external_content/stranded.rs active_project_bindings: require_local_configured_operator; deleted by AR-22c'
    printf '%s\t%s\t%s\t%s\n' ui/ryeos-ui/node/machines g01_full refuse:service_refused/the_service_refused_the_request \
        'ryeos-ui handlers/ui_machines.rs handle_machines: seat_auth require_seat_caller; deleted by AR-22c'
    printf '%s\t%s\t%s\t%s\n' ui/sessions/list g01_full refuse:service_refused/the_service_refused_the_request \
        'ryeos-ui handlers/ui_sessions_admin.rs list: require_local_configured_operator; deleted by AR-22c'
    printf '%s\t%s\t%s\t%s\n' external-execution/status g01_full refuse:service_refused/the_service_refused_the_request \
        'ryeos-api handlers/external_execution_status.rs status: require_local_configured_operator; deleted by AR-22c'
    printf '%s\t%s\t%s\t%s\n' projects/list g01_full refuse:service_refused/the_service_refused_the_request \
        'ryeos-ui handlers/ui_projects.rs handle_projects_list: seat_auth require_seat_caller; deleted by AR-22c'
}

# pass_on APP_ROOT PORT: `holder` authorises a third key for one capability.
pass_on() {
    local app_root="$1" port="$2" given="ryeos.execute.service.health/status"
    local other="ryeos.execute.service.trust/list" got rc=0
    make_key third
    RYEOS_APP_ROOT="$app_root" RYEOS_CLIENT_KEY="$work/holder.pem" timeout 120 "$ryeos" \
        authorize-key --custody file --public-key "ed25519:$(public_key_b64 third)" \
        --label genesis-holders-third --scopes "$given" </dev/null >"$work/third.grant.json" 2>&1 || rc=$?
    if ((rc == 0)); then
        pass "passing on: holder authorised a third key for $given: $(tr -d '\n' <"$work/third.grant.json" | cut -c1-300)"
    else
        fail_check "passing on: holder could not authorise a third key (exit $rc): $(tr -d '\n' <"$work/third.grant.json" | cut -c1-600)"
        return
    fi
    rc=0
    RYEOS_APP_ROOT="$app_root" RYEOS_CLIENT_KEY="$work/third.pem" timeout 120 "$ryeos" \
        execute service:health/status --no-project --no-stream --input '{}' \
        </dev/null >"$work/third.given.out" 2>&1 || rc=$?
    ((rc == 0)) && pass "passing on: the third key acts with what it was given" \
        || fail_check "passing on: the third key was refused what it was given (exit $rc): $(tr -d '\n' <"$work/third.given.out" | cut -c1-600)"
    rc=0
    RYEOS_APP_ROOT="$app_root" RYEOS_CLIENT_KEY="$work/third.pem" timeout 120 "$ryeos" \
        execute service:trust/list --no-project --no-stream --input '{}' \
        </dev/null >"$work/third.other.out" 2>&1 || rc=$?
    got="$(tr -d '\n' <"$work/third.other.out" | cut -c1-300)"
    ((rc != 0)) && pass "passing on: the third key is refused $other it was not given: $got" \
        || fail_check "passing on: the third key was admitted to $other: $got"
}

replay operator 7481
replay holder 7482

if ((failed)); then
    note "genesis holders proof FAILED"
    exit 1
fi
note "genesis holders proof PASSED"
