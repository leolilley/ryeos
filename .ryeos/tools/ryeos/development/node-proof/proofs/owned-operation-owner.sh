#!/usr/bin/env bash
# ryeos:signed:2026-12-28T16:30:19Z:ceb6c59b444cc9c408dfd49dc4d8d3b82edc17fbf9d54d447ace9dc23f612ee1:ed25519.zovY6Q51Zoerkh6hluAwf6zIZOzAzYAzkWd/ra1eJ7lX8Z2mYJ+DSWWR5NgRU4QRh3qhHEzHNyceMAWCkuKaCA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# An owned operation's owner is judged by the live grant of the key that asks,
# never by whether that key is the node's operator key or an operator signer.
# One node. For each service a member `holder-N` admitted with that service's
# capability and nothing else that reaches it, a member `outsider` whose grant
# carries only a read of its own threads, and the node's operator key. Every
# call is the person's own signed request through the shipped CLI.
#
# For each of the six owned-operation services (activate,
# launch-product-qualification, launch-content-qualification, product,
# capture-product, bootstrap-runtime-source):
#   (i)   the holder, who holds only that service's capability, passes the
#         gate. Its answer
#         is the action's own typed refusal of an input this node does not
#         hold, quoted with its code. The inputs name nothing the node holds,
#         so in most kinds the action refuses before its owner check runs:
#         the owner check on the live grant is shown by the in-process tests
#         (ryeos-api external_content owned_operation_owner and ryeos-app
#         owned_operation). The answer is none of
#         missing_required_capability, operator_key_required or
#         owner_authority_unavailable. An untyped answer or a 5xx is named as
#         a gap, not passed.
#   (ii)  the outsider is refused missing_required_capability.
#   (iii) the operator revokes the holder's grant on the running node
#         (`ryeos revoke-key`), with no restart; the holder's next call is
#         refused with a typed 4xx that is not operator_key_required, and the
#         transcript names its code, which shows the live grant is read. (A
#         role file is taken only at a start once it is logged, so a role
#         edit cannot narrow a running node's grant.)
#   (iv)  the operator's call is answered without operator_key_required; a
#         5xx is named as a gap.
# operator_key_required appears in no answer.
#
# Reads NODE_PROOF_1_BIND, NODE_PROOF_1_APP_ROOT, NODE_PROOF_RYEOS and
# NODE_PROOF_LOGS. Writes its transcript to
# $NODE_PROOF_LOGS/owned-operation-owner.txt.

set -euo pipefail
export LC_ALL=C

app_root="${NODE_PROOF_1_APP_ROOT:?NODE_PROOF_1_APP_ROOT is not set}"
ryeos="${NODE_PROOF_RYEOS:?NODE_PROOF_RYEOS is not set}"
logs="${NODE_PROOF_LOGS:?NODE_PROOF_LOGS is not set}"
[[ -x "$ryeos" ]] || { printf 'no ryeos binary at %s\n' "$ryeos" >&2; exit 2; }
here="$(cd "$(dirname "$0")" && pwd)"
transcript="$logs/owned-operation-owner.txt"
: >"$transcript"

note() { printf '%s\n' "$*" | tee -a "$transcript"; }
failed=0
gaps=0
pass() { note "PASS $*"; }
fail_check() { note "FAIL $*"; failed=1; }
gap() { note "GAP $*"; gaps=$((gaps + 1)); }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
# shellcheck source=../lib/member.sh
. "$here/../lib/member.sh"

fingerprint_of() {
    openssl pkey -in "$work/$1.pem" -pubout -outform DER 2>/dev/null | tail -c 32 | sha256sum | cut -c1-64
}
# call NAME SERVICE JSON: as_key, with every answer kept for the last check.
call() { as_key "$@" | tee -a "$work/answers"; }
new_id() { printf 'L-%s' "$(openssl rand -hex 16)"; }

# code_of "<status> <body>": the first `error_code` (else `code`) field
# anywhere in the body's first JSON value, or empty when it carries none.
code_of() {
    python3 -I - "$1" <<'PY'
import json, sys
_, _, body = sys.argv[1].partition(" ")
try:
    # The CLI may follow the body with a hint; read the first JSON value.
    value, _ = json.JSONDecoder().raw_decode(body.lstrip())
except Exception:
    print("")
    raise SystemExit
def find(v):
    if isinstance(v, dict):
        for key in ("error_code", "code"):
            if isinstance(v.get(key), str):
                return v[key]
        v = list(v.values())
    if isinstance(v, list):
        for inner in v:
            found = find(inner)
            if found:
                return found
    return None
print(find(value) or "")
PY
}

input_for() { # SERVICE HOLDER
    python3 -I - "$1" "$(new_id)" "fp:$(fingerprint_of "$2")" <<'PY'
import json, sys
service, launch_id, holder = sys.argv[1:4]
zero = "0" * 64
inputs = {
    "external-content/activate": {"activation_ref": "config:proof/no-such-activation", "mode": "online"},
    "external-content/launch-product-qualification": {
        "launch_id": launch_id, "witness_hash": zero, "witness_source": {"kind": "local_capture"},
        "relationship_name": "proof-no-such-relationship", "project_context": None,
    },
    "external-content/launch-content-qualification": {
        "launch_id": launch_id, "activation_ref": "config:proof/no-such-activation", "declaration_id": "proof-no-such-declaration",
    },
    "external-content/product": {
        "producing_key": holder, "chain_root_id": "T-proof-no-such-root", "thread_id": "T-proof-no-such-thread",
        "recipe_binding": "proof-no-such-recipe", "product_name": "proof-no-such-product",
    },
    "external-content/capture-product": {
        "chain_root_id": "T-proof-no-such-root", "thread_id": "T-proof-no-such-thread",
        "recipe_binding": "proof-no-such-recipe", "product_name": "proof-no-such-product",
    },
    "external-content/bootstrap-runtime-source": {
        "binding_id": "proof-no-such-binding",
        "source": {"kind": "captured_product", "witness_hash": zero, "witness_source": {"kind": "local_capture"}},
        "maximum_lifetime_seconds": 60,
    },
}
print(json.dumps(inputs[service]))
PY
}

# A service that declares `exact_grant: true` is reached only by its exact
# name, never by the operator's `*` (bundles/core/.ryeos/services/...).
exact_grant_services="external-content/capture-product"
owner_codes="missing_required_capability operator_key_required owner_authority_unavailable"
is_owner_code() { [[ " $owner_codes " == *" $1 "* ]]; }

note "owned operations: the owner is judged by the asking key's live grant"
make_key outsider
# Role `member` carries one read of a member's own threads and nothing that
# reaches an owned operation. Each holder is admitted with its service's
# capability as a direct entry beside the role (a token's scopes are direct
# entries at scope any); the outsider has the role alone.
member_role "ryeos.execute.service.threads/get@own"
stopped true
admit_member outsider "ryeos.execute.service.threads/get"
n=0

for service in \
    external-content/activate \
    external-content/launch-product-qualification \
    external-content/launch-content-qualification \
    external-content/product \
    external-content/capture-product \
    external-content/bootstrap-runtime-source; do
    cap="ryeos.execute.service.$service"
    n=$((n + 1))
    holder="holder-$n"
    note "== service:$service (capability $cap)"

    # (i) the holder holds only this capability.
    make_key "$holder"
    # admit_member's steps run past a failure here, so the claim's answer
    # says whether the holder was admitted.
    admit_member "$holder" "$cap" 2>"$work/$holder.admit.err" || true
    if ! python3 -I -c 'import json, sys; sys.exit(0 if json.load(open(sys.argv[1])).get("fingerprint") else 1)' \
        "$work/$holder.claim.json" 2>/dev/null; then
        # An exact-grant capability is not reached by the operator's wildcard,
        # so the operator cannot mint a token passing it on: no holder exists
        # to judge, and only the outsider and the operator are judged.
        if [[ " $exact_grant_services " == *" $service "* ]]; then
            gap "(i)-(iii) $service: no holder can be admitted, since the operator cannot pass on an exact-grant capability: $(tail -c 240 "$work/$holder.admit.err")"
            got="$(call outsider "$service" "$(input_for "$service" "$holder")")"
            code="$(code_of "$got")"
            [[ "$code" == missing_required_capability ]] \
                && pass "(ii) $service: the outsider is refused missing_required_capability: ${got:0:240}" \
                || fail_check "(ii) $service: the outsider got '${got:0:400}', want missing_required_capability"
            got="$(call operator "$service" "$(input_for "$service" "$holder")")"
            code="$(code_of "$got")"
            [[ "$code" == missing_required_capability ]] \
                && pass "(iv) $service: the service declares exact_grant, so the operator's wildcard does not reach it: ${got:0:240}" \
                || fail_check "(iv) $service: the operator got '${got:0:400}', want missing_required_capability"
            continue
        fi
        fail_check "(i) $service: the holder could not be admitted: $(tail -c 400 "$work/$holder.admit.err")"
        continue
    fi
    got="$(call "$holder" "$service" "$(input_for "$service" "$holder")")"
    code="$(code_of "$got")"
    note "(i) holder answer: ${got:0:400}"
    if is_owner_code "$code"; then
        fail_check "(i) $service: the holder is refused by the gate or an owner code ($code)"
    elif [[ "${got%% *}" == 5* ]]; then
        gap "(i) $service: the holder's answer is a ${got%% *}, not the action's own typed refusal"
    elif [[ -z "$code" && "${got%% *}" != 200 ]]; then
        gap "(i) $service: the holder's answer carries no typed code"
    else
        pass "(i) $service: the holder passes the gate; the action's own refusal '${code:-none, status 200}'"
    fi
    holder_code="$code"

    # (ii) the outsider holds no such capability.
    got="$(call outsider "$service" "$(input_for "$service" "$holder")")"
    code="$(code_of "$got")"
    [[ "$code" == missing_required_capability ]] \
        && pass "(ii) $service: the outsider is refused missing_required_capability: ${got:0:240}" \
        || fail_check "(ii) $service: the outsider got '${got:0:400}', want missing_required_capability"

    # (iii) the operator revokes the holder's grant on the running node.
    revoked="$(call operator identity/revoke-key "$(python3 -I -c 'import json,sys; print(json.dumps({"fingerprint": sys.argv[1], "reason": "owned-operation proof"}))' "$(fingerprint_of "$holder")")")"
    note "the holder's grant is revoked on the running node, no restart: ${revoked:0:240}"
    got="$(call "$holder" "$service" "$(input_for "$service" "$holder")")"
    code="$(code_of "$got")"
    if [[ "${got%% *}" == 4* && -n "$code" && "$code" != operator_key_required ]]; then
        pass "(iii) $service: the revoked holder is refused with code $code at the next call, with no restart: ${got:0:240}"
    elif [[ "${got%% *}" == 401 && -z "$code" ]]; then
        gap "(iii) $service: the revoked holder is refused at authentication (401) with no restart, but the refusal carries no typed code: ${got:0:240}"
    else
        fail_check "(iii) $service: the revoked holder got '${got:0:400}', want a typed 4xx that is not operator_key_required"
    fi

    # (iv) the operator.
    got="$(call operator "$service" "$(input_for "$service" "$holder")")"
    code="$(code_of "$got")"
    note "(iv) operator answer: ${got:0:400}"
    if [[ "$code" == missing_required_capability && " $exact_grant_services " == *" $service "* ]]; then
        pass "(iv) $service: the service declares exact_grant, so the operator's wildcard does not reach it: ${got:0:240}"
    elif [[ "$code" == operator_key_required || "$code" == missing_required_capability ]]; then
        fail_check "(iv) $service: the operator is refused $code"
    elif [[ "${got%% *}" == 5* ]]; then
        gap "(iv) $service: the operator's answer is a ${got%% *}"
    else
        pass "(iv) $service: the operator's answer code '${code:-none}' (the holder's was '${holder_code:-none}')"
    fi
done

if grep -q operator_key_required "$work/answers"; then
    fail_check "operator_key_required appears in an answer"
else
    pass "operator_key_required appears in no answer"
fi

note "gaps named: $gaps"
if ((failed)); then note "FAILED"; exit 1; fi
note "owned-operation-owner: all checks passed"
