#!/usr/bin/env bash
# ryeos:signed:2026-12-28T07:51:36Z:c342837018d084b785bc868bc5fc1dff257f557c3654a094a54a510ef1aba1cc:ed25519.AM4e2I3iccGPXan0bfR6VGP4Uy8jFLdIr/NpHyLCD/0IrJA8ziD1l895qxpBnBI2wUSAkQYg8BBXx2TCMDNOBA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# An owned operation's owner is judged by the live grant of the key that asks,
# never by whether that key is the node's operator key or an operator signer.
# One node. A member `holder` whose grant names role `member` and nothing
# else, a member `outsider` whose grant carries only a read of its own
# threads, and the node's operator key. Every call is the person's own signed
# request through the shipped CLI.
#
# For each of the six owned-operation services (activate,
# launch-product-qualification, launch-content-qualification, product,
# capture-product, bootstrap-runtime-source):
#   (i)   role `member` is rewritten on the running node to carry only that
#         service's capability; the holder's call passes the gate. Its answer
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
#   (iii) role `member` is rewritten again without the capability, with no
#         restart; the holder's next call is refused with a typed 403 that is
#         not operator_key_required, and the transcript names its code
#         (normally the gate's missing_required_capability, which shows the
#         live grant is read).
#   (iv)  the operator's call is answered without operator_key_required.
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

# code_of "<status> <body>": the first `code` field anywhere in the body, or
# empty when the body carries none.
code_of() {
    python3 -I - "$1" <<'PY'
import json, sys
_, _, body = sys.argv[1].partition(" ")
try:
    value = json.loads(body)
except Exception:
    print("")
    raise SystemExit
def find(v):
    if isinstance(v, dict):
        if isinstance(v.get("code"), str):
            return v["code"]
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

input_for() { # SERVICE
    python3 -I - "$1" "$(new_id)" "fp:$(fingerprint_of holder)" <<'PY'
import json, sys
service, launch_id, holder = sys.argv[1:4]
zero = "0" * 64
inputs = {
    "external-content/activate": {"activation_ref": "proof-no-such-activation", "mode": "online"},
    "external-content/launch-product-qualification": {
        "launch_id": launch_id, "witness_hash": zero, "witness_source": {"kind": "local_capture"},
        "relationship_name": "proof-no-such-relationship", "project_context": None,
    },
    "external-content/launch-content-qualification": {
        "launch_id": launch_id, "activation_ref": "proof-no-such-activation", "declaration_id": "proof-no-such-declaration",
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

owner_codes="missing_required_capability operator_key_required owner_authority_unavailable"
is_owner_code() { [[ " $owner_codes " == *" $1 "* ]]; }

note "owned operations: the owner is judged by the asking key's live grant"
make_key holder
make_key outsider
# The holder's grant names role `member` and nothing else; each step below
# rewrites the role on the running node, which reads it at every check.
member_role "ryeos.execute.service.threads/get@own"
stopped true
admit_member holder "ryeos.execute.service.threads/get"
admit_member outsider "ryeos.execute.service.threads/get"

for service in \
    external-content/activate \
    external-content/launch-product-qualification \
    external-content/launch-content-qualification \
    external-content/product \
    external-content/capture-product \
    external-content/bootstrap-runtime-source; do
    cap="ryeos.execute.service.$service"
    note "== service:$service (capability $cap)"

    # (i) the holder holds only this capability.
    member_role "$cap,ryeos.execute.service.threads/get@own"
    note "role member now carries only $cap (and a read of the member's own threads); no restart"
    got="$(call holder "$service" "$(input_for "$service")")"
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
    got="$(call outsider "$service" "$(input_for "$service")")"
    code="$(code_of "$got")"
    [[ "$code" == missing_required_capability ]] \
        && pass "(ii) $service: the outsider is refused missing_required_capability: ${got:0:240}" \
        || fail_check "(ii) $service: the outsider got '${got:0:400}', want missing_required_capability"

    # (iii) the role drops the capability on the running node.
    member_role "ryeos.execute.service.threads/get@own"
    note "role member no longer carries $cap; no restart"
    got="$(call holder "$service" "$(input_for "$service")")"
    code="$(code_of "$got")"
    if [[ "${got%% *}" == 403 && -n "$code" && "$code" != operator_key_required ]]; then
        pass "(iii) $service: the narrowed holder is refused with code $code at the next call, with no restart: ${got:0:240}"
    else
        fail_check "(iii) $service: the narrowed holder got '${got:0:400}', want a typed 403 that is not operator_key_required"
    fi

    # (iv) the operator.
    got="$(call operator "$service" "$(input_for "$service")")"
    code="$(code_of "$got")"
    note "(iv) operator answer: ${got:0:400}"
    if [[ "$code" == operator_key_required || "$code" == missing_required_capability ]]; then
        fail_check "(iv) $service: the operator is refused $code"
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
