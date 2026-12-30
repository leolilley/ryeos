#!/usr/bin/env bash
# ryeos:signed:2026-12-27T10:14:22Z:5641c07bc3f13051457ae7140b988aee650f4a33fd0366de12ab97ca5994a2d9:ed25519.ZjakmWP3XjHbvGyoEJ/ZJb4zphuaBQegnSURvAQwfibUjOLaF3BFuhUwx9O/xmadW+yxgKJHqEF4/5gr3TC6BA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no ryeos authority.
#
# A keyless route is limited per source address, over real sockets:
#
#   1. From 127.0.0.2, a burst of requests to the keyless /health route is
#      answered 200 up to the shipped `per_address_capacity`, then 429
#      `public_route_address_limited` with a Retry-After.
#   2. At that moment 127.0.0.3, a different source address on the same
#      node, is answered 200: the limit is per address, not node-wide.
#   3. A forwarding header sent by 127.0.0.2 does not move it to another
#      bucket: the node's `trusted_proxies` is empty, so the header is not
#      read and the socket peer stays the key.
#
# Reads NODE_PROOF_1_BIND. Writes its transcript to
# $NODE_PROOF_LOGS/ih35-address-limits.txt.

set -euo pipefail
export LC_ALL=C

bind="${NODE_PROOF_1_BIND:?NODE_PROOF_1_BIND is not set}"
logs="${NODE_PROOF_LOGS:?NODE_PROOF_LOGS is not set}"
transcript="$logs/ih35-address-limits.txt"
: >"$transcript"

note() { printf '%s\n' "$*" | tee -a "$transcript"; }
failed=0
pass() { note "PASS $*"; }
fail_check() { note "FAIL $*"; failed=1; }

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# get SOURCE [HEADER...]: a keyless GET from the source address; prints the status.
get() {
    local source="$1"
    shift
    local args=()
    for header in "$@"; do args+=(-H "$header"); done
    curl -sS --max-time 30 --interface "$source" "${args[@]}" -D "$work/headers" -o "$work/body" \
        -w '%{http_code}' "http://$bind/health" || true
}

note "ih35 address limits: a keyless route is limited per source address"
note "commit: $(git -C "$(dirname "$0")" rev-parse HEAD); run: ${GITHUB_RUN_ID:-local}/${GITHUB_RUN_ATTEMPT:-1}"

# 1. A burst from one address runs out.
ok=0
limited=0
for _ in $(seq 1 200); do
    status="$(get 127.0.0.2)"
    if [[ "$status" == 200 ]]; then
        ((limited == 0)) && ((ok += 1))
    elif [[ "$status" == 429 ]] && grep -q 'public_route_address_limited' "$work/body"; then
        limited=1
        break
    else
        fail_check "1. an unexpected answer $status: $(head -c 200 "$work/body")"
        break
    fi
done
if ((limited == 1 && ok >= 1)); then
    pass "1. 127.0.0.2 was answered 200 $ok times, then 429 public_route_address_limited"
else
    fail_check "1. 127.0.0.2 was never limited ($ok answered 200)"
fi
if grep -qi '^retry-after: [0-9]' "$work/headers"; then
    pass "1. the refusal carries a Retry-After: $(grep -i '^retry-after' "$work/headers" | tr -d '\r')"
else
    fail_check "1. the refusal carries no Retry-After"
fi

# 2. Another address is not limited by it.
status="$(get 127.0.0.3)"
if [[ "$status" == 200 ]]; then
    pass "2. 127.0.0.3 is answered 200 while 127.0.0.2 is limited"
else
    fail_check "2. 127.0.0.3 was answered $status"
fi

# 3. A forwarding header from the limited address changes nothing.
status="$(get 127.0.0.2 'X-Forwarded-For: 203.0.113.9' 'Forwarded: for=203.0.113.9')"
if [[ "$status" == 429 ]]; then
    pass "3. 127.0.0.2 with a forwarding header is still 429: the header is not read from an untrusted peer"
else
    fail_check "3. 127.0.0.2 with a forwarding header was answered $status"
fi

((failed == 0)) || { note "ih35 address limits: FAILED"; exit 1; }
note "ih35 address limits: every claim held"
