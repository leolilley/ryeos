#!/usr/bin/env bash
# ryeos:signed:2026-12-31T20:13:15Z:35ec768fc83d875f0fd3818e74a39ff4a97ba975e4fc79e9c9bda27af28677a1:ed25519.fsjm1FxreeThdTY050ZcN9H0yHSMZ4xnwQfV7/JkypDdqzrg4NqTktVtgz3TR8ncFk3K1S63s5130yX0LGu4Bw==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# A detached child that cannot be born after a restart is refused for the
# identity that launched it and for no other, on a real node.
#
# Two member identities, `a` and `b`, each own a checkout registered to their
# own identity and each launch a restart-recoverable graph there that detaches
# a child tool. The node runs the second, opt-in daemon build
# (NODE_PROOF_RYEOSD_EXTRA, built with the cargo feature
# crash-qualification-test-support), whose only difference from the ordinary
# daemon is a cut that parks every detached birth after its reservation is
# sealed and before the child exists. The cut is set by environment on the
# daemon this proof starts from that build, and on no other.
#   1. both births reach the cut; the offline doctor lists no refusal yet;
#   2. the daemon is killed there (SIGKILL);
#   3. only b's checkout is replaced by another directory at the same path;
#   4. the ordinary node starts again (the ordinary daemon, no cut);
#   5. `ryeos node doctor` lists exactly one kept reservation, with code
#      resume_project_not_admitted, whose parent is b's parent thread and not
#      a's; a's detached child is born; b's parent thread ends failed with
#      outcome code resume_project_not_admitted as b reads it; a reads b's
#      parent as a thread that does not exist; nothing a reads carries the
#      code.
# The row's wording that the refusal reaches the parent's operation result is
# not what this proves: a live-root parent whose root was replaced is itself
# refused first. The restated form is what is checked.
#
# Dispatch with host_class=hosted and ryeosd_extra_features=crash-qualification-test-support (the
# workflow builds the second daemon and exports NODE_PROOF_RYEOSD_EXTRA). Reads
# NODE_PROOF_1_BIND, NODE_PROOF_1_APP_ROOT, NODE_PROOF_RYEOS, NODE_PROOF_LOGS
# and NODE_PROOF_RYEOSD_EXTRA. Writes its transcript to
# $NODE_PROOF_LOGS/ih45-detached-birth.txt and keeps the extra daemon's log
# beside it.

set -euo pipefail
export LC_ALL=C

app_root="${NODE_PROOF_1_APP_ROOT:?NODE_PROOF_1_APP_ROOT is not set}"
ryeos="${NODE_PROOF_RYEOS:?NODE_PROOF_RYEOS is not set}"
logs="${NODE_PROOF_LOGS:?NODE_PROOF_LOGS is not set}"
extra="${NODE_PROOF_RYEOSD_EXTRA:?NODE_PROOF_RYEOSD_EXTRA is not set: dispatch with ryeosd_extra_features=crash-qualification-test-support}"
[[ -x "$ryeos" ]] || { printf 'no ryeos binary at %s\n' "$ryeos" >&2; exit 2; }
[[ -x "$extra" ]] || { printf 'no extra ryeosd binary at %s\n' "$extra" >&2; exit 2; }
here="$(cd "$(dirname "$0")" && pwd)"
transcript="$logs/ih45-detached-birth.txt"
: >"$transcript"

note() { printf '%s\n' "$*" | tee -a "$transcript"; }
failed=0
pass() { note "PASS $*"; }
fail_check() { note "FAIL $*"; failed=1; }
op() { RYEOS_APP_ROOT="$app_root" timeout 300 "$ryeos" "$@" </dev/null; }

work="$(mktemp -d)"
cleanup() {
    rm -rf "$work" 2>/dev/null || sudo -n rm -rf "$work" 2>/dev/null || true
}
trap cleanup EXIT
# shellcheck source=../lib/member.sh
. "$here/../lib/member.sh"
json_of() { python3 -I -c 'import json,sys; print(json.dumps(dict(zip(sys.argv[1::2], sys.argv[2::2]))))' "$@"; }

node_work="${NODE_PROOF_1_WORK:-$(cd "$app_root/.." && pwd)}"
# shellcheck disable=SC1091
. "$node_work/node-up.state"
[[ "$mode" == hosted ]] || { note "FAIL this proof runs on a hosted node (host_class=hosted): the start script refuses a daemon override on a local one"; exit 2; }

note "ih45 detached birth: a refused detached birth is stored and listed for one identity only"
note "second daemon build (opt-in): $extra, built with the cargo feature crash-qualification-test-support; the cut env RYEOS_DETACHED_BIRTH_TEST_CUT=sealed_unborn is set only on the daemon started from it"
note "ordinary node binaries: $ryeos"
note "run: ${GITHUB_RUN_ID:-local}/${GITHUB_RUN_ATTEMPT:-1}"

# Each project: a graph that detaches a tool child, signed by the operator.
make_project() { # NAME DIR
    install -d "$2/.ryeos/graphs/ih45"
    cat >"$2/.ryeos/graphs/ih45/child.yaml" <<'YAML'
category: ih45
version: "1.0.0"
config:
  start: done
  nodes:
    done:
      node_type: return
      output: {born: true}
YAML
    cat >"$2/.ryeos/graphs/ih45/detach_parent.yaml" <<'YAML'
category: ih45
version: "1.0.0"
requires:
  capabilities:
    declared:
      - ryeos.execute.graph.ih45/child
config:
  start: launch
  nodes:
    launch:
      node_type: action
      detach: true
      action:
        item_id: "graph:ih45/child"
        ref_bindings: {}
        params: {}
      next: {type: unconditional, to: done}
    done:
      node_type: return
      output: {launched: true}
YAML
    printf 'name: %s\nversion: "0.1.0"\n' "$1" >"$2/.ryeos/manifest.source.yaml"
    local rc=0
    (cd "$2" && RYEOS_APP_ROOT="$app_root" timeout 180 "$ryeos" sign \
        graph:ih45/child graph:ih45/detach_parent --project "$2" >"$work/sign-$1.out" 2>"$work/sign-$1.err" </dev/null) || rc=$?
    ((rc == 0)) || { note "FAIL the operator could not sign $1's items: $(tail -c 300 "$work/sign-$1.err")"; exit 1; }
    [[ -f "$2/.ryeos/manifest.yaml" ]] || printf 'name: %s\n' "$1" >"$2/.ryeos/manifest.yaml"
}
proj_a="$work/proj-a"
proj_b="$work/proj-b"
make_project ih45-a "$proj_a"
make_project ih45-b "$proj_b"

# Two member identities. Launching is held node-wide; the project entries and
# the thread reads are held at scope own, so each key reaches only what its
# own identity owns.
any="ryeos.execute.graph.ih45/detach_parent,ryeos.execute.graph.ih45/child"
own="ryeos.write.project.live@own,ryeos.read.project.live@own,ryeos.execute.service.threads/get@own,ryeos.execute.service.threads/list@own"
make_key a
make_key b
stopped member_role "$any,$own" || { note "FAIL the member role was not installed"; exit 1; }
for who in a b; do
    admit_member "$who" "$any"
done
fp_of() { python3 -I -c 'import json,sys; print(json.load(sys.stdin).get("fingerprint",""))' <"$work/$1.claim.json"; }
pid_of() { # NAME: the identity id of NAME's key
    python3 -I - "$(fp_of "$1")" <<'PY'
import hashlib, json, sys
fp = sys.argv[1].removeprefix("fp:")
solo = json.dumps({"key_fingerprint": fp, "kind": "key", "schema": "ryeos/principal-inception/v1"}, separators=(",", ":"))
print("pid:v1:" + hashlib.sha256(solo.encode()).hexdigest())
PY
}
as_cli() { # NAME ARGS...: the CLI as NAME's key
    local name="$1"
    shift
    RYEOS_APP_ROOT="$app_root" RYEOS_CLIENT_KEY="$work/$name.pem" timeout 300 "$ryeos" "$@" </dev/null
}
thread_id_in() { # FILE: the first thread_id in a JSON answer
    python3 -I - "$1" <<'PY'
import json, sys
def find(value):
    if isinstance(value, dict):
        if isinstance(value.get("thread_id"), str):
            return value["thread_id"]
        value = list(value.values())
    if isinstance(value, list):
        for inner in value:
            found = find(inner)
            if found:
                return found
    return None
try:
    print(find(json.load(open(sys.argv[1]))) or "")
except Exception:
    print("")
PY
}
ready() { # wait until the node answers Running with ready_at
    local deadline=$((SECONDS + 300))
    while :; do
        if RYEOS_APP_ROOT="$app_root" timeout 30 "$ryeos" node status --json --app-root "$app_root" 2>/dev/null | python3 -I -c '
import json, sys
try:
    doc = json.loads(sys.stdin.read())
except Exception:
    sys.exit(1)
variant, body = next(iter(doc.items())) if isinstance(doc, dict) and len(doc) == 1 else ("", {})
sys.exit(0 if variant == "Running" and isinstance(body, dict) and body.get("ready_at") else 1)
'; then return 0; fi
        ((SECONDS < deadline)) || return 1
        sleep 2
    done
}

# The node stops, both checkouts are registered to their own identity, the
# member role is logged, and the node starts again from the extra daemon build
# with the cut set.
"$here/../lib/node-stop.sh" --work "$node_work" >&2 || { note "FAIL the node did not stop"; exit 1; }
for who in a b; do
    dir="$proj_a"
    [[ "$who" == a ]] || dir="$proj_b"
    RYEOS_APP_ROOT="$app_root" timeout 120 "$ryeos" project register "$dir" --owner "$(pid_of "$who")" \
        --app-root "$app_root" --json >"$work/register-$who.out" 2>"$work/register-$who.err" </dev/null \
        || { note "FAIL registering $who's checkout: $(tail -c 400 "$work/register-$who.err")"; exit 1; }
    note "$who's checkout registered to $(pid_of "$who")"
done
log_member_role || exit 1
NODE_START_DAEMON="$extra" NODE_START_EXTRA_ENV="RYEOS_DETACHED_BIRTH_TEST_CUT=sealed_unborn" \
    "$here/../lib/node-start.sh" --work "$node_work" >&2 || { note "FAIL the extra daemon did not start: $(tail -n 20 "$node_work/node.log")"; exit 1; }
crash_log="$node_work/node.log"
pass "the hosted node runs the extra daemon build with the detached birth cut set for this start only"

# 1. Both identities launch; both births park at the cut.
a_rc=0
b_rc=0
as_cli a execute graph:ih45/detach_parent --project "$proj_a" --async --no-stream --no-operator-vault >"$work/launch-a.out" 2>"$work/launch-a.err" || a_rc=$?
as_cli b execute graph:ih45/detach_parent --project "$proj_b" --async --no-stream --no-operator-vault >"$work/launch-b.out" 2>"$work/launch-b.err" || b_rc=$?
a_parent="$(thread_id_in "$work/launch-a.out")"
b_parent="$(thread_id_in "$work/launch-b.out")"
note "a launched $a_parent (exit $a_rc: $(tail -c 200 "$work/launch-a.err" | tr -d '\n')); b launched $b_parent (exit $b_rc: $(tail -c 200 "$work/launch-b.err" | tr -d '\n'))"
[[ -n "$a_parent" && -n "$b_parent" && "$a_parent" != "$b_parent" ]] \
    || { fail_check "both launches must give their own thread"; exit 1; }
marker='ryeos-test-crash-cut-reached detached_birth:sealed_unborn'
deadline=$((SECONDS + 120))
while (($(grep -c "$marker" "$crash_log" || true) < 2)); do
    ((SECONDS < deadline)) || {
        fail_check "only $(grep -c "$marker" "$crash_log" || true) of 2 detached births reached the cut"
        for t in "$a_parent" "$b_parent"; do note "thread $t as its launcher reads it: $(as_key "$([[ $t == "$a_parent" ]] && echo a || echo b)" threads/get "$(json_of thread_id "$t")" | cut -c1-1500)"; done
        exit 1
    }
    sleep 1
done
pass "both detached births reached the cut (the sealed reservation exists, no child does)"
before="$(RYEOS_APP_ROOT="$app_root" timeout 120 "$ryeos" node doctor --json --app-root "$app_root" </dev/null 2>&1 || true)"
if grep -q 'resume_project_not_admitted' <<<"$before"; then
    fail_check "doctor listed a refusal before any root was replaced"
else
    pass "control: doctor lists no detached birth refusal before the root is replaced"
fi

# 2. The daemon is killed at the cut; 3. only b's checkout is replaced.
daemon_pids="$(pgrep -f -- "$install_root/bin/ryeosd-override" || true)"
[[ -n "$daemon_pids" ]] || { fail_check "no running extra daemon to kill"; exit 1; }
for dpid in $daemon_pids; do sudo -n kill -9 "$dpid" 2>/dev/null || true; done
sleep 3
"$here/../lib/node-stop.sh" --work "$node_work" >&2 || { note "FAIL the node enclosure did not clear after the kill"; exit 1; }
note "the extra daemon was killed at the cut"
mv "$proj_b" "$work/proj-b.original"
install -d "$proj_b/.ryeos"
printf 'name: ih45-b\n' >"$proj_b/.ryeos/manifest.yaml"
note "b's checkout was replaced by another directory at the same path; a's was not"

# 4. The ordinary node starts again: the ordinary daemon, no cut.
"$here/../lib/node-start.sh" --work "$node_work" >&2 || { note "FAIL the ordinary node did not start again"; exit 1; }
pass "the ordinary node started again (the ordinary daemon, no cut set)"

# 5. The checks.
doctor_rc=0
RYEOS_APP_ROOT="$app_root" timeout 120 "$ryeos" node doctor --json --app-root "$app_root" </dev/null >"$work/doctor.out" 2>"$work/doctor.err" || doctor_rc=$?
note "doctor exit $doctor_rc: $(head -c 1500 "$work/doctor.out" | tr -d '\n')"
python3 -I - "$work/doctor.out" "$a_parent" "$b_parent" >"$work/doctor.check" 2>&1 <<'PY' && pass "doctor: $(cat "$work/doctor.check")" || fail_check "doctor: $(cat "$work/doctor.check")"
import json, sys
doc, a_parent, b_parent = json.load(open(sys.argv[1])), sys.argv[2], sys.argv[3]
def reservations(value):
    if isinstance(value, dict):
        if isinstance(value.get("reservations"), list):
            return value["reservations"]
        value = list(value.values())
    if isinstance(value, list):
        for inner in value:
            found = reservations(inner)
            if found is not None:
                return found
    return None
rows = reservations(doc)
assert rows is not None, "doctor shows no detached birth refusals check"
assert len(rows) == 1, f"{len(rows)} reservations listed, not exactly one: {rows}"
row = rows[0]
assert row["code"] == "resume_project_not_admitted", row
assert row["parent_thread_id"] == b_parent, f"the reservation's parent is not b's parent: {row}"
assert row["parent_thread_id"] != a_parent, row
print("one reservation, code resume_project_not_admitted, parent is b's parent", b_parent, "operation", row["operation_id"])
PY

deadline=$((SECONDS + 90))
a_ids=""
while :; do
    out="$(as_key a threads/list '{"limit":200}')"
    a_ids="$(python3 -I -c '
import json, sys
s, _, b = sys.argv[1].partition(" ")
rows = json.loads(b).get("result", {}).get("rows", []) if s == "200" else []
print(" ".join(row["thread_id"] + ":" + str(row.get("item_ref")) for row in rows))' "$out" 2>/dev/null || true)"
    [[ "$a_ids" == *"graph:ih45/child"* ]] && break
    ((SECONDS < deadline)) || break
    sleep 2
done
[[ "$a_ids" == *"graph:ih45/child"* ]] \
    && pass "a's detached child was born across the restart: $a_ids" \
    || fail_check "a's detached child was never born: $a_ids"

b_read="$(as_key b threads/get "$(json_of thread_id "$b_parent")")"
note "b reads its parent: ${b_read:0:600}"
python3 -I - "$b_read" >"$work/b.check" 2>&1 <<'PY' && pass "b's parent: $(cat "$work/b.check")" || fail_check "b's parent: $(cat "$work/b.check")"
import json, sys
status, _, body = sys.argv[1].partition(" ")
assert status == "200", sys.argv[1][:300]
doc = json.loads(body)
def find(value, key):
    if isinstance(value, dict):
        if key in value and isinstance(value[key], str):
            return value[key]
        value = list(value.values())
    if isinstance(value, list):
        for inner in value:
            found = find(inner, key)
            if found:
                return found
    return None
assert find(doc, "status") == "failed", "status " + str(find(doc, "status"))
assert find(doc, "outcome_code") == "resume_project_not_admitted", "outcome_code " + str(find(doc, "outcome_code"))
print("ended failed with outcome code resume_project_not_admitted")
PY

a_read_b="$(as_key a threads/get "$(json_of thread_id "$b_parent")")"
a_read_absent="$(as_key a threads/get "$(json_of thread_id T-00000000-0000-4000-8000-000000000000)")"
[[ "${a_read_b%% *}" == 404 ]] \
    && pass "a reads b's parent as not found: ${a_read_b:0:200}" \
    || fail_check "a's read of b's parent: ${a_read_b:0:300}"
[[ "${a_read_b//$b_parent/<thread>}" == "${a_read_absent//T-00000000-0000-4000-8000-000000000000/<thread>}" ]] \
    && pass "a's answer on b's parent is its answer on a thread that does not exist" \
    || fail_check "a's answers differ: ${a_read_b:0:200} / ${a_read_absent:0:200}"
a_all=""
for id in $(tr ' ' '\n' <<<"$a_ids" | cut -d: -f1); do
    a_all+="$(as_key a threads/get "$(json_of thread_id "$id")")"
done
if grep -q 'resume_project_not_admitted' <<<"$a_all"; then
    fail_check "something a reads carries resume_project_not_admitted"
else
    pass "nothing a reads of its own threads carries resume_project_not_admitted"
fi

((failed == 0)) || { note "ih45 detached birth: FAILED"; exit 1; }
note "ih45 detached birth: all checks passed"
