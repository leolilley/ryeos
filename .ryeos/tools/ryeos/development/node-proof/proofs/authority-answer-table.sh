#!/usr/bin/env bash
# ryeos:signed:2026-12-16T08:19:15Z:0b2c1c98608a214b0a77acbe2f0aadfd53d2a35588e1dcf3275aee471d644dfa:xH4YZ7uYvz1AV6mC+1rs0C8N++gr3Kl6+dwCZqU/E9cOIQJBux5DIRkvgWbIpHrf68LA7JNEwBj0PghUbmCIBA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked CI proof in the development bundle; proofs/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# The authority answer table on a real node. The table
# (crates/daemon/ryeos-ui/tests/authority_answer_table.yaml) records what every
# shipped service answers for each planted grant shape in a test engine; this
# proof plants the shapes on a running node with the node's own writers and
# replays a fixed set of rows whose recorded answers are reached (not stopped
# before a check) over the node's HTTP route, comparing each answer with the
# row's `today` cell.
#
# The shapes, as planted here:
#   g01_full              the node's operator (no key selected)
#   g02_exact, g04_other  two keys, each with `authorize-client` holding exactly
#                         the row's capabilities
#   g03_none              a key holding one capability no service requires
#                         (a grant needs at least one scope, so a row that
#                         requires none grants every shape this one instead)
#   g05_second_key        a second key of the operator's identity: the
#                         operator's principal record (its inception and one
#                         add_key event, signed by the operator's key and the
#                         added key) is pinned with `ryeos trust principal
#                         pin` while the node is stopped, and the key holds
#                         the row's capabilities
#   g06_remote_principal  a remote-principal key of origin site S, its request
#                         forwarded with the source-node proof of a remote node
#                         of S that holds the forwarded-operator attestation
#                         scope, and the origin named in the body
#   g07_remote_node       a remote-node key of S holding the row's capabilities
#   g08_class             a key admitted by token into membership class
#                         `member`, whose ceiling is every replayed capability
#   g09_lapsed            a key whose grant of the row's capabilities lapsed
#   g10_no_key            an unsigned request
# No shipped command writes record events yet, so this proof writes the
# record itself, as the node's verifier reads it.
#
# Gate rows: remote/doctor and sync/jobs/list reach the gate table's
# require_admitted_operator sites (remote_doctor.rs <item>, sync_jobs_list.rs
# handle_for_operator), and external-content/stranded its
# require_local_configured_operator site (stranded.rs active_project_bindings).
# Gap rows: the rows below whose `gap` is not none.
#
# Reads NODE_PROOF_1_BIND, NODE_PROOF_1_APP_ROOT, NODE_PROOF_RYEOS and
# NODE_PROOF_LOGS. Writes its transcript to
# $NODE_PROOF_LOGS/authority-answer-table.txt, or to the file
# ANSWER_TABLE_TRANSCRIPT names there. When ANSWER_TABLE_FULL_KEY names the
# private key file of another holder of the full role, g01_full signs with it
# instead of the operator's key. When ANSWER_TABLE_EXPECTED names a file of
# tab-separated lines `service shape live why`, a call answering `live` where
# the table records another answer is an expected difference, noted with its
# why; the same call answering as the table records fails, since the listed
# difference has gone and the list must lose that line.

set -euo pipefail
export LC_ALL=C

bind="${NODE_PROOF_1_BIND:?NODE_PROOF_1_BIND is not set}"
app_root="${NODE_PROOF_1_APP_ROOT:?NODE_PROOF_1_APP_ROOT is not set}"
ryeos="${NODE_PROOF_RYEOS:?NODE_PROOF_RYEOS is not set}"
logs="${NODE_PROOF_LOGS:?NODE_PROOF_LOGS is not set}"
[[ -x "$ryeos" ]] || { printf 'no ryeos binary at %s\n' "$ryeos" >&2; exit 2; }
here="$(cd "$(dirname "$0")" && pwd)"
repo="$(git -C "$here" rev-parse --show-toplevel)"
table="$repo/crates/daemon/ryeos-ui/tests/authority_answer_table.yaml"
transcript="$logs/${ANSWER_TABLE_TRANSCRIPT:-authority-answer-table.txt}"
full_key="${ANSWER_TABLE_FULL_KEY:-}"
[[ -z "$full_key" || -f "$full_key" ]] || { printf 'no key file at %s\n' "$full_key" >&2; exit 2; }
expected_file="${ANSWER_TABLE_EXPECTED:-}"
[[ -z "$expected_file" || -f "$expected_file" ]] || { printf 'no expected-differences file at %s\n' "$expected_file" >&2; exit 2; }
declare -A expected_live=() expected_why=()
if [[ -n "$expected_file" ]]; then
    while IFS=$'\t' read -r e_service e_shape e_live e_why; do
        [[ -z "$e_service" || "$e_service" == \#* ]] && continue
        expected_live["$e_service $e_shape"]="$e_live"
        expected_why["$e_service $e_shape"]="$e_why"
    done <"$expected_file"
fi
: >"$transcript"

note() { printf '%s\n' "$*" | tee -a "$transcript"; }
failed=0

work="$(mktemp -d)"
proxies=()
cleanup() {
    for pid in "${proxies[@]}"; do kill "$pid" 2>/dev/null || true; done
    rm -rf "$work"
}
trap cleanup EXIT
# shellcheck source=../lib/member.sh
. "$here/../lib/member.sh"

site="site:answer-table-origin"
attest_scope="ryeos.attest.request.forwarded-operator"
none_scope="ryeos.execute.service.answer-table/none"
# The replayed rows: each answers every shape here past authentication, and
# together they reach every shape at least twice.
rows=(node/locality identity/grants/list vault/list threads/usage/summary remote/doctor
    sync/jobs/list external-content/stranded remote/delegation-list endorsements/list
    ui/ryeos-ui/node/machines node/machine/list offline-operations/facts ui/sessions/list
    external-execution/status health/status identity/public_key items/list threads/list
    projects/list trust/list)
gate_rows=(remote/doctor sync/jobs/list external-content/stranded)

note "authority answer table: rows replayed on a real node"
note "commit: $(git -C "$repo" rev-parse HEAD); run: ${GITHUB_RUN_ID:-local}/${GITHUB_RUN_ATTEMPT:-1}"
note "node: $bind ($app_root)"
note "full holder for g01_full: ${full_key:-the operator key init made}"

python3 -I -c 'import yaml' 2>/dev/null || { note "FAIL python3 has no yaml module"; exit 1; }

# The recorded cells and each row's capabilities, from the table and the
# service items at this commit.
python3 -I - "$table" "$repo" "${rows[@]}" >"$work/rows.json" <<'PY'
import json, pathlib, sys, yaml
table, repo, wanted = sys.argv[1], pathlib.Path(sys.argv[2]), sys.argv[3:]
rows = {row["id"]: row for row in yaml.safe_load(open(table))["rows"]}
out = {}
for service in wanted:
    items = list(repo.glob(f"bundles/*/.ryeos/services/{service}.yaml"))
    if len(items) != 1:
        sys.exit(f"service {service}: {len(items)} items")
    caps = yaml.safe_load(items[0].read_text()).get("required_caps") or []
    out[service] = {"today": rows[service]["today"], "caps": caps, "gap": rows[service]["gap"],
                    "params": rows[service].get("params") or {}}
print(json.dumps(out, sort_keys=True))
PY
every_cap="$(python3 -I -c 'import json,sys; print(",".join(sorted({c for r in json.load(open(sys.argv[1])).values() for c in r["caps"]} | {sys.argv[2]})))' "$work/rows.json" "$none_scope")"
note "capabilities replayed: $every_cap"

# The class for g08.
member_policy "$every_cap" >"$work/membership.json"
"$here/../lib/policy-restart.sh" --ryeos "$ryeos" --app-root "$app_root" \
    --work "${NODE_PROOF_1_WORK:-$(cd "$app_root/.." && pwd)}" \
    --section membership --source "$work/membership.json" >"$work/apply.json"
note "membership applied: $(tr -d '\n' <"$work/apply.json" | cut -c1-300)"

op() { RYEOS_APP_ROOT="$app_root" timeout 120 "$ryeos" "$@" </dev/null; }
grant() { # NAME SCOPES_CSV [extra authorize-client flags...]
    local name="$1" scopes="$2"
    shift 2
    op authorize-client --custody file --public-key "$(public_key_b64 "$name")" --scopes "$scopes" \
        --label "answer-table-$name" "$@" >"$work/$name.grant.json" 2>"$work/$name.grant.err" \
        || { note "FAIL grant for $name: $(tail -c 400 "$work/$name.grant.err")"; return 1; }
}

for name in exact other none principal remote forwarder lapsed second; do make_key "$name"; done
grant none "$none_scope"
grant forwarder "$attest_scope" --remote-node-origin-site-id "$site"

# g05: the operator's principal record with the second key added, pinned.
operator_pem="$app_root/.ryeos/node/operator/signing/private_key.pem"
[[ -f "$operator_pem" ]] || { note "FAIL no operator key at $operator_pem"; exit 1; }
python3 -I - "$operator_pem" "$work/second.pem" "$work" >"$work/record.head" 2>"$work/record.err" <<'PY' \
    || { note "FAIL writing the operator's record: $(tail -c 600 "$work/record.err")"; exit 1; }
import base64, hashlib, json, subprocess, sys, tempfile
node_pem, second_pem, work = sys.argv[1:4]
# The node writes its key as PKCS#8 v2 (the public key included), which this
# runner's OpenSSL does not read; the same seed is rewritten as PKCS#8 v1.
text = open(node_pem).read()
der = base64.b64decode("".join(line for line in text.splitlines() if not line.startswith("-----")))
at = der.find(bytes.fromhex("04220420"))
if at < 0:
    sys.exit("the operator key is not an Ed25519 PKCS#8 key")
seed = der[at + 4:at + 36]
v1 = bytes.fromhex("302e020100300506032b657004220420") + seed
operator_pem = f"{work}/operator.pem"
with open(operator_pem, "w") as out:
    out.write("-----BEGIN PRIVATE KEY-----\n" + base64.b64encode(v1).decode() + "\n-----END PRIVATE KEY-----\n")
def raw_public(pem):
    run = subprocess.run(["openssl", "pkey", "-in", pem, "-pubout", "-outform", "DER"], capture_output=True)
    if run.returncode:
        sys.exit(f"openssl could not read {pem}: {run.stderr.decode(errors='replace')[-400:]}")
    return run.stdout[-32:]
def sign(pem, text):
    with tempfile.NamedTemporaryFile(dir=work) as message:
        message.write(text.encode())
        message.flush()
        out = subprocess.run(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", pem, "-in", message.name],
                             capture_output=True, check=True).stdout
    return base64.b64encode(out).decode()
def compact(value): return json.dumps(value, separators=(",", ":"))
def digest_hex(domain, body): return hashlib.sha256(f"{domain}\n{compact(body)}".encode()).hexdigest()
root, added = raw_public(operator_pem), raw_public(second_pem)
root_fp, added_fp = hashlib.sha256(root).hexdigest(), hashlib.sha256(added).hexdigest()
root_public = "ed25519:" + base64.b64encode(root).decode()
added_public = "ed25519:" + base64.b64encode(added).decode()
solo = compact({"key_fingerprint": root_fp, "kind": "key", "schema": "ryeos/principal-inception/v1"})
principal = "pid:v1:" + hashlib.sha256(solo.encode()).hexdigest()
inception = {"schema": "ryeos/principal-record-inception/v1", "principal": principal,
             "subject_public": root_public, "custody": "file"}
inception_hex = digest_hex("ryeos-principal-record-inception-v1", inception)
event = {"schema": "ryeos/principal-event/v2", "principal": principal, "seq": 1,
         "previous": "sha256:" + inception_hex, "kind": "add_key", "subject": "fp:" + added_fp,
         "subject_public": added_public, "custody": "file", "signer": "fp:" + root_fp,
         "signer_public": root_public}
event_hex = digest_hex("ryeos-principal-event-v1", event)
record = {"principal": principal, "root_public": root_public,
          "inception": {"body": inception, "signature": sign(operator_pem, inception_hex)},
          "events": [{"body": event, "signature": sign(operator_pem, event_hex),
                      "subject_signature": sign(second_pem, event_hex)}]}
with open(f"{work}/record.json", "w") as out:
    out.write(compact(record))
print("sha256:" + event_hex)
PY
pin_record() {
    RYEOS_APP_ROOT="$app_root" timeout 120 "$ryeos" trust principal pin --record "$work/record.json" \
        --expect-head "$(cat "$work/record.head")" --app-root "$app_root" --json \
        >"$work/pin.json" 2>"$work/pin.err" </dev/null
}
if stopped pin_record; then
    note "g05 record pinned: $(tr -d '\n' <"$work/pin.json" | cut -c1-300)"
else
    note "FAIL pinning the operator's record with the second key: $(tail -c 600 "$work/pin.err")"
    exit 1
fi

# Two local proxies the CLI is pointed at with RYEOSD_URL: `forward` re-signs
# each request as the g06 principal, names the origin in the body and adds the
# forwarder's source-node proof; `unsigned` drops every signing header.
cat >"$work/proxy.py" <<'PY'
import base64, hashlib, http.server, json, os, subprocess, sys, time, urllib.request

mode, port, bind, work, site = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5]

def sha(data): return hashlib.sha256(data).hexdigest()

def sign(name, text):
    # OpenSSL signs Ed25519 in one shot and so reads its input from a file.
    import tempfile
    with tempfile.NamedTemporaryFile(dir=work) as message:
        message.write(text.encode())
        message.flush()
        out = subprocess.run(["openssl", "pkeyutl", "-sign", "-rawin", "-inkey", f"{work}/{name}.pem",
                              "-in", message.name], capture_output=True, check=True).stdout
    return base64.b64encode(out).decode()

def key_id(name):
    der = subprocess.run(["openssl", "pkey", "-in", f"{work}/{name}.pem", "-pubout", "-outform", "DER"],
                         capture_output=True, check=True).stdout
    return "fp:" + sha(der[-32:])

class Proxy(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def relay(self, method, body, headers):
        request = urllib.request.Request(f"http://{bind}{self.path}", data=body, method=method, headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=120) as answer:
                status, data, kind = answer.status, answer.read(), answer.headers.get("content-type", "")
        except urllib.error.HTTPError as error:
            status, data, kind = error.code, error.read(), error.headers.get("content-type", "")
        self.send_response(status)
        self.send_header("content-type", kind or "application/json")
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)
    def do_GET(self):
        self.relay("GET", None, {})
    def do_POST(self):
        try:
            self.forward_post()
        except Exception as error:
            import traceback
            traceback.print_exc()
            data = json.dumps({"code": "proxy_failed", "error": f"proxy_failed: {error}"}).encode()
            self.send_response(599)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
    def forward_post(self):
        body = self.rfile.read(int(self.headers.get("content-length", "0")))
        headers = {"content-type": self.headers.get("content-type", "application/json")}
        if mode == "forward":
            parsed = json.loads(body)
            parsed["required_origin_site_id"] = site
            body = json.dumps(parsed, separators=(",", ":")).encode()
            with urllib.request.urlopen(f"http://{bind}/public-key", timeout=30) as answer:
                audience = json.load(answer)["principal_id"]
            stamp, nonce = str(int(time.time())), os.urandom(16).hex()
            primary_id = key_id("principal")
            content = sha("\n".join(["ryeos-request-v1", "POST", self.path, sha(body), stamp, nonce, audience]).encode())
            primary_sig = sign("principal", content)
            forwarder_id = key_id("forwarder")
            forwarded = sha("\n".join(["ryeos-forwarded-request-v1", "POST", self.path, sha(body), stamp, nonce,
                                       audience, primary_id, primary_sig, forwarder_id, site]).encode())
            headers.update({
                "x-ryeos-key-id": primary_id, "x-ryeos-timestamp": stamp, "x-ryeos-nonce": nonce,
                "x-ryeos-signature": primary_sig, "x-ryeos-forwarding-key-id": forwarder_id,
                "x-ryeos-forwarding-site-id": site, "x-ryeos-forwarding-signature": sign("forwarder", forwarded),
            })
        self.relay("POST", body, headers)

http.server.ThreadingHTTPServer(("127.0.0.1", port), Proxy).serve_forever()
PY
start_proxy() { # MODE PORT
    python3 -I "$work/proxy.py" "$1" "$2" "$bind" "$work" "$site" 2>>"$work/proxy-$1.err" &
    proxies+=("$!")
    for _ in $(seq 50); do
        curl -fsS "http://127.0.0.1:$2/public-key" >/dev/null 2>&1 && return 0
        sleep 0.2
    done
    note "FAIL the $1 proxy did not start: $(tail -c 400 "$work/proxy-$1.err")"
    return 1
}
start_proxy forward 47391
start_proxy unsigned 47392

# One call as a shape: the cell the table would record for its answer.
call() { # SHAPE SERVICE PARAMS_JSON
    local shape="$1" service="$2" params="$3" rc=0 key="" url=""
    case "$shape" in
        g01_full) ;;
        g02_exact) key=exact ;;
        g03_none) key=none ;;
        g04_other) key=other ;;
        g05_second_key) key=second ;;
        g06_remote_principal) key=principal; url="http://127.0.0.1:47391" ;;
        g07_remote_node) key=remote ;;
        g08_class) key="member-$service_slug" ;;
        g09_lapsed) key=lapsed ;;
        g10_no_key) key=exact; url="http://127.0.0.1:47392" ;;
    esac
    local env=(RYEOS_APP_ROOT="$app_root")
    [[ -n "$key" ]] && env+=(RYEOS_CLIENT_KEY="$work/$key.pem")
    [[ "$shape" == g01_full && -n "$full_key" ]] && env+=(RYEOS_CLIENT_KEY="$full_key")
    [[ -n "$url" ]] && env+=(RYEOSD_URL="$url")
    env "${env[@]}" timeout 120 "$ryeos" execute "service:$service" --no-project --no-stream \
        --input "$params" >"$work/call.out" 2>"$work/call.err" </dev/null || rc=$?
    python3 -I - "$rc" "$work/call.out" "$work/call.err" <<'PY'
import json, re, sys
rc, out, err = int(sys.argv[1]), open(sys.argv[2]).read(), open(sys.argv[3]).read()
def leading(text):
    word, sep, _ = text.partition(":")
    return word if sep and word and all(c.islower() or c.isdigit() or c == "_" for c in word) else None
def slug(reason):
    out = ""
    for word in re.split(r"[^A-Za-z0-9]+", reason.split('"')[0]):
        if not word: continue
        if len(out) + len(word) + 1 > 60: break
        out += ("_" if out else "") + word.lower()
    return out
if rc == 0:
    print("admit"); sys.exit()
match = re.search(r"HTTP (\d{3}): (.*)", err)
if not match:
    print("cli_exit_%d %s" % (rc, (err.strip().splitlines() or [""])[-1][:200])); sys.exit()
status, text = int(match.group(1)), match.group(2).strip()
try: body = json.JSONDecoder().raw_decode(text[text.index("{"):])[0] if "{" in text else None
except ValueError: body = None
code = None
if isinstance(body, dict):
    code = body.get("code") or body.get("error_code")
    if not code and isinstance(body.get("error"), dict): code = body["error"].get("code")
    if not code and isinstance(body.get("error"), str): code = leading(body["error"])
code = code or "status_%d" % status
flat = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False) if body is not None else text
if code == "service_refused" and "refused: " in flat:
    reason = flat.split("refused: ", 1)[1]
    code += "/" + (leading(reason) or slug(reason))
print(("refuse:" if status in (401, 403) else "stopped:") + code)
PY
}

checked=0
declare -A per_shape=()
gate_matched=()
gap_matched=()
for service in "${rows[@]}"; do
    service_slug="${service//\//-}"
    caps="$(python3 -I -c 'import json,sys; print(",".join(json.load(open(sys.argv[1]))[sys.argv[2]]["caps"]))' "$work/rows.json" "$service")"
    gap="$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]]["gap"])' "$work/rows.json" "$service")"
    [[ -n "$caps" ]] || caps="$none_scope"
    row_failed=0
    params="$(python3 -I -c 'import json,sys; print(json.dumps(json.load(open(sys.argv[1]))[sys.argv[2]]["params"]))' "$work/rows.json" "$service")"
    grant exact "$caps"
    grant other "$caps"
    grant second "$caps"
    grant principal "$caps" --origin-site-id "$site"
    grant remote "$caps" --remote-node-origin-site-id "$site"
    grant lapsed "$caps" --lifetime-secs 1
    make_key "member-$service_slug"
    admit_member "member-$service_slug" "$caps" >/dev/null
    sleep 2
    for shape in g01_full g02_exact g03_none g04_other g05_second_key g06_remote_principal g07_remote_node g08_class g09_lapsed g10_no_key; do
        want="$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]]["today"][sys.argv[3]])' "$work/rows.json" "$service" "$shape")"
        got="$(call "$shape" "$service" "$params")"
        checked=$((checked + 1))
        listed="${expected_live["$service $shape"]:-}"
        if [[ -n "$listed" && "$got" == "$want" ]]; then
            note "FAIL $service $shape: answers $got as the table records, but it is listed as an expected difference (${expected_why["$service $shape"]}); remove the line"
            failed=1
            row_failed=1
        elif [[ -n "$listed" && "$got" == "$listed" ]]; then
            note "EXPECTED $service $shape: recorded $want, live $got: ${expected_why["$service $shape"]}"
            per_shape[$shape]=$((${per_shape[$shape]:-0} + 1))
        elif [[ "$got" == "$want" ]]; then
            note "PASS $service $shape: $got"
            per_shape[$shape]=$((${per_shape[$shape]:-0} + 1))
        else
            note "FAIL $service $shape: recorded $want, live $got ($(tail -c 300 "$work/call.err" | tr '\n' ' '))"
            failed=1
            row_failed=1
        fi
    done
    if ((!row_failed)); then
        [[ "$gap" != none ]] && gap_matched+=("$service ($gap)")
        for gate in "${gate_rows[@]}"; do [[ "$gate" == "$service" ]] && gate_matched+=("$service"); done
    fi
done

for mode in forward unsigned; do
    [[ -s "$work/proxy-$mode.err" ]] && note "the $mode proxy reported: $(tail -c 1500 "$work/proxy-$mode.err")"
done
note "rows replayed: ${#rows[@]}; calls compared: $checked"
for shape in "${!per_shape[@]}"; do note "matched $shape: ${per_shape[$shape]}"; done
note "gate rows matched in every shape: ${#gate_matched[@]} (${gate_matched[*]})"
note "gap rows matched in every shape: ${#gap_matched[@]} (${gap_matched[*]})"
if ((${#rows[@]} < 20 || ${#gate_matched[@]} < 3 || ${#gap_matched[@]} < 3)); then
    note "FAIL fewer than 20 rows, 3 gate rows or 3 gap rows replayed"
    failed=1
fi
for shape in g01_full g02_exact g03_none g04_other g05_second_key g06_remote_principal g07_remote_node g08_class g09_lapsed g10_no_key; do
    ((${per_shape[$shape]:-0} >= 2)) || { note "FAIL shape $shape matched fewer than 2 rows"; failed=1; }
done
if ((failed)); then
    note "authority answer table proof FAILED"
    exit 1
fi
note "authority answer table proof PASSED"
