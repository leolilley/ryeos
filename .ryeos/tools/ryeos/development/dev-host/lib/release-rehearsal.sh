#!/usr/bin/env bash
# ryeos:signed:2026-12-18T16:24:17Z:5a6f12f6871b5c1ea6c1eb882c29c8eb4965824751dd5edf5fd298318cf743c2:ed25519.ynH6FoDK7CcOHVyHm5JZNCQEfMG9sivHadbYniPTwD5teeNwSw76s7IlG7Iyy6bUgJyplE6pox43XtDPq6PXAQ==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked host helper in the development bundle; lib/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# release-rehearsal.sh: drive a development-key rehearsal of the native release
# path on three THROWAWAY local nodes: a release authority (default track
# rr-rel), a bundle-source registry (rr-src) and a consumer on the standard
# profile (rr-con). Nodes come up and go down only through rm-node-up.sh and
# rm-node-down.sh; this script stages nothing by hand and reads, never writes,
# the --imports tree. Dev trust is deliberate (rehearsal); no official key is
# ever passed and no publish workflow is touched.
#
#   release-rehearsal.sh <step> --node-root DIR --node-table PATH --work DIR [options]
#     steps: up inputs calibrate genesis successor consumer down all
#     --work DIR          run directory: run.jsonl (one JSON line per command), state/, out/, done/
#     --run N             `Remote node build` CI run id for every track (up)
#     --run-rel/--run-src/--run-con N   one track's run id, overriding --run: each
#                         track installs a build of its own profile's bundle set
#                         (release-authority, bundle-source, standard), because a
#                         build stages only its own set's bundles
#     --scopes yes|no     whether the host class needs process scopes (up)
#     --throwaway, --bundle-trust   passed through to rm-node-up.sh
#     --rel/--src/--con T            track names (rr-rel rr-src rr-con)
#     --bind-rel/--bind-src/--bind-con ADDR   (127.0.0.1:18781/2/3)
#     --imports DIR       import trees for the release node's environment products (inputs)
#     --environment-json F  the four-selection execution_environment object (default <imports>/execution-environment.json)
#     --project-path P --snapshot-hash H   the admitted development project and its pushed snapshot
#     --members a,b       successor bundles, in order (no default)
#     --update-member M --update-snapshot-hash H   one extra single-bundle successor
#     --older-coordinate F  JSON with the five hashes of an older set, for the rollback check (consumer)
#     --catalog-namespace rehearsal  --channel rehearsal  --set-name bundle-source  --remote-name bundle-source
#                         (a dev-keyed rehearsal never uses the name `official`: refused)
#     --target-json '{"kind":"portable"}'  --protocol 1  --trust-epoch 1
#     --publisher-key F --publisher-bearer-file F --publisher-bundle-release-root D --publisher-bind ADDR
#     --publisher-exe P   absolute path of the publisher executable (default /usr/bin/ryeos-bundle-publisher)
#     --accept-consumer-grant   grant C's operator key a plain local_client grant on the registry
#     --timeout SECS      per release operation (default 7200)
#     --force             rerun a step whose done marker exists
# Each step skips when work/done/<step> exists, so a restart resumes. A command
# that exits nonzero stops the script with its refusal printed; it is recorded.
#
# BLOCKED stops (printed as `BLOCKED: <question>`, exit 3, never guessed):
#   calibrate  environment: no way was found in code to turn an --imports tree
#              into the four product witness / qualification selections; they
#              must be given as --environment-json.
#   calibrate/genesis/successor  Q11: no command that prints a project's pushed
#              snapshot hash was identified; --project-path and --snapshot-hash
#              are required.
#   genesis    Q6: provisioning the constrained publisher is `node host setup`
#              with five --publisher-* flags (root route); needs the key,
#              bearer file and installed bundle-release root options, and a
#              refusal from host setup stops here.
#   genesis    Q10: whether a plain grant of C's operator key is accepted on the
#              registry is untraced; needs --accept-consumer-grant.
#   successor  Q8: the bundle-source member list differs between the deploy doc
#              (central-auth and bundle-source) and the profile (bundle-source
#              only); --members is required, no default.
#   consumer   Q12: C's Core must equal the Core the genesis built; a refusal
#              "differs from the pinned substrate tree" is reported as blocked.
#   consumer   older set: the five-hash coordinate of an older set is not in any
#              release result; --older-coordinate FILE is required for the
#              rollback check (a prior update report's `coordinate` object works).
# Open facts recorded, not blocked: Q3 (expected_catalog_sequence is sent as the
# candidate's sequence, head + 1), Q7 (no set hash in the capability report: the
# update report, active-bundle-selection.json and bundle list are recorded), Q9
# (what registry inspect returns for an absent head is recorded as seen).
set -euo pipefail
# The operator's shell may export RYEOS_APP_ROOT for another node; nothing here,
# and no helper it calls, may inherit it. Every node call sets its own below.
started_app_root=${RYEOS_APP_ROOT:-}
unset RYEOS_APP_ROOT

here="$(cd "$(dirname "$0")" && pwd)"
repo="$(cd "$here/../../../../../.." && pwd)"
usage() { sed -n '/^#   release-rehearsal.sh/,/^# that exits/p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
die() { echo "release-rehearsal: $*" >&2; exit 2; }
blocked() { echo "BLOCKED: $*" >&2; exit 3; }
[[ $# -ge 1 ]] || usage
step=$1; shift
rel=rr-rel src=rr-src con=rr-con bind_rel=127.0.0.1:18781 bind_src=127.0.0.1:18782 bind_con=127.0.0.1:18783
node_root= node_table= work= run= run_rel= run_src= run_con= scopes= imports= envjson= project= snap= members= upd_member= upd_snap= older=
ns=rehearsal channel=rehearsal set_name=bundle-source remote=bundle-source target='{"kind":"portable"}' protocol=1 epoch=1
pkey= pbearer= proot= pbind=127.0.0.1:18790 pexe=/usr/bin/ryeos-bundle-publisher timeout=7200 force=0 grant=0 up_flags=()
while [[ $# -gt 0 ]]; do
    case $1 in
        --node-root) node_root=${2:?}; shift 2 ;; --node-table) node_table=${2:?}; shift 2 ;;
        --work) work=${2:?}; shift 2 ;; --run) run=${2:?}; shift 2 ;; --scopes) scopes=${2:?}; shift 2 ;;
        --run-rel) run_rel=${2:?}; shift 2 ;; --run-src) run_src=${2:?}; shift 2 ;; --run-con) run_con=${2:?}; shift 2 ;;
        --throwaway|--bundle-trust) up_flags+=("$1"); shift ;;
        --rel) rel=${2:?}; shift 2 ;; --src) src=${2:?}; shift 2 ;; --con) con=${2:?}; shift 2 ;;
        --bind-rel) bind_rel=${2:?}; shift 2 ;; --bind-src) bind_src=${2:?}; shift 2 ;; --bind-con) bind_con=${2:?}; shift 2 ;;
        --imports) imports=${2:?}; shift 2 ;; --environment-json) envjson=${2:?}; shift 2 ;;
        --project-path) project=${2:?}; shift 2 ;; --snapshot-hash) snap=${2:?}; shift 2 ;;
        --members) members=${2:?}; shift 2 ;; --update-member) upd_member=${2:?}; shift 2 ;;
        --update-snapshot-hash) upd_snap=${2:?}; shift 2 ;; --older-coordinate) older=${2:?}; shift 2 ;;
        --catalog-namespace) ns=${2:?}; shift 2 ;; --channel) channel=${2:?}; shift 2 ;;
        --set-name) set_name=${2:?}; shift 2 ;; --remote-name) remote=${2:?}; shift 2 ;;
        --target-json) target=${2:?}; shift 2 ;; --protocol) protocol=${2:?}; shift 2 ;; --trust-epoch) epoch=${2:?}; shift 2 ;;
        --publisher-key) pkey=${2:?}; shift 2 ;; --publisher-bearer-file) pbearer=${2:?}; shift 2 ;;
        --publisher-bundle-release-root) proot=${2:?}; shift 2 ;; --publisher-bind) pbind=${2:?}; shift 2 ;;
        --publisher-exe) pexe=${2:?}; shift 2 ;; --accept-consumer-grant) grant=1; shift ;;
        --timeout) timeout=${2:?}; shift 2 ;; --force) force=1; shift ;;
        *) usage ;;
    esac
done
case $step in up|inputs|calibrate|genesis|successor|consumer|down|all) ;; *) usage ;; esac
for v in node_root node_table work; do [[ -n ${!v} ]] || die "--${v//_/-} is required"; done
# The official channel accepts only the compiled official publishers; a release
# signed with the dev key is never published under that name.
[[ $ns != official && $channel != official ]] || die "refused: a dev-key rehearsal never uses the catalog namespace or channel \`official\`"
[[ $node_root == /* && $node_table == /* && $work == /* ]] || die "--node-root, --node-table and --work must be absolute"
# Never a node root, or a track's app root, that is an operator's own node: the
# default app roots, system node state, or the app root this shell was started
# with. A track's app root also may not hold that app root. The node root itself
# may hold other nodes' tracks (only this run's tracks are touched).
refuse_root() {
    local r holds=${2:-no}; r="$(realpath -m -- "$1")"
    case $r in
        "$HOME"/.local/share/ryeos*|/var/lib/ryeos*) die "refused: $1 resolves under an operator's own node state ($r)" ;;
    esac
    if [[ -n $started_app_root ]]; then
        local a; a="$(realpath -m -- "$started_app_root")"
        if [[ $r == "$a" || $r == "$a"/* ]] || [[ $holds == yes && $a == "$r"/* ]]; then
            die "refused: $1 ($r) overlaps the RYEOS_APP_ROOT this shell exported ($a)"
        fi
    fi
    return 0
}
refuse_root "$node_root"
for t in "$rel" "$src" "$con"; do refuse_root "$node_root/$t/app" yes; done
mkdir -p "$work"/{state,out,done}; chmod 0700 "$work"
seq_file="$work/state/.seq"

# ---- plumbing -------------------------------------------------------------
pyj() { python3 -I -c "$@"; }
# Write the signed descriptor text of the last `remote-descriptor` answer ($LAST)
# to state/src-descriptor.yaml; refuse an answer whose text is not signed.
save_signed_descriptor() {
    pyj 'import json,sys
y = json.load(sys.stdin).get("yaml")
if not isinstance(y, str) or not y.startswith("# ryeos:signed:"):
    sys.exit("remote-descriptor gave no signed yaml descriptor")
sys.stdout.write(y)' <<<"$LAST" > "$work/state/src-descriptor.yaml" \
        || die "the registry node's remote-descriptor answer carries no signed yaml descriptor"
}
# Print the first value stored under KEY anywhere in the JSON on stdin ("" when absent).
jfind() { pyj 'import json,sys
def f(o,k):
    if isinstance(o,dict):
        if k in o: return o[k]
        for v in o.values():
            r=f(v,k)
            if r is not None: return r
    elif isinstance(o,list):
        for v in o:
            r=f(v,k)
            if r is not None: return r
try: r=f(json.load(sys.stdin),sys.argv[1])
except Exception: r=None
print("" if r is None else (r if isinstance(r,str) else json.dumps(r)))' "$1"; }
sget() { [[ -s $work/state/$1 ]] && cat "$work/state/$1" || true; }
sput() { printf '%s' "$2" > "$work/state/$1"; }
need() { local v; v="$(sget "$1")"; [[ -n $v ]] || die "state '$1' is missing: run the earlier step first"; printf '%s' "$v"; }
app() { echo "$node_root/$1/app"; }
bin() { echo "/opt/ryeos-rm-$1/bin/ryeos"; }
now() { date -u +%FT%TZ; }
# One JSON line per command: step, time UTC, command, exit, key outputs.
logline() { # step cmd exit key=value...
    local s=$1 c=$2 e=$3; shift 3
    python3 -I -c 'import json,sys
a=sys.argv; kv=dict(x.split("=",1) for x in a[5:] if "=" in x)
print(json.dumps({"step":a[1],"time_utc":a[2],"command":a[3],"exit":int(a[4]),"outputs":kv}))' "$s" "$(now)" "$c" "$e" "$@" >> "$work/run.jsonl"
}
LAST=
# run_in TRACK STEP KEYS -- ryeos args...: run the track's ryeos on its own app root, record, stop on failure.
run_in() {
    local track=$1 st=$2 keys=$3; shift 4
    local n; n=$(( $(cat "$seq_file" 2>/dev/null || echo 0) + 1 )); echo "$n" > "$seq_file"
    local o="$work/out/$n.out" e="$work/out/$n.err" rc=0 kv=() k v
    ( cd "$work" && RYEOS_APP_ROOT="$(app "$track")" "$(bin "$track")" "$@" ) </dev/null >"$o" 2>"$e" || rc=$?
    LAST="$(cat "$o")"
    for k in $keys; do v="$(jfind "$k" <<<"$LAST")"; [[ -z $v ]] || kv+=("$k=$v"); done
    if [[ $rc -ne 0 ]]; then
        local code; code="$(grep -ohE '[a-z][a-z_]+_(refused|exists|unrooted|unavailable)' "$o" "$e" | head -1 || true)"
        logline "$st" "ryeos $*" "$rc" "refusal=$code" "output=$n"
        echo "release-rehearsal: step $st FAILED (exit $rc, refusal ${code:-none}): ryeos $*" >&2; cat "$e" "$o" >&2; exit 1
    fi
    logline "$st" "ryeos $*" 0 "${kv[@]}" "output=$n"
    echo "release-rehearsal[$st]: ryeos ${*:1:3} ok"
}
# Operator service call. Form: `ryeos execute service:<name> --no-stream '<one JSON object>'`
# (bundles/core/.ryeos/node/commands/execute.yaml: single_json_object_arg, flag no-stream;
#  crates/bin/cli/src/arg_bind.rs:48 binds a lone JSON object argument as the input).
svc() { local track=$1 st=$2 keys=$3 name=$4 json=$5; run_in "$track" "$st" "$keys" -- execute "service:$name" --no-stream "$json"; }
mkjson() { pyj 'import json,sys
d={}
for a in sys.argv[1:]:
    k,v=a.split("=",1); d[k]=json.loads(v)
print(json.dumps(d))' "$@"; }
jq_s() { printf '"%s"' "$1"; }
# poll status until terminal; leaves the result in LAST.
await_op() {
    local track=$1 st=$2 op=$3 t0=$SECONDS state
    while :; do
        svc "$track" "$st-status" "state" "bundle-release/status" "$(mkjson operation_id="$(jq_s "$op")")" >/dev/null
        state="$(jfind state <<<"$LAST")"
        case $state in
            completed) return 0 ;;
            failed|cancelled) echo "release-rehearsal: operation $op $state: $LAST" >&2; logline "$st" "operation $op" 1 "state=$state" "error=$(jfind error <<<"$LAST")"; exit 1 ;;
        esac
        (( SECONDS - t0 < timeout )) || { echo "release-rehearsal: operation $op still '$state' after ${timeout}s; rerun the step to keep waiting" >&2; sput "pending-$st" "$op"; exit 1; }
        sleep 15
    done
}
need_project() { [[ -n $project && -n $snap ]] || blocked "Q11: how a project gets a pushed snapshot hash was not identified in code; give --project-path and --snapshot-hash"; }
step_done() { [[ $force == 0 && -e $work/done/$1 ]]; }
mark() { : > "$work/done/$1"; }
start_node() { run_in "$1" "$2" "" -- start --app-root "$(app "$1")"; sleep 5; }
stop_node() { run_in "$1" "$2" "" -- stop --app-root "$(app "$1")"; sleep 3; }

# ---- steps ----------------------------------------------------------------
do_up() {
    [[ $scopes =~ ^(yes|no)$ ]] || die "up needs --scopes yes|no"
    local run_of_rel=${run_rel:-$run} run_of_src=${run_src:-$run} run_of_con=${run_con:-$run} r
    for r in "$run_of_rel" "$run_of_src" "$run_of_con"; do
        [[ $r =~ ^[0-9]+$ ]] || die "up needs a run id for every track: --run N, or --run-rel/--run-src/--run-con"
    done
    for spec in "$rel release-authority $bind_rel $run_of_rel" "$src bundle-source $bind_src $run_of_src" "$con standard $bind_con $run_of_con"; do
        local t p b
        read -r t p b r <<<"$spec"
        local cmd=("$here/rm-node-up.sh" "$t" "$p" local "$r" "$b" --node-root "$node_root" --node-table "$node_table" --scopes "$scopes" "${up_flags[@]}")
        local rc=0; "${cmd[@]}" || rc=$?
        logline up "${cmd[*]}" "$rc" "track=$t" "profile=$p" "run_id=$r"
        [[ $rc -eq 0 ]] || { echo "release-rehearsal: rm-node-up failed for $t" >&2; exit 1; }
        # This run brought the track up; down removes only tracks listed here.
        echo "$t" >> "$work/state/tracks-up"
        local f
        for f in "/opt/ryeos-rm-$t/bin"/*; do
            [[ -f $f ]] && logline up "sha256 $f" 0 "track=$t" "run_id=$r" "binary=$(basename "$f")" "sha256=$(sha256sum -- "$f" | cut -d' ' -f1)"
        done
    done
    # Identities the later steps pin: the release node into the registry's uploader list and grants.
    run_in "$rel" up "fingerprint public_key site_id" -- remote-descriptor --name "$rel" --url "http://$bind_rel"
    sput rel-fp "$(jfind fingerprint <<<"$LAST")"; sput rel-pub "$(jfind public_key <<<"$LAST")"; sput rel-site "$(jfind site_id <<<"$LAST")"
    run_in "$src" up "fingerprint" -- remote-descriptor --name "$remote" --url "http://$bind_src"
    # `remote-descriptor` answers {descriptor, yaml}; `remote pin` takes the signed
    # `yaml` text (its first line is `# ryeos:signed:`), never the parsed descriptor.
    save_signed_descriptor
    [[ -n $(sget rel-fp) && -n $(sget rel-pub) ]] || die "could not read the release node's fingerprint and public key from its descriptor"
}

do_inputs() {
    [[ -n $imports && -d $imports ]] || die "inputs needs --imports DIR (read only)"
    local dest="$node_root/$rel/imports"
    if [[ -e $work/state/imports-copied && -d $dest ]]; then
        logline inputs "imports already copied by this run" 0 "imports=$dest"
    else
        [[ ! -e $dest ]] || die "$dest exists already and this run did not copy it"
        cp -a --no-preserve=ownership -- "$imports" "$dest"     # copy only; $imports is never written
        : > "$work/state/imports-copied"
        logline inputs "cp -a $imports $dest" 0 "imports=$dest"
    fi
    # A run whose up saved no signed descriptor exports it again from the registry
    # node (a read of that node, no change to it).
    if [[ ! -s $work/state/src-descriptor.yaml ]]; then
        run_in "$src" inputs "" -- remote-descriptor --name "$remote" --url "http://$bind_src"
        save_signed_descriptor
    fi
    # Named remote on the release node and on the consumer; both pin the registry's descriptor (the consumer
    # pins now, while running: Q13).
    local t
    for t in "$rel" "$con"; do
        run_in "$t" inputs "" -- remote pin "$remote" --descriptor "$work/state/src-descriptor.yaml"
    done
}

do_calibrate() {
    need_project
    [[ -n $envjson ]] || envjson="$imports/execution-environment.json"
    [[ -f $envjson ]] || blocked "environment: the four execution_environment selections (python_runtime, platform, cargo_vendor, static_link_inputs, each {product_witness_hash, qualification_attestation_hash}) cannot be derived from an imports tree by anything found in code; give --environment-json"
    svc "$rel" calibrate "calibration_run_attestation_hash substrate_product_witness_hash substrate_product_witness_signer_fingerprint" \
        bundle-release/authority-calibrate \
        "$(mkjson project_path="$(jq_s "$project")" source_snapshot_hash="$(jq_s "$snap")" execution_environment="$(cat "$envjson")")"
    local cal="$LAST"; printf '%s' "$cal" > "$work/state/calibration.json"
    local dev_trust="$repo/.dev-keys/PUBLISHER_DEV_TRUST.toml" pubfp
    pubfp="$(pyj 'import sys,tomllib; print(tomllib.load(open(sys.argv[1],"rb"))["fingerprint"])' "$dev_trust")"
    sput publisher-fp "$pubfp"
    local req
    req="$(python3 -I -c 'import json,sys
c=json.loads(sys.argv[1]); ev=c["evidence"]; a=sys.argv
d={"calibration_run_attestation_hash":c["calibration_run_attestation_hash"],"project_path":a[2],"catalog_namespace":a[3],
 "publisher_fingerprint":a[4],"authorized_uploaders":[a[5]],"trust_epoch":int(a[6]),
 "substrate_build_witness_hash":c["substrate_product_witness_hash"],
 "substrate_build_signer_fingerprint":c["substrate_product_witness_signer_fingerprint"],"publisher_executable_path":a[7]}
for lane in ("portable","native","substrate","core_seed"):
    d[lane+"_qualification_owner_principal"]=ev[lane]["owner_principal"]
    d[lane+"_qualification_attestation_hash"]=ev[lane]["qualification_attestation_hash"]
print(json.dumps(d))' "$cal" "$project" "$ns" "$pubfp" "$(need rel-fp)" "$epoch" "$pexe")"
    svc "$rel" measure "bundle_publication_policy_section_digest" bundle-release/authority-measure "$req"
    # The section is the measured bundle_publication_policy object (JSON is valid YAML).
    printf '%s' "$LAST" | pyj 'import json,sys; print(json.dumps(json.load(sys.stdin)["bundle_publication_policy"],indent=1))' > "$work/state/section.yaml" \
        || die "authority-measure returned no bundle_publication_policy"
    sput calibration-hash "$(jfind calibration_run_attestation_hash <<<"$cal")"
}

prepare_nodes() { # policy to all three, grants, publisher, restart
    local t
    # Refusals first, before anything is changed, so a blocked run can be resumed.
    [[ $grant == 1 ]] || blocked "Q10: the class and scopes of the consumer operator key's grant on the registry (a plain local_client grant from another node's operator key) are untraced; rerun with --accept-consumer-grant to try the plain grant"
    # Constrained publisher on the release node: five --publisher-* flags with `host setup` (root route).
    pkey=${pkey:-$repo/.dev-keys/PUBLISHER_DEV.pem}
    [[ -f $pkey ]] || blocked "Q6: no publisher key file; give --publisher-key (0600)"
    [[ -n $proot ]] || proot="/opt/ryeos-rm-$rel/share/ryeos/bundle-release"
    [[ -d $proot ]] || blocked "Q6: no installed bundle-release root at $proot; give --publisher-bundle-release-root"
    [[ -x $pexe ]] || blocked "Q6: the publisher executable $pexe is not installed; give --publisher-exe"
    [[ -n $pbearer ]] || { pbearer="$work/state/publisher.bearer"; [[ -f $pbearer ]] || { (umask 077; head -c 32 /dev/urandom | base64 > "$pbearer"); }; }
    for t in "$rel" "$src" "$con"; do stop_node "$t" genesis-prepare; done
    for t in "$rel" "$src" "$con"; do
        run_in "$t" genesis-prepare "status receipt" -- node policy-apply bundle_publication "$work/state/section.yaml" --app-root "$(app "$t")" --json
    done
    # Admit the release node on the registry (stopped target) with exactly the scopes catalog publication uses.
    local site; site="$(need rel-site)"; [[ $site == site:* ]] || site="site:$site"
    local sc="ryeos.execute.service.bundle-catalog/upload,ryeos.execute.service.bundle-catalog/publish,ryeos.execute.service.bundle-catalog/inspect,ryeos.execute.service.bundle-catalog/resolve"
    run_in "$src" genesis-prepare "" -- authorize-client --custody file --public-key "$(need rel-pub)" --remote-node-origin-site-id "$site" --label "$rel" --scopes "$sc"
    if [[ $grant == 1 ]]; then
        # The raw ed25519 public key of C's operator signing key (the last 32 bytes of its DER public form).
        local ckey="$(app "$con")/.ryeos/node/operator/signing/private_key.pem" cpub
        [[ -f $ckey ]] || die "consumer operator key not found at $ckey"
        cpub="$(openssl pkey -in "$ckey" -pubout -outform DER | tail -c 32 | base64 -w0)"
        [[ -n $cpub ]] || die "could not derive the consumer operator public key"
        run_in "$src" genesis-prepare "" -- authorize-client --custody file --public-key "$cpub" --label "$con" --scopes "ryeos.execute.service.bundle-catalog/resolve,ryeos.execute.service.objects/closure/get"
    fi
    "$pexe" --prepare-policy "$work/state/section.yaml" --catalog-namespace "$ns" > "$work/state/publisher-policy.json"
    logline genesis-prepare "$pexe --prepare-policy" 0 "publisher_policy=$work/state/publisher-policy.json"
    # 4 GiB: a cargo_vendor step on a release-authority node peaked at 3.12 GiB
    # (memory.peak 3349053440, mostly page cache of the platform and vendor
    # trees, charged to the node's one cgroup with the daemon); at 1 GiB the
    # kernel killed the daemon mid-vendor. This release node is the one node on
    # the shared machine allowed more than 1 GiB, and only when 5 GiB is
    # available at this step; otherwise the step is refused, never shrunk.
    "$here/release-memory-check.sh" 4294967296 5368709120 \
        || die "the release node's 4 GiB host setup was refused: the machine needs 5 GiB available at this step (see the line above)"
    local rc=0 cmd=(node host setup --confirm --app-root "$(app "$rel")" --node-memory-bytes 4294967296 --node-processes 512 --controller-reserve-bytes 536870912 --controller-oom-score-adj -500
        --publisher-key "$pkey" --publisher-bearer-file "$pbearer" --publisher-policy "$work/state/publisher-policy.json"
        --publisher-bundle-release-root "$proot" --publisher-bind "$pbind")
    ( cd "$work" && RYEOS_APP_ROOT="$(app "$rel")" timeout 180 "$(bin "$rel")" "${cmd[@]}" ) </dev/null >"$work/out/publisher-setup.out" 2>&1 || rc=$?
    logline genesis-prepare "ryeos ${cmd[*]}" "$rc" "output=publisher-setup.out"
    [[ $rc -eq 0 ]] || { cat "$work/out/publisher-setup.out" >&2; blocked "Q6: publisher host setup refused (exit $rc); the declaration may need the root route this host's rules do not cover"; }
    for t in "$rel" "$src" "$con"; do start_node "$t" genesis-prepare; run_in "$t" genesis-prepare "" -- node doctor --app-root "$(app "$t")"; done
}

do_genesis() {
    need_project
    [[ -f $work/state/section.yaml ]] || die "run calibrate first"
    [[ -e $work/done/genesis-prepare ]] || { prepare_nodes; mark genesis-prepare; }
    # Registry before any head exists (what inspect says for an absent head is recorded, Q9).
    ( svc "$src" genesis "catalog_publication_attestation_hash current" bundle-catalog/inspect "$(mkjson catalog_namespace="$(jq_s "$ns")")" ) || true
    svc "$rel" genesis "operation_id state" bundle-release/bootstrap \
        "$(mkjson project_path="$(jq_s "$project")" catalog_remote="$(jq_s "$remote")" source_snapshot_hash="$(jq_s "$snap")" \
            target="$target" catalog_namespace="$(jq_s "$ns")" channel="$(jq_s "$channel")" set_name="$(jq_s "$set_name")")"
    local op; op="$(jfind operation_id <<<"$LAST")"; [[ -n $op ]] || die "bootstrap returned no operation_id"
    sput genesis-op "$op"
    await_op "$rel" genesis "$op"
    record_coords genesis 0
}
record_coords() { # label sequence
    local r="$LAST" k v
    for k in generation_hash generation_attestation_hash core_generation_hash bundle_set_hash catalog_publication_attestation_hash; do
        v="$(jfind "$k" <<<"$r")"; [[ -z $v ]] || sput "$k" "$v"
    done
    sput head-sequence "$2"
    logline "$1" "coordinates" 0 "bundle_set_hash=$(sget bundle_set_hash)" "catalog_publication_attestation_hash=$(sget catalog_publication_attestation_hash)" "sequence=$2"
}

submit_one() { # member snapshot
    local seqn=$(( $(need head-sequence) + 1 ))
    svc "$rel" "successor-$1" "operation_id state" bundle-release/submit "$(mkjson \
        project_path="$(jq_s "$project")" catalog_remote="$(jq_s "$remote")" source_snapshot_hash="$(jq_s "$2")" bundle_name="$(jq_s "$1")" \
        target="$target" build_profile='"release"' substrate_protocol="$protocol" \
        predecessor_set_hash="$(jq_s "$(need bundle_set_hash)")" \
        predecessor_catalog_publication_attestation_hash="$(jq_s "$(need catalog_publication_attestation_hash)")" \
        expected_catalog_sequence="$seqn" catalog_namespace="$(jq_s "$ns")" channel="$(jq_s "$channel")")"
    local op; op="$(jfind operation_id <<<"$LAST")"; [[ -n $op ]] || die "submit returned no operation_id"
    await_op "$rel" "successor-$1" "$op"
    record_coords "successor-$1" "$seqn"
}
do_successor() {
    need_project
    [[ -n $members ]] || blocked "Q8: the deploy doc says the bundle-source set is core + central-auth + bundle-source, the profile and fixture say core + bundle-source; give --members"
    local m; IFS=, read -ra ml <<<"$members"
    for m in "${ml[@]}"; do submit_one "$m" "$snap"; done
    if [[ -n $upd_member ]]; then
        [[ -n $upd_snap ]] || die "--update-member needs --update-snapshot-hash"
        submit_one "$upd_member" "$upd_snap"
    fi
    run_in "$src" successor "catalog_publication_attestation_hash" -- execute service:bundle-catalog/inspect --no-stream "$(mkjson catalog_namespace="$(jq_s "$ns")")"
}

do_consumer() {
    local a; a="$(app "$con")" req="$work/state/consumer-request.yaml"
    # Strict request shape; no `category:` key (the strict type rejects unknown fields).
    cat > "$req" <<YAML
schema: ryeos.bundle-set-update-request.v1
operation: stopped_exact_set_update
catalog_remote: $remote
catalog_namespace: $ns
selection:
  mode: channel
  set_name: $set_name
  channel: $channel
  expected_catalog_publication_attestation_hash: $(need catalog_publication_attestation_hash)
operator_signing_key: $a/.ryeos/node/operator/signing/private_key.pem
YAML
    stop_node "$con" consumer
    local rc=0
    ( cd "$work" && RYEOS_APP_ROOT="$a" "$(bin "$con")" node bundle-set update "$req" --app-root "$a" --json ) </dev/null >"$work/out/update.out" 2>"$work/out/update.err" || rc=$?
    logline consumer "ryeos node bundle-set update $req --app-root $a --json" "$rc" "selection_hash=$(jfind selection_hash < "$work/out/update.out")" "installed_set_digest=$(jfind installed_set_digest < "$work/out/update.out")"
    if [[ $rc -ne 0 ]]; then
        cat "$work/out/update.err" "$work/out/update.out" >&2
        grep -q "differs from the pinned substrate tree" "$work/out/update.err" "$work/out/update.out" \
            && blocked "Q12: the consumer's Core is not byte-identical to the Core the genesis built; initialise it from the bootstrap Core product"
        exit 1
    fi
    jfind coordinate < "$work/out/update.out" > "$work/state/coordinate-last.json"
    start_node "$con" consumer
    run_in "$con" consumer "" -- node doctor --app-root "$a"
    run_in "$con" consumer "" -- bundle list
    logline consumer "active-bundle-selection" 0 "selection=$(tr -d '\n' < "$a/.ryeos/node/active-bundle-selection.json")"
    # Offer an older set again: refused in code without the explicit rollback flag.
    [[ -n $older && -f $older ]] || blocked "older set: no five-hash coordinate of an older set is available from release results; give --older-coordinate FILE for the rollback check"
    stop_node "$con" consumer
    python3 -I - "$older" "$req" "$work/state/older-request.yaml" <<'PY'
import json, sys
o = json.load(open(sys.argv[1])); keys = ["catalog_publication_attestation_hash", "catalog_publication_hash", "catalog_snapshot_hash", "set_attestation_hash", "set_hash"]
lines = open(sys.argv[2]).read().split("selection:")[0] + "selection:\n  mode: exact\n" + "".join(f"  {k}: {o[k]}\n" for k in keys)
lines += "operator_signing_key:" + open(sys.argv[2]).read().split("operator_signing_key:")[1]
open(sys.argv[3], "w").write(lines)
PY
    rc=0
    ( cd "$work" && RYEOS_APP_ROOT="$a" "$(bin "$con")" node bundle-set update "$work/state/older-request.yaml" --app-root "$a" --json ) </dev/null >"$work/out/older.out" 2>"$work/out/older.err" || rc=$?
    local code; code="$(grep -ohE 'catalog_(rollback|equivocation)_refused' "$work/out/older.out" "$work/out/older.err" | head -1 || true)"
    logline consumer "ryeos node bundle-set update older-request.yaml" "$rc" "refusal=$code"
    [[ $rc -ne 0 && $code == catalog_rollback_refused ]] || { cat "$work/out/older.err" "$work/out/older.out" >&2; die "expected catalog_rollback_refused, got exit $rc code '${code:-none}'"; }
    start_node "$con" consumer
    echo "release-rehearsal[consumer]: older set refused with $code"
}

do_down() {
    # Only the tracks this run brought up, most recent first; a track name that
    # is not one of this run's three is refused, never taken down.
    local t rc
    [[ -s $work/state/tracks-up ]] || die "no track was brought up by this run (no $work/state/tracks-up)"
    for t in $(tac "$work/state/tracks-up" | awk '!seen[$0]++'); do
        [[ $t == "$con" || $t == "$src" || $t == "$rel" ]] \
            || die "refused: $t in $work/state/tracks-up is not one of this run's tracks"
        rc=0; "$here/rm-node-down.sh" "$t" --own-history-only --node-root "$node_root" --node-table "$node_table" ${scopes:+--scopes "$scopes"} || rc=$?
        logline down "rm-node-down.sh $t" "$rc" "track=$t"
        [[ $rc -eq 0 ]] || { echo "release-rehearsal: rm-node-down failed for $t" >&2; exit 1; }
    done
}

run_step() { if step_done "$1"; then echo "release-rehearsal: $1 already done (use --force)"; else "do_$1"; mark "$1"; fi; }
if [[ $step == all ]]; then for s in up inputs calibrate genesis successor consumer down; do run_step "$s"; done; else run_step "$step"; fi
