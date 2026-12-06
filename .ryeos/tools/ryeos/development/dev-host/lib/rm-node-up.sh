#!/usr/bin/env bash
# ryeos:signed:2026-12-06T09:25:47Z:91b38556de4f3b8197a943074ebd06b8468a82a582a69af58a4ac5d524da50a5:TqjIaH0lIMyjdLleQrh5mfy/CDsVf1qLyUigon1EM5rsSje4Xq0lPB0YxD20IDcAEEuMQqgitvn0ypwIZmPyDg==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# Externally invoked host helper in the development bundle; lib/ is excluded
# from Tool resolution, so this is signed source, not an admitted Tool. It
# grants no RyeOS authority.
#
# rm-node-up.sh: take one `Remote node build` CI run to a started roadmap node
# with a clean `ryeos node doctor`, through the restricted sudoer only.
#
#   rm-node-up.sh <track> <profile> <host-class> <run-id> <bind> --node-root DIR --node-table PATH [options]
#     --node-root DIR    the directory that holds each track's folder (required);
#                        the node's app root is DIR/<track>/app
#     --node-table PATH  the node table (required): an absolute path to a file you own
#                        that group and others cannot write
#     --memory-bytes N   enclosing memory ceiling for `host setup` (default
#                        1073741824). This helper refuses more than 1 GiB: the
#                        machine is shared. The standing release node needs 4 GiB
#                        for cargo_vendor (it peaked at 3.12 GiB with the daemon in
#                        the same cgroup; 1 GiB OOM-killed the daemon) and gets it
#                        from `ryeos node host setup --node-memory-bytes 4294967296`
#                        in its own install recipe, not from this helper.
#     --processes M      task ceiling for `host setup` (default 512)
#     --controller-reserve-bytes R  memory kept for the daemon inside the
#                        ceiling (default 268435456); no job gets more than the
#                        ceiling less this
#     --controller-oom-score-adj S  the daemon's oom_score_adj, -999 to -1
#                        (default -500); jobs can lower themselves no further
#     --scopes yes|no    whether the host class requires process scopes, so one root
#                        `host setup` runs (required; the node table says which)
#     --throwaway        confirms, never replaces, the node table's check: a build whose manifest
#                        says build_profile other than release (a test build carries the
#                        Claude Code stub driver; an absent or unknown value is refused) installs only when the track's own
#                        node table row exists, says yes in its Throwaway cell and names that profile
#                        in its Build profile cell, and this flag is also given
#     --bundle-trust     also pass each staged bundle's PUBLISHER_TRUST.toml that
#                        names the development key's fingerprint and nothing else
#     --operator-keys-dir DIR  initialise the node with the thread-held roadmap
#                        operator key DIR/roadmap-operator.pem (created by
#                        rm-node-keys.sh when absent) as its operator key, and record
#                        its fingerprint for this track in --registry. Given with
#                        --registry, or neither; without them the node makes its own.
#                        Init seals a copy of that key at the node's operator key path
#                        under the platform unlock source, so the node's operator commands
#                        need no RYEOS_CLIENT_KEY. The plain DIR/roadmap-operator.pem
#                        stays where it is, outside the node: keep it in sealed storage
#                        or remove it, and a plain copy may survive in backups.
#     --registry PATH    the registered test keys (G-7) to record the operator key in
#     --no-dev-trust     initialise the node with no development trust file at all, so
#                        it pins the official key only (the init default). Refused
#                        with --bundle-trust, and refused when any staged bundle's
#                        PUBLISHER_TRUST.toml names the development key (a dev-signed
#                        build could not verify its own bundles, and a refused init
#                        still spends an incarnation). The lifecycle log records it.
#
# Steps, each skipped when the node's lifecycle log already records it, so a
# restart resumes: staged, installed, initialised, provisioned (only when the
# class needs process scopes), started, doctor. The stage id is `r<run-id>`.
# The lifecycle log is <node-root>/<track>/lifecycle.log.
#
# The environment hazard: `ryeos` resolves its node from $RYEOS_APP_ROOT and
# the user's own data directory when no root is given. This helper exports
# RYEOS_APP_ROOT to the node's app root and passes --app-root to every command
# that takes it. It refuses a bind that is not on 127.0.0.1; the app root's
# admission is the installed root rules' check, which this passes through. Never run it for a build that did not
# come from `fetch-ci-build.sh` with a recorded run id. That is the sibling
# helper in this folder; RM_NODE_FETCH names another, which must be an absolute
# path to a file you own that group and others cannot write.
set -euo pipefail

usage() { sed -n '/^#   rm-node-up.sh/,/^# class needs/p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
[[ $# -ge 5 ]] || usage
track=$1 profile=$2 class=$3 run=$4 bind=$5; shift 5
memory=1073741824 processes=512 reserve=268435456 oom_score=-500 bundle_trust=0 no_dev_trust=0 throwaway=0 scopes= node_root= node_table= operator_keys_dir= registry=
while [[ $# -gt 0 ]]; do
    case $1 in
        --node-root) node_root=${2:?}; shift 2 ;;
        --node-table) node_table=${2:?}; shift 2 ;;
        --memory-bytes) memory=${2:?}; shift 2 ;;
        --processes) processes=${2:?}; shift 2 ;;
        --controller-reserve-bytes) reserve=${2:?}; shift 2 ;;
        --controller-oom-score-adj) oom_score=${2:?}; shift 2 ;;
        --scopes) scopes=${2:?}; shift 2 ;;
        --bundle-trust) bundle_trust=1; shift ;;
        --no-dev-trust) no_dev_trust=1; shift ;;
        --throwaway) throwaway=1; shift ;;
        --operator-keys-dir) operator_keys_dir=${2:?}; shift 2 ;;
        --registry) registry=${2:?}; shift 2 ;;
        *) usage ;;
    esac
done

[[ $no_dev_trust == 0 || $bundle_trust == 0 ]] || { echo "rm-node-up: --no-dev-trust and --bundle-trust name opposite things; give one" >&2; exit 2; }
[[ -n $operator_keys_dir && -n $registry ]] || [[ -z $operator_keys_dir && -z $registry ]] \
    || { echo "rm-node-up: --operator-keys-dir and --registry go together" >&2; exit 2; }
[[ $track =~ ^[a-z][a-z0-9-]{0,30}[a-z0-9]$ && $track != stage ]] || { echo "rm-node-up: bad track name: $track" >&2; exit 2; }
[[ $profile =~ ^[a-z][a-z0-9-]*$ && $class =~ ^[a-z][a-z0-9_-]*$ ]] || { echo "rm-node-up: bad profile or class" >&2; exit 2; }
[[ $run =~ ^[0-9]+$ ]] || { echo "rm-node-up: the run id must be a number" >&2; exit 2; }
[[ $bind =~ ^127\.0\.0\.1:[0-9]{1,5}$ ]] || { echo "rm-node-up: the bind must be 127.0.0.1:<port>, got $bind" >&2; exit 2; }
[[ $memory =~ ^[1-9][0-9]*$ && $processes =~ ^[1-9][0-9]*$ ]] || { echo "rm-node-up: ceilings must be positive integers" >&2; exit 2; }
[[ $scopes == yes || $scopes == no ]] || { echo "rm-node-up: --scopes yes|no is required: say whether the class's process scopes are required (the node table says)" >&2; exit 2; }
[[ -n $node_root ]] || { echo "rm-node-up: --node-root DIR is required: the directory that holds each track's folder" >&2; exit 2; }
[[ $node_root == /* && $node_root != / && -d $node_root && -O $node_root ]] || { echo "rm-node-up: --node-root must be an existing absolute directory owned by you, got $node_root" >&2; exit 2; }
node_root="${node_root%/}"
root_mode="$(stat -c %a -- "$node_root")"
(( (8#$root_mode & 8#022) == 0 )) || { echo "rm-node-up: --node-root must not be writable by group or others (mode $root_mode): $node_root" >&2; exit 2; }
(( memory <= 1073741824 && processes <= 512 )) || { echo "rm-node-up: ceilings above 1 GiB / 512 processes are refused; the machine is shared" >&2; exit 2; }

here="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=rm-node-table.sh
. "$here/rm-node-table.sh"
[[ -n $node_table ]] || { echo "rm-node-up: --node-table PATH is required: the node table that records each track" >&2; exit 2; }
private_file "rm-node-up: --node-table" "$node_table" || exit 2
if [[ -n $registry ]]; then
    # shellcheck source=rm-node-members.sh
    . "$here/rm-node-members.sh"
    private_file "rm-node-up: --registry" "$registry" || exit 2
    # Refused before init: the operator key could not be recorded afterwards.
    registry_fingerprints "$registry" >/dev/null || { echo "rm-node-up: the key registry $registry is unusable" >&2; exit 4; }
    # The thread-held keys never sit in any node's state: not under an
    # operator's own node, not the node root itself, and not inside a track's
    # folder (one with an app root or a lifecycle log, or a row in the table).
    refuse_operator_root "$operator_keys_dir" || exit 3
    keys_real="$(realpath -m -- "$operator_keys_dir")" root_real="$(realpath -m -- "$node_root")"
    if [[ $keys_real == "$root_real" ]]; then
        echo "rm-node-up: --operator-keys-dir $operator_keys_dir is the node root itself" >&2; exit 3
    fi
    if [[ $keys_real == "$root_real"/* ]]; then
        keys_track=${keys_real#"$root_real"/}; keys_track=${keys_track%%/*}
        if [[ -e $root_real/$keys_track/app || -e $root_real/$keys_track/lifecycle.log ]] \
            || node_table_cell "$node_table" "$keys_track" "Throwaway" >/dev/null 2>&1; then
            echo "rm-node-up: --operator-keys-dir $operator_keys_dir lies inside the node track $keys_track" >&2; exit 3
        fi
    fi
    # The keys directory's own form, checked before anything is fetched or
    # installed (rm-node-keys.sh checks it again when it makes or reads the key).
    [[ $operator_keys_dir == /* && -d $operator_keys_dir && -O $operator_keys_dir && ! -L $operator_keys_dir \
        && $(stat -c %a -- "$operator_keys_dir") == 700 ]] \
        || { echo "rm-node-up: --operator-keys-dir must be an existing absolute directory you own, mode 0700, not a link: $operator_keys_dir" >&2; exit 3; }
fi
fetch="${RM_NODE_FETCH:-$here/fetch-ci-build.sh}"
[[ -z ${RM_NODE_FETCH:-} ]] || private_file "rm-node-up: RM_NODE_FETCH" "$fetch" || exit 2
root="$(cd "$here/../../../../../.." && pwd)"
stage_id="r$run"
prefix="/opt/ryeos-rm-$track"
base="$node_root/$track"
app_root="$base/app"
platform_unlock_file="$base/platform-unlock"
log="$base/lifecycle.log"
ryeos="$prefix/bin/ryeos"

mkdir -p "$base"
chmod 0755 "$base"
# A track is installed fresh each time (decision 8): no state, keys or log from an
# earlier life of the track may be picked up. rm-node-down archives the log and
# deletes the app root, so either one still present here was not made by a clean
# down and is refused rather than resumed as a new install.
if [[ ! -e $log ]]; then
    if [[ -e $app_root ]] && [[ -n "$(ls -A "$app_root" 2>/dev/null)" ]]; then
        echo "rm-node-up: $app_root is not empty and this track has no lifecycle log: it was not made by this helper; remove it by hand if it is yours" >&2
        exit 2
    fi
elif grep -q ' removed$' "$log"; then
    echo "rm-node-up: the lifecycle log of $track records a removal; rm-node-down archives it, so this is not a clean track" >&2
    exit 2
fi
touch "$log"
done_step() { grep -q " $1\$" "$log"; }
mark() { printf '%s %s\n' "$(date -u +%FT%TZ)" "$1" >> "$log"; echo "rm-node-up[$track]: $1"; }

# Every ryeos call sees this node and no other.
export RYEOS_APP_ROOT="$app_root"
unset RYEOS_CLIENT_KEY || true

if ! done_step staged && ! done_step installed; then
    "$fetch" "$run" "$stage_id"
    mark staged
fi
# A build whose manifest names a profile other than release (a test build carries
# the Claude Code stub driver) runs only on a track the caller asserts is
# throwaway; an absent field reads as release. Read from the stage before the
# install, or from the installed copy when the stage is already gone.
if ! done_step installed; then
    manifest="/var/tmp/ryeos-rm/stage/$stage_id/BUILD-SOURCE.json"
else
    manifest="$prefix/BUILD-SOURCE.json"
fi
[[ -r $manifest ]] || { echo "rm-node-up: cannot read the build manifest $manifest" >&2; exit 1; }
build_profile="$(python3 -I -c 'import json,sys; v=json.load(open(sys.argv[1])).get("build_profile"); print(v if isinstance(v,str) else "")' "$manifest")"
# Typed: only the exact words release and test are known; an absent or any other
# value is refused, never read as release.
case $build_profile in
    release|test) ;;
    "") echo "rm-node-up: refusing: the build manifest $manifest has no build_profile (a build that does not say what it is is not installed)" >&2; exit 3 ;;
    *) echo "rm-node-up: refusing: unknown build_profile '$build_profile' in $manifest" >&2; exit 3 ;;
esac
if [[ $build_profile != release ]]; then
    # The track's own node table row decides, as data: it must exist, be marked
    # throwaway, and name this build profile in its Build profile cell (the last
    # cell). --throwaway is a second confirmation, never the only check.
    row_throwaway="$(node_table_cell "$node_table" "$track" "Throwaway")" || { echo "rm-node-up: refusing: run $run is a '$build_profile' build and track $track has no usable row in the node table ($node_table)" >&2; exit 3; }
    [[ $row_throwaway == yes ]] || { echo "rm-node-up: refusing: run $run is a '$build_profile' build and the node table row for $track does not say yes in its Throwaway cell" >&2; exit 3; }
    row_profile="$(node_table_cell "$node_table" "$track" "Build profile")" || exit 3
    [[ $row_profile == "$build_profile" ]] || { echo "rm-node-up: refusing: the node table row for $track says build profile '$row_profile', the build is '$build_profile'" >&2; exit 3; }
    [[ $throwaway == 1 ]] || { echo "rm-node-up: a '$build_profile' build also needs --throwaway as the caller's confirmation" >&2; exit 2; }
fi
done_step "profile-$build_profile" || mark "profile-$build_profile"
if ! done_step installed; then
    sudo -n /usr/local/sbin/ryeos-rm-node install "$track" "$stage_id" </dev/null
    rm -rf "/var/tmp/ryeos-rm/stage/$stage_id"
    mark installed
fi
[[ -x $ryeos ]] || { echo "rm-node-up: $ryeos is missing after install" >&2; exit 1; }

if ! done_step initialised; then
    dev_trust="$root/.dev-keys/PUBLISHER_DEV_TRUST.toml"
    [[ -f $dev_trust ]] || { echo "rm-node-up: $dev_trust is missing" >&2; exit 1; }
    dev_fp="$(python3 -I - "$dev_trust" <<'PY'
import sys, tomllib
print(tomllib.load(open(sys.argv[1], "rb"))["fingerprint"])
PY
)"
    if [[ $no_dev_trust == 1 ]]; then
        # Official trust only. A build whose bundles are signed by the development key
        # cannot verify under it, so refuse that before init (a refused init spends an
        # incarnation). The check reads the staged bundles' own trust files.
        while IFS= read -r f; do
            names_dev="$(python3 -I - "$f" "$dev_fp" <<'PY'
import sys, tomllib
doc = tomllib.load(open(sys.argv[1], "rb"))
print("yes" if doc.get("fingerprint") == sys.argv[2] else "no")
PY
)"
            [[ $names_dev == no ]] || { echo "rm-node-up: refusing --no-dev-trust: $f names the development key, so run $run is dev-signed and would not verify without it" >&2; exit 3; }
        done < <(find "$prefix/share/ryeos" -name PUBLISHER_TRUST.toml | sort)
        trust_args=()
        printf '%s no-dev-trust (official trust only; no --trust-file passed)\n' "$(date -u +%FT%TZ)" >> "$log"
    else
        build_commit="$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["commit"])' "$prefix/BUILD-SOURCE.json")"
        [[ $build_commit =~ ^[0-9a-f]{7,64}$ ]] || { echo "rm-node-up: bad commit in $prefix/BUILD-SOURCE.json" >&2; exit 1; }
        built_hash="$(git -C "$root" show "$build_commit:.dev-keys/PUBLISHER_DEV_TRUST.toml" | sha256sum | cut -d' ' -f1)"
        [[ $built_hash == "$(sha256sum "$dev_trust" | cut -d' ' -f1)" ]] || { echo "rm-node-up: the dev trust file in this checkout differs from the one in the build's commit $build_commit" >&2; exit 1; }
        trust_args=(--trust-file "$dev_trust")
        if [[ $bundle_trust == 1 ]]; then
            while IFS= read -r f; do
                fp_ok="$(python3 -I - "$f" "$dev_fp" <<'PY'
import sys, tomllib
doc = tomllib.load(open(sys.argv[1], "rb"))
print("yes" if doc.get("fingerprint") == sys.argv[2] and set(doc) <= {"fingerprint", "owner"} else "no")
PY
)"
                if [[ $fp_ok == yes ]]; then
                    trust_args+=(--trust-file "$f")
                    printf '%s trust-file %s sha256 %s\n' "$(date -u +%FT%TZ)" "$f" "$(sha256sum "$f" | cut -d' ' -f1)" >> "$log"
                else
                    echo "rm-node-up: not passing $f (it names more than the development key)" >&2
                fi
            done < <(find "$prefix/share/ryeos" -name PUBLISHER_TRUST.toml | sort)
        fi
        printf '%s trust-file %s sha256 %s\n' "$(date -u +%FT%TZ)" "$dev_trust" "$(sha256sum "$dev_trust" | cut -d' ' -f1)" >> "$log"
    fi
    # A fresh node binds to the substrate it runs on. For a native install that is
    # the same measurement scripts/pkg/install-local-direct.sh makes: sha256 over
    # the protocol line and the sha256 of each required binary, protocol 1.
    substrate_digest="$({
        printf '%s\n' 'ryeos/native-substrate/v1'
        for binary in ryeosd ryeos; do
            [[ -f "$prefix/bin/$binary" && ! -L "$prefix/bin/$binary" ]] || { echo "rm-node-up: $prefix/bin/$binary is missing" >&2; exit 1; }
            printf '%s %s\n' "$binary" "$(sha256sum -- "$prefix/bin/$binary" | cut -d' ' -f1)"
        done
    } | sha256sum | cut -d' ' -f1)"
    printf '%s substrate-digest sha256:%s protocol 1\n' "$(date -u +%FT%TZ)" "$substrate_digest" >> "$log"
    # The platform unlock source: a random secret in a 0600 file beside the
    # node's own state, never inside the app root. The daemon needs it at
    # every start; keep it where the platform's secret store would.
    if [[ ! -e $platform_unlock_file ]]; then
        (umask 077 && head -c 48 /dev/urandom | od -An -tx1 | tr -d ' \n' >"$platform_unlock_file")
    fi
    operator_args=()
    if [[ -n $operator_keys_dir ]]; then
        # The thread-held roadmap operator key, created once and never replaced.
        operator_line="$("$here/rm-node-keys.sh" roadmap-operator --keys-dir "$operator_keys_dir")" \
            || { echo "rm-node-up: the roadmap operator key in $operator_keys_dir is unusable" >&2; exit 4; }
        operator_fingerprint="$(awk '{for (i = 1; i < NF; i++) if ($i == "fingerprint") print $(i + 1)}' <<<"$operator_line")"
        [[ $operator_fingerprint =~ ^[0-9a-f]{64}$ ]] \
            || { echo "rm-node-up: rm-node-keys.sh gave no fingerprint: $operator_line" >&2; exit 4; }
        operator_args=(--operator-key "${operator_keys_dir%/}/roadmap-operator.pem")
        printf '%s operator-key roadmap-operator fingerprint %s\n' "$(date -u +%FT%TZ)" "$operator_fingerprint" >> "$log"
    fi
    "$ryeos" init --non-interactive \
        --platform-unlock-file "$platform_unlock_file" \
        --source "$prefix/share/ryeos" \
        "${trust_args[@]}" \
        "${operator_args[@]}" \
        --substrate-image-digest "sha256:$substrate_digest" --substrate-protocol 1 \
        --node-profile "$profile" --host-class "$class" \
        --bind "$bind" --app-root "$app_root" </dev/null
    if [[ -n $operator_keys_dir ]]; then
        record_test_key "$registry" roadmap-operator "$operator_fingerprint" "$track"
    fi
    mark initialised
elif [[ -n $operator_keys_dir ]]; then
    # Init already ran, so its operator key is fixed: say so rather than
    # silently ignore the option.
    echo "rm-node-up[$track]: already initialised; --operator-keys-dir is not applied and the node keeps the operator key it was made with" >&2
    printf '%s operator-key not-applied already-initialised\n' "$(date -u +%FT%TZ)" >> "$log"
fi

# A class whose process scopes are required needs one root `host setup`.
if ! done_step provisioned && ! done_step provision-skipped; then
    if [[ $scopes == yes ]]; then
        # stdin closed and a timeout, so a sudo rule that does not match fails
        # at once with sudo's own message instead of waiting on a password.
        timeout 120 "$ryeos" node host setup --confirm --app-root "$app_root" \
            --node-memory-bytes "$memory" --node-processes "$processes" \
            --controller-reserve-bytes "$reserve" --controller-oom-score-adj "$oom_score" \
            --platform-unlock-file "$platform_unlock_file" </dev/null
        mark provisioned
    else
        mark provision-skipped
    fi
fi

# Start by the node's actual state, not the log: a resumed run may find the node stopped.
status_first_line="$("$ryeos" node status --app-root "$app_root" </dev/null 2>&1 | head -1 || true)"
if [[ $status_first_line == "initialized, stopped"* ]]; then
    # A host service records the file at setup; a direct start is given it.
    start_unlock=()
    [[ $scopes == yes ]] || start_unlock=(--platform-unlock-file "$platform_unlock_file")
    "$ryeos" start --app-root "$app_root" "${start_unlock[@]}" </dev/null
    mark started
fi
port="${bind##*:}"
for _ in 1 2 3 4 5 6 7 8 9 10; do
    ss -ltnH "sport = :$port" 2>/dev/null | grep -q "$bind" && break
    sleep 1
done
ss -ltnH "sport = :$port" 2>/dev/null | grep -q "$bind" || { echo "rm-node-up: nothing is listening on $bind after start" >&2; exit 1; }
"$ryeos" node doctor --app-root "$app_root" </dev/null | tee -a "$base/doctor.log"
mark doctor
