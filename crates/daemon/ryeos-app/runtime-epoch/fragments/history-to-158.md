---
row: X-83
summary: The per-epoch history that sat above the hand-edited constant, epochs 1 to 158, verbatim.
---
The current operator schema epoch. Any other epoch is refused by ordinary
open and reset by the explicit execution-history reset; no stored row of an
earlier epoch gains authority through defaults or migration. Epoch 132: every
stored digest and canonical text is ryeos canonical JSON (Lillux encoding);
rows written by the field-order encoder of epoch 131 do not re-verify.
Epoch 133: a content-addressed direct command closure carries its required,
nullable `host_origin`; epoch-132 capsules lack it and refuse.
Epoch 134: `thread_runtime.process_quarantine` records the attached identity
recovery cannot prove gone; an epoch-133 store lacks the column and refuses.
Epoch 135: `runtime_snapshot_qualification_authority` retains the signed
generation and lifecycle closure each qualification occurrence was created
under; an epoch-134 store lacks the table and refuses.
Epoch 136: `external_qualification_worker_process` retains the protocol the
node selected for the Q Worker and its holding's filesystem authority; an
epoch-135 store lacks the columns and refuses.
Epoch 137: `dedicated_session.worker_trusted_holding` records the host
lifetime a trusted-process-group Worker was launched under before it is
spawned; an epoch-136 store lacks the column and refuses.
Epoch 138: `credential_profile` records its activation source
(`activation_json`, required) and the keyed digests of slot values it was
last used with (`slot_value_digests_json`, nullable); an epoch-137 store
lacks both columns and refuses.
Epoch 139: `dedicated_session.continued_from_placement` records the
completed predecessor placement a worker continuation was admitted from,
with a unique partial index so a predecessor is continued at most once; an
epoch-138 store lacks the column and refuses.
Epoch 140: stored `launch_metadata` is launch-metadata schema 38 (it carries
the run deadline share) sealing admitted launch capsule schema 39; an
epoch-139 store holds rows of earlier schemas, which the strict launch
decode refuses, so it is a predecessor and is reset without decoding. Any
node that wrote such rows at epoch 139 needs `ryeos node reset
execution-history` on its next upgrade. A change to
`LAUNCH_METADATA_SCHEMA_VERSION` or `ADMITTED_LAUNCH_CAPSULE_SCHEMA_VERSION`
is an epoch cut: they move together with this constant.
Epoch 141: every retained external execution binding generation embeds the
controller transport contract, which is now schema 3: each declared network
input carries `required`, so a binding written at epoch 140 (transport
schema 2) no longer decodes and the strict decode on open would refuse it.
An epoch-140 store is a predecessor and is reset without decoding; a node
that wrote such rows (a controller or origin holding retained bindings)
needs `ryeos node reset execution-history` on its next upgrade. A change to
`EXTERNAL_CONTROLLER_TRANSPORT_CONTRACT_SCHEMA` moves with this constant.
Epoch 142: the external placement binding document is schema 20 (http), 21
(relay qualification) or 22 (relay structured session), and a retained
generation embeds it, so a store holding retained bindings of schema 17-19
no longer validates on read. An epoch-141 store is a predecessor and is reset
without decoding; every node needs `ryeos node reset execution-history`
(`--schema-cut-from 141 --schema-cut-to 142`) on its next upgrade. An epoch
cut can also strand node-config items, which live outside the runtime
database and which the reset does not touch: installed external_execution,
runtime_snapshot_production and runtime_snapshot_qualification documents
signed under a retired schema are set aside as stale and reported by
`ryeos node doctor`; run `ryeos node external-execution retire
<section>/<id>` for each and compose it again after the reset. A change
to the binding schemas or to `RETIRED_BINDING_SCHEMAS` moves with this
constant. The same cut also carries the exact process identity: stored
`ExecutionProcessIdentity` and `ExactProcessIdentity` JSON (connector peer
identities, native capacity debit and recovery records, the lifecycle
marker) now require `pid_namespace`, the capturer's pid-namespace inode, so
an epoch-141 store holding identities without it no longer decodes; the
reset clears the runtime-database ones, and the same cut step re-records an
outstanding native-capacity debit or recovery record written before the cut
(the capacity files live outside the runtime database) in an unknown pid
namespace, so the next start settles that dead incarnation under the state
lock. A start that meets such a record before the cut refuses with the cure.
The same cut also changes what a retained execution realization's
`isolation_policy_digest` property means: it was the digest of the whole
node-policy generation and is now the digest of the isolation policy's own
signed section, so a recovered session survives edits to other sections. A
realization stored before the cut carries the old value and would contradict
its capsule on recovery; the reset clears the retained sessions it belongs to.
The same digest is the `policy_digest` of the isolation launch provenance kept in
thread launch metadata in this database; that row is compared with the live
admission class, so pre-cut rows would stop matching and the reset clears them.
Nothing outside this database stores it; scoped-child grants only carry it live.
Epoch 143 (one cut, several stored-shape changes; each appends its own
sentence here): the stored external terminal observation
(`ExternalTerminalObservation`) carries a required `basis` naming how the
adapter settled the termination, and its canonical form is checked with
`deny_unknown_fields`, so an epoch-142 store holding observations without it
no longer decodes. An epoch-142 store is a predecessor and is reset without
decoding; every node needs `ryeos node reset execution-history`
(`--schema-cut-from 142 --schema-cut-to 143`) on its next upgrade, heads-free.
The turn marker's required `purpose` field also moves in this epoch: a
marker without it is refused on resume (`resume_marker_without_purpose`), so
an epoch-142 chain holding such markers is reset, never read.
The compaction record's required `guard_carry` field (recent loop-guard digests, wrap-up flags and warned ages; null when loop guards are off); a record without the field is refused on resume.
The provider retry policy digest (`ryeos.directive.provider-retry-policy`) moved
from v2 to v3 inside the cut, adding `retry_after_max_ms`; the reset clears
every in-flight thread whose retry decisions sealed a v2 digest, and recovery
refuses one it still meets rather than re-deriving it.
Epoch 144: the owner+name project identity cut. Sealed project authority
carries the signer project (`pid:v1:<owner>/<name>`), head refs and
publication keys name the owner principal's storage component
(`pid-v1-<hex>`), and durable remote operations seal `remote_owner`. An
epoch-143 store is a predecessor and is reset without decoding, with the
project heads: `--schema-cut-from 143 --schema-cut-to 144
--include-project-heads --confirm-project-heads`.
Epoch 145: stored `launch_metadata` is launch-metadata schema 39 sealing
admitted launch capsule schema 40. Every resume identity and every
persisted parent context carries a required thread workload ceiling, and
the capsule commits it; an epoch-144 store holds launch rows without it,
which the strict launch decode refuses, so it is a predecessor and is reset
without decoding: `--schema-cut-from 144 --schema-cut-to 145`.
Epoch 146: stored `launch_metadata` is launch-metadata schema 40 sealing
admitted launch capsule schema 41. Every resume identity carries the
required-nullable `workspace_input` (the parent workspace generation a
detached child reads as data) and `evaluator_origin_chain` (the chain the
launch originated from), and the capsule commits both; an epoch-145 store
holds launch rows without them, which the strict launch decode refuses, so
it is a predecessor and is reset without decoding:
`--schema-cut-from 145 --schema-cut-to 146`. The same cut gives
`thread_child_link` the `cancel_on_parent_end` column, written with the
link by a detached spawn from a grant-bearing parent, and lets a detached
runtime action carry an immutable workspace operation (the
`runtime_action_intent` workspace CHECK admits `detached` beside `inline`).
The same cut gives the link the session spend draw: `spend_draw_usd_nanos`
(the slice of the session total reserved for the child, written with the
link before the child's account exists), `session_key` (the session chain
root the draw is summed under, so a successor session cannot reset its
total), `spend_released_usd_nanos` and `settled_at_ms` (written together,
only after the child's accounting settlement is durable). CHECKs: a draw
carries a session key, a release carries a draw and a settlement time, a
release never exceeds its draw, and a settled link that carries a draw
carries its release too (0 when nothing is released). A link with no draw
settles with `settled_at_ms` alone, written by the child's terminal path.
The same cut gives `thread_runtime` the `stop_origin` column beside
`stop_intent`: who wrote the stop (`explicit` or `parent_end`), written
with the intent by the first writer and kept. CHECKs: an origin is one of
the two values, and an origin carries an intent.
Epoch 147: stored `launch_metadata` is launch-metadata schema 41, which
adds the required-nullable `deadline_reserve_ms` (the reserve window a
thread seals once, at its first launch, from the limits that launch
computed, and every later launch and continuation reads unchanged). An
epoch-146 store holds launch rows without it, which the strict launch
decode refuses, so it is a predecessor and is reset without decoding:
`--schema-cut-from 146 --schema-cut-to 147`. The same cut moves the typed
runtime failure to version 2 with its `origin`; stored failures of version 1
are discarded with the execution history.
Epoch 148: failure_diagnostics. `thread_runtime` gains the nullable
`failure_diagnostics` column: the operator-side record of why a launch
ended in `engine_error` at spawn (the thread itself carries only the code
and step), a versioned typed JSON document written once, redacted and
bounded. A pre-148 store has no such column, so it is a predecessor and is
reset without decoding: `--schema-cut-from 147 --schema-cut-to 148`.

Epoch 149: stored `launch_metadata` is launch-metadata schema 42, which adds
the required-nullable `live_root_identity` to the resume context (the
device, inode and boot of the live project directory as the launch admitted
it; present exactly for a live-project run) and the required admitted
policy generation (the node policy generation digest the launch was admitted
under), so an epoch-148 store holds launch rows without them, which the
strict launch decode refuses. The same
cut gives `runtime_action_intent` the `birth_refusal` column, written once
by startup reconcile when a detached child cannot be born. The same cut
carries directive delegation: a directive whose signed header declares
`delegates` records each settled delegate as the harness-input kind
`delegate_done_turn_<t>_seq_<n>` (origin `delegate`), which a resumed run
replays exactly once from the chain's record; no column changes for it. An
epoch-148 store is a predecessor and is reset without decoding:
`--schema-cut-from 148 --schema-cut-to 149`.

Epoch 150: the project control directory is `.ryeos`. Stored
rows hold absolute paths under `<app_root>/.ryeos`, and the stored launch
authority (`ExecutionProjectAuthority`, embedded in the admitted launch
capsule, now schema 42, the thread snapshot, now schema 14, and the worker
session restore, now schema 2) denies `.ryeos` control paths only. An
epoch-149 store holds paths and authorities under the superseded control
directory, so it is a predecessor and is reset without decoding:
`--schema-cut-from 149 --schema-cut-to 150`.

Epoch 151 takes the session spend draw off `thread_child_link`: the
`spend_draw_usd_nanos`, `spend_released_usd_nanos` and `session_key`
columns, their CHECKs and the session index go, and the link keeps
`settled_at_ms` alone, settled by the child's terminal path or reconcile. No
writer ever stored a draw on a link, so nothing is lost, and no session
spend is recorded per link. An epoch-150 store is a predecessor and is reset
without decoding: `--schema-cut-from 150 --schema-cut-to 151`.

Epoch 152: approval replies. `dedicated_session_approval` gains the required
`replies_json` (the worker's three fixed replies to one approval request,
as a reply digest, the worker's own option label and the option's scope per
choice, fixed when the request arrived) and `option_set_digest` (the digest over them, which
the owner's decision must name). A pre-152 store holds approval rows
without them, so it is a predecessor and is reset without decoding:
`--schema-cut-from 151 --schema-cut-to 152`. The same cut changes the
worker event shape: every turn id is minted by the structured-session bridge
and the worker's own id, where it has one, rides beside it as
`upstream_turn_id`, so a stored turn keyed by a worker's id is not carried.

Epoch 153: the admitted launch capsule is schema 43. A direct item's closure
retains the executor's own `recording_depths`, so recovery and restore can
judge the recording depth a protocol declares without any registry. An
epoch-152 store holds direct capsules without them, which the strict capsule
decode refuses, so it is a predecessor and is reset without decoding:
`--schema-cut-from 152 --schema-cut-to 153`.

Epoch 154: the thread snapshot is schema 15. A terminal snapshot records the
run's `recording_depth`, the depth its protocol declared against what the
daemon counted among the stored events at settle. An epoch-153 store holds
snapshots without it, which the strict snapshot decode refuses, so it is a
predecessor and is reset without decoding:
`--schema-cut-from 153 --schema-cut-to 154`.

Epoch 155: the thread snapshot is schema 16. A terminal snapshot records the
run's `turn_metrics`, the daemon's own elapsed time, paused time, step count
and compaction count. An epoch-154 store holds snapshots without it, which
the strict snapshot decode refuses, so it is a predecessor and is reset
without decoding: `--schema-cut-from 154 --schema-cut-to 155`.

Epoch 156: the admitted launch capsule is schema 44. The
sealed financial authority inside it names the unit of its spend bound
(`unit` on the certificate and on the embedded tariff, in place of
`currency`), so a stored capsule of schema 43 no longer decodes. Any
earlier-epoch store is a predecessor and is reset without decoding:
`--schema-cut-from <stored epoch> --schema-cut-to 156`.

Epoch 157: a thread's later inputs are recorded as `cognition_in` with
origin `input`, where earlier stores recorded origin `operator`. No reader
takes the old origin, so a store holding it would show old inputs as
unknown and count old follow-ups toward the chain depth; any earlier-epoch
store is a predecessor and is reset without decoding:
`--schema-cut-from <stored epoch> --schema-cut-to 157`.

Epoch 158: `credential_profile` carries `owner_identity`, the principal the
creating key acted for, and ownership checks compare it. An earlier-epoch
store has no owner identity to recover; it is a predecessor and is reset
without decoding, together with a fresh operational store:
`--schema-cut-from <stored epoch> --schema-cut-to 158`.
