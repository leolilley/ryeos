# External candidate execution qualification

Status: source implementation in progress; **not yet an installed supported
execution backend**. The signed synthetic lifecycle adapter is test-only and no
production provider adapter/profile is enabled. Its results establish the native
generic runtime boundary, not qualification of a provider or another destination.

## Current acceptance boundary (September 24)

- Ordinary public external Tool execution and an equivalent recorded execution
  after real daemon restart have passed. The latter preserves action/effect/record
  identities and performs no new fixture lifecycle contact. Exact evidence is
  recorded below; this is not a completed candidate/evaluation workflow.
- Native evaluator public producer/capture/snapshot/import/bind has passed for
  the exact four-file runtime. This does not yet prove evaluator invocation.
  All 28 non-ignored focused checks pass; ten live acceptance tests remain
  explicit opt-ins. The native input probe also passes four focused tests.
- Public offline enrollment now passes the full public capture/import/bind,
  login, two exact command observations, explicit termination and confirmation
  path. The shared resource selector fix (b568018c5, six focused tests) removes
  allocation limits only when no resource was selected; the process invariant
  remains unchanged. Its fresh acceptance passed in 17.63 seconds after bundle
  refresh. The earlier failed accepted login was not retried. This is a synthetic
  account on an explicitly opted-in disposable trusted-session node, not real
  Codex enrollment or external worker qualification.
  The earlier capture mismatch was a fixture authoring error: a
  two-entry small tree reused a four-entry large-product pin. That expectation
  is now separately authored and exact capture checks remain mandatory.
- The trusted Projectless input probe now passes public producer/capture/import/
  bind and accepted execution. It observes the exact 9,688-byte runtime member
  while preserving Projectless and signed BundleExecutor capsule authority.
  Its first invocation exposed a missing private-input default cwd under disabled
  isolation; the generic spawn-only correction is committed and this refreshed
  public run verifies it. Input delivery is established, not runtime security
  qualification or confinement.
- The standalone native-mechanism probe passes three focused checks, direct
  local execution and now public admitted execution using its exact five-file
  runtime. The public test passed in 15.26 seconds: live descendant progress,
  explicit namespace settlement, exact 17-byte capture, and refusal of a
  16-byte limit, retaining Projectless and signed BundleExecutor authority.
  This is native-mechanism evidence, not the complete routed-runtime verifier.
- **The synthetic `candidate --qualification-probe` is a protocol fixture that
  prints prescribed claims, not an independent security verifier.** It checks
  digest syntax but does not inspect its subject or establish the five named
  properties. Its result must not qualify the public worker acceptance path or
  enable a production runtime. The Codex guest product activation gate remains
  refused until an actual independent verifier earns those claims.
- The signed public bounded-turn fixture now passes completion-fenced C import,
  B-rooted evaluation, integration D, D evaluation, publication and idempotent
  publication replay through the existing Worker services. It uses a scripted
  provider, synthetic qualification testimony and an in-process AppState; its
  same-process replay is not a real-daemon restart or independent runtime
  qualification. Active-turn recovery, lost acknowledgements and installed
  provider/Farm acceptance remain open.
- The connector's inherited interactive pipes now use Lillux-owned interruption
  and bounded I/O; terminal paths join the input task. Send and acknowledgement
  share one deadline, and peer EOF waits for actual close bookkeeping. Six pipe
  unit tests, the real-stdio executable harness, six connector state tests and
  ten native connector cases pass. The seven pure notification checks also pass.
  These verify prerequisites for the joined routed verifier, not runtime claims
  or installed qualification. The notification checker must receive the actual
  bounded app-server stream with experimental raw events enabled; a synthetic
  model server's summary is not interchangeable evidence.

The next joined fixture must use the existing public enrollment, original product
capture, independent qualification and composition services. Neither direct test
state writes nor the synthetic claim emitter can substitute for these boundaries.

## Render Sandbox activation qualification cut (September 26)

The inspected Render CLI source is revision
`de62fd1e2762ac25ad4ae11d086377c49fd4b299`. Its generated schema
describes two snapshot kinds. A
`runtime` snapshot captures memory and CPU state and can be restored only to
the source plan; a `filesystem` snapshot does not promise a running process.
This makes a prestarted, authority-free supervisor waiter in an exact runtime
snapshot a candidate for durable bootstrap. It is **not** proof that Render
restores that process, its sockets, or its network route. The CLI's run API is
streamed SSE and supplies no established detached-supervisor lifetime; a
successful shell or stream exit cannot stand in for authenticated readiness.

The first installed Render fixture must establish the following order, with
exact IDs and contact counts retained at each cut:

1. Produce and pin an available, unexpired runtime snapshot in the intended
   sandbox group and source plan with an inert waiter. Establish the source
   image/file lineage through ryeos's exact artifact capture and pin chain,
   and bind the snapshot-create request to that source Sandbox. Render's
   snapshot response identifies kind, plan, group, source Sandbox and status,
   but does not attest the snapshot's memory or content digest. No controller
   signer, bootstrap capability, credential, project, or candidate may be in that
   reusable snapshot.
2. Create one Sandbox from its exact snapshot ID, requiring the same sandbox
   group and matching runtime plan. Verify the returned occurrence and region;
   separately prove that the waiter actually resumed inside this new
   occurrence. A configured snapshot digest sent in the create request is not
   provider testimony about restored bytes.
3. After ryeos commits the activation intent, prove a fresh authenticated,
   restart-safe transfer path for its sealed per-occurrence bootstrap and exact
   guest-input projection. Verify destination, byte digest, length and
   occurrence binding inside the guest, including restored network/socket
   behavior. The pinned Render CLI provides a candidate transport: `files`
   `upload` first mints a token for a requested remote path, then streams raw
   bytes for a single file (directory uploads instead use gzip-compressed tar)
   to the Sandbox proxy. Its 2xx response does not attest destination bytes,
   and token minting does not attest an upload. Use an absolute reserved
   staging path bound with the exact byte commitment to this occurrence and
   activation intent. The resumed waiter must reject traversal, symlink or
   partial-write substitution and verify the complete bytes before signed
   `Ready`. A lost token, upload, or streamed-run response is Pending, not
   permission to resend uncertain bytes or infer success. The CLI's default
   HTTP client, broad 2xx acceptance and local-file source are not themselves
   Ryeos's bounded sealed transport.
4. Require the guest's authenticated channel attachment and signed `Ready`
   before Release. A provider-Pending activation may resolve through that
   exact Ready; a provider `not_started`, wrong occurrence, stale capability,
   wrong runtime or expired attachment must refuse. The current Render create
   spec selects `deny-all` outbound networking, while the supervisor protocol
   posts to the controller. Prove a protected, reachable controller route under
   the actual Sandbox network policy and controller region; do not infer one
   from ordinary Render service private networking or from a successful file
   upload. The focused generic tests cover pending→signed Ready, not Render's
   restore, transfer or network route.
5. Prove one bounded target turn, whole-scope/writer settlement, frozen export,
   authenticated return and exact Sandbox termination. Repeat with cancellation,
   lost responses and daemon restart. Never reuse capacity on terminate ACK,
   list absence or an unobserved provider state.

Until that sequence and its malicious/negative counterparts pass on disposable
Render Sandboxes, the adapter's `activate_supervisor` and reconciliation must
remain `SupervisorPending`; this document grants no deployment or paid-provider
contact authority. The generic activation, channel and cleanup owner must not
be replaced with a Render-specific worker workflow.

The existing supervisor uses direct HTTPS POST to the signed controller
origin. The pinned Render create schema offers only `allow-all` or `deny-all`
outbound defaults, not a controller-destination allowlist. The shortest
compatible route to qualify is an explicitly signed `allow-all` outer Sandbox
policy, paired with the already-required Lillux isolated network namespace for
the untrusted candidate. Qualification must separately prove the supervisor's
exact TLS route and the candidate's inability to reach that route or arbitrary
egress in the *same* restored Sandbox. The native Lillux fixture now checks
that a candidate cannot reach a live listener in its enclosing network; its
local pass is not a Render egress or cross-region reachability result. Keeping
`deny-all` would instead require a new provider-mediated, authenticated reverse
transport; changing only an endpoint URL cannot make the current protocol
work. Neither route is enabled or qualified by this note.

## Historical implementation and acceptance chronology

The entries below retain their dated scope. Earlier statements that a boundary
was still pending describe that point in the sequence, not the current summary.

Direct evaluation is still an open endpoint gate. Channel schema 4 now names
the execution mode explicitly and carries bounded direct-command output and
target-termination observations. The existing transcript checks offsets,
commitments and cancellation; target termination is not cleanup or evaluation
acceptance. Native direct views are read-only, and existing worker/session
owners refuse a direct-mode relabel. The ordinary direct-thread admission and
result/effect-owner join are wired and component-tested. One real-daemon public
ordinary launch now passes through the native guest and exact terminal evidence;
joined independent evaluation, restart and recorded replay remain open.
Runtime epoch 61 requires
the typed session/direct allocation owner, channel schema 4, closed workload
binding schema 9 and explicit ordinary endpoint authority in retained plans;
allocation schema 5 retains the bounded compiled direct program inline;
retained earlier test nodes are not rewritten. The new direct owner uses the
existing authoritative thread snapshot and CAS capsule, not a fabricated
session/workspace. Session bindings retain provider/connector/runtime identities;
direct bindings cannot contain those fields or authorize candidate export. Direct
contact requires real born-capsule/compiler authority and an exact live launch
claim. The temporary unconditional allocation/launcher refusals are removed;
native and signed qualification gates remain. Owner/storage tests do not qualify
an external evaluator.

Wait, Detached and recovery share one Lillux-hosted execution body retaining the
existing launch claim and cleanup owners. Notification loss does not abandon
execution. Recovery classifies the exact retained capsule before local project
materialization; a committed normal settlement bypasses expired startup without
releasing the guest again. Fresh complete output waits for the exact Applied
Release receipt before normal teardown. Finalization and effect publication use
the existing ordinary owners and revalidate current authority at commit.

On September 24 the focused executor suite passed 36 tests, including five
handoff/deadline checks. Admission and delayed-Release tests passed separately.
The real-daemon `public_ordinary_external_tool_uses_captured_runtime_and_authenticated_channel`
fixture now composes public production/capture and ordinary dispatch. Its first
compile passed; execution has not yet passed. Its bounded test-only TLS relay forwards to
actual daemon routes; it does not supply authentication or Ready/Release facts
and does not qualify production listener mechanics. Stopped born roots,
restart, lost acknowledgments and equivalent replay still need joined tests.

The first public fixture attempts now establish real producer/capture,
consumer snapshot, retained-product import and exact operator binding. They
also exposed an external compiler mismatch: the ordinary builder emits
`DispatchSubprocess -> Complete`, not a one-node plan. All projection sites
now require that exact two-node shape and refuse malformed or additional work.
The corrected app external suite passes 271 tests on the native host. The
rebuilt public fixture passed the former topology boundary, then correctly
refused Core's inherited 86,400-second timeout before thread birth or allocation.
The fixture now authors a signed per-item 30-second execution policy before
capturing the consumer snapshot; it does not widen the external endpoint limit.
Native guest completion remains unproven. Keep retained test state on a device
with sufficient CAS reserve and use a short temporary root for Unix sockets;
neither a storage refusal nor a socket-path setup failure qualifies execution.

The next public run exposed a fourth, missed singleton assumption in prebirth
endpoint admission: it validated the two-node plan, then panicked while
destructuring one node. That caller now uses the same checked accessor. A
focused regression reaches the real missing-endpoint refusal instead of
panicking; no guest launch is inferred from that negative component test.
That stopped public run created no ordinary child, external allocation or
channel. The corrected preflight passed in the next run, which created a born
ordinary thread but refused its unbound source entry before allocation. Fixture
authoring now puts `source_scope` on the signed runtime executor, as required
by the ordinary source-policy resolver, rather than on the calling Tool.
The public fixture also verifies exact capsule/allocation/channel joins,
authenticated Applied output and Release, and independent occurrence termination
through read-only evidence. Successful guest completion remains pending.

The following public run reached source admission but refused the runtime
product join: the retained command uses `/ryeos/admitted-project`, while the
guest product is mounted below `/workspace`. The shared typed projection now
maps Project executables into the guest namespace without changing the retained
closure; ExecutionRuntime coordinates are unchanged. Serialized old guest
coordinates are rejected rather than repaired. State tests passed 92/92, app
external tests 273/273, and guest-runtime tests 47/47 on September 24. These
component passes are not a successful public guest launch. The app late-result
fixture now injects the adapter's explicit deadline-exceeded observation after
contact instead of racing a 500 ms startup budget against database setup;
separate tests check local deadline expiry and refusal before contact.

The corrected public run then passed source/runtime admission and reached the
allocation boundary, but its synthetic adapter exited 126. Its retained
reservation remains quarantined with no occurrence or channel. Inspection found
that the fixture provider root was mode `0755`; the adapter requires owner-only
`0700` before allocation. Future fixture setup now creates and verifies that
directory through Lillux before signing the binding. The failed directory and
reservation remain untouched; this correction has compile evidence, not yet a
successful public run. No provider or model contact occurred in these fixtures.

With the private-root fixture correction, the next public run allocated its
occurrence and started the supervisor. Attachment returned HTTP 401; the
ordinary parent then reached its signed startup deadline. The reservation is
retained quarantined, without a registered channel. Bootstrap authentication
still had an unconditional structured-session runtime lookup. It now shares
attachment's exact retained-capsule/program validation and compares the runtime
through the existing workload enum. Independent app/guest reviews found no
further session-only assumption in the inspected direct path, and 274 external
app tests passed. The corrected public fixture subsequently authenticated and
registered its channel, but native preparation failed before Ready or Release:
the Project runtime mount target `/workspace/vendor/runtime` was absent. The
launcher exited 126 without timing out. The waiting HTTP connection also closed
without a terminal response; retained evidence does not establish why. The
ordinary projection remains `created`, allocation `bound`, and channel
`prepared`; do not treat that uncertain run as completed or relaunch it.

The mount correction must preserve Lillux's refusal to create targets beneath
source-backed mounts. Prepare only admitted, typed targets in the fresh private
execution assembly after verifying its base. Session capture must exclude input
shadows and restore the original hidden base files through the existing project
capture helpers; namespace placeholders are not candidate content. Output
partitions remain separate from those shadows. This correction is implemented
and independently reviewed. Input targets and all ancestors retain inode
lifelines; capture verifies those original descriptor-relative entries after
writer death, before traversal or publication. A renamed ancestor, including
one recreated at its original spelling, refuses export rather than allowing a
relocated placeholder into the candidate. Six new target/capture regressions
pass, and the full guest-runtime suite passes 53/53 on the native host. The public fixture now
retains elapsed time, full bounded transport causes and daemon status before
Drop on observation failure; both diagnostic tests pass.

The corrected public native fixture passed on September 24 in 49.71 seconds:
root `T-8fd99085-1bcc-83ef-1866-9586da58d855` returned HTTP 200, `completed`,
and `exit:0`. Exact pinned snapshot, capsule/program/allocation/channel joins,
unique authenticated Applied Ready and Release, contiguous committed output,
actual target exit and independently retained occurrence termination all passed
the read-only evidence verifier. No session, connector, export authority or
controller process attachment remained. Channel projection is `stopping`, with
one final acknowledgment pending, separately from the proved terminated
occurrence. This live Tool executed once; it does not establish recorded replay,
bounded-turn candidate capture or provider qualification. The earlier HTTP closure
did not recur, but its cause is still unproven. Prior unresolved runs remain
untouched. Full log is retained in feature `.tmp/public-ordinary-mount-20260924.log`.

The signed Tool endpoint requirement is independent of daemon-to-daemon routing
and OS/resource suitability. Its selected exact node-binding identity enters the
ordinary execution-plan hash before effect lookup or thread birth. Recovery must
not substitute a new binding or infer local execution from missing fields. Local
dispatch explicitly refuses both unresolved and bound external requirements.

The ordinary metadata admission path now also preflights external direct
plans before birth: immutable project authority, supported one-shot protocol,
portable target/authority restrictions, exact signed installed endpoint,
execution/output budgets and offline lifecycle qualification. The compiler
reuses those plan restrictions against retained authority. This preflight does
not grant allocation or prove guest-native readiness. A shared retained
channel/allocation join verifies both owner
shapes; fresh direct activation, registration and Release check the exact current
unstopped launch owner. Historical observations survive claim rotation without
granting executable input. Connector and candidate import/export operations
remain session-only. These component joins still need public-launch acceptance.

The actual local native target-exit probe passed, including nonzero exit,
signal, pre-exec failure, cleanup distinction and descendant-held stdout.
This tests the existing Lillux owner, not a provider or a completed evaluator.

Direct launcher/supervisor components now carry one-shot stdin, both bounded
output streams and exact terminal receipts. Input stays fenced until the exact
durable release-finish acknowledgement, retains partial offsets and closes once.
The launcher requires actual Lillux target status plus both stream EOFs; an
incomplete stdin delivery cannot be a normal successful terminal observation.
The journal commits contiguous stream bytes and the transport requires the
exact terminal's authenticated `Applied` receipt. That receipt is distinct from
successful evaluation, candidate export and cleanup. Quiet control channels and
blocked control writes do not extend the execution deadline into the drain
window. Existing structured capture retains its native termination proof for
bounded post-capture acknowledgement without a second reap.

Focused tests cover source redemption from retained B (not mutable C), original
materialization-lease lifetime, simulated stdin backpressure, output framing,
mode separation, cancellation and exact terminal replay after acknowledgement
loss. These are component tests: the output fixture supplies an exit observation,
and journal fixtures sign it. They do not establish a composed native direct
launch, born-thread admission, real-daemon recovery or provider qualification.
Positive direct-entry qualification remains open. Output overflow, broken input
and launch faults currently fail closed; no authenticated `OutputLimit` result
is claimed, and forced cleanup without actual target status remains uncertain.

The direct input assembler now redeems the exact immutable project, products
and B-owned source through the real sealed-invocation decoder and existing CAS
owners. A positive component test substitutes contradictory live project files
and verifies retained bytes, descriptor/record ordering and source lease lifetime.
The compiler independently rejects a different project snapshot, writable or
environment-bearing authority, and unadmitted output authority. The born-thread
proof also joins the reservation to the endpoint selected in the sealed plan.
These checks now feed ordinary direct allocation admission; successful public
guest execution still requires the joined acceptance described above.

First direct reservation requires a non-serializable compiler proof tied to the
exact launch owner, epoch, daemon generation, thread, capsule and program. The
retained program is operational allocation/channel identity, not a new effect
coordinate or a second candidate journal. Exact reservation replay cannot change
that program; retained bytes alone do not authorize fresh input reconstruction,
activation or Release after restart. The existing lifecycle helpers now use the
closed session/direct program enum while preserving session identity. The direct
startup owner now compiles against the retained born capsule, reserves through
the existing placement owner, retains input descriptors across allocation, and
transfers them only into the first Bound activation. Retained recovery cannot
replace those inputs or renew the original startup budget. Missing activation
lifelines fail explicitly and leave contacted work subject to cleanup. The
ordinary runner join is wired but remains unqualified through a real public
guest launch.

Cancellation and command completion are distinct. A first authenticated Ready
may arrive after cancellation and must remain signed history without reopening
Release. The controller commits incoming history and sticky cancellation before
authoring acknowledgements. A complete zero exit is not success authority after
revocation. Normal post-target occurrence cleanup now has a separate entry into
the existing termination owner: the first intent requires current original
ownership and complete Applied command evidence. An existing intent allows
reconciliation, not fresh execution, after ownership changes. Automatic cleanup
preserves that retained settlement; explicit cancellation still dominates.

The ordinary StateStore terminal writer now independently checks the retained
external capsule even when allocation state is absent. A successful result
requires the exact program/base, authenticated output, occurrence-death proof
and current settlement owner under writer exclusion through signed commit. It
uses the shared ordinary result interpreter and refuses added cost, artifacts
or project-output claims. Local NodePolicy endpoint classification does not
require restart-recoverable executable bytes. Focused verification passed on
September 24: 268 app, 222 state and 31 executor tests. The two member-proof
tests also pass against a private test-signed copy of the exact current Tool
schema. Their shared size limit now covers ordinary blobs, large-manifest blobs
and chunked members before content access. These are component and signed-state
persistence checks; no joined public execution or installed provider acceptance
is claimed.

Outbound executable backlog has a separate current-authority gate from retained
history. Owner-to-supervisor Release/protocol bytes are withheld at the first
unauthorized predecessor, including one behind a transport cursor. Database or
validation errors propagate; withholding does not rewrite pending input as
never delivered. Existing urgent cancellation remains independent, and exact
late peer application evidence remains history. The guarantee is selection under
the serialized owner transaction, not instantaneous revocation of bytes already
in flight. Such uncertainty still requires cancellation and authoritative cleanup.
The node's direct-owner predicate does not open direct channel admission or make
a stale terminal observation eligible for successful effect publication.
Protocol EOF is a supervisor-only observation, not executable owner input, and
is not subject to this transport gate.

Runtime epoch 61 and guest journal epoch 10 also make pending-input revocation
direction-aware. Only owner Release/protocol bytes can be classified as revoked
input. Retained supervisor output stays uncertain until exact peer application
evidence arrives; cancellation cannot retroactively establish non-delivery.
This retention rule does not authorize fresh connector delivery after cancel or
widen the transcript's permitted arrival states. Predecessor journals are not
rewritten; no installed upgrade or qualification is claimed here.

Shared product delivery retains the existing realization leases and manifest
verification; the session caller retains its own runtime/environment/output
policy. File products use a readable Lillux descriptor acquired relative to the
retained generation and checked against the exact original mount identity;
mount-only descriptors cannot supply bytes to the guest verifier. Regression
tests exercise the production verifier, replacement refusal and lease-protected
eviction for ordinary and large-content manifests. Ordinary local and external
results can share the pure terminal-output
interpreter without fabricating a local PID or subprocess result. Native target
status, authenticated output, cleanup and effect publication remain separate
owners; the external caller is not wired yet.

Admission has two distinct stages: exact signed artifacts, binding, lifecycle
capabilities and budget authorize bounded provisioning; successful held native
preparation in the guest must precede authenticated Ready and code release.
Controller-local isolation and executable-product qualification do not attest
the guest kernel. Neither stage alone qualifies the installed provider path.

The authored, not-yet-run daemon test
`recorded_managed_realization_replays_after_daemon_restart` targets the
current-next realization-before-effect-admission correction. It reuses the
small environment-products fixture under enforced isolation, then kills/reaps
and restarts only its disposable daemon. Acceptance requires exact retained
products and action/effect/record identities, `effect_record` with no publication,
and no second managed child. The last assertion uses read-only exact-parent
runtime launch links: a public continuation-chain listing is not a separately
rooted child inventory. This is local managed-product replay qualification,
not a provider worker run or a repeat of the completed Codex runtime production.

The synthetic runtime's `--qualification-probe` emits fixed fixture claims after
checking the subject-digest argument. It exercises signed verifier execution,
testimony retention, selection and admission mechanics; it does **not** measure
the five isolation/capture properties it names. Its attestation must not activate
an installed guest runtime. Production qualification requires independent measured
evidence for the exact runtime and execution environment, including the Render
placement where those claims depend on destination capabilities.

Current continuation (2026-09-23): the joined fixture now calls public product
composition instead of manually advancing a binding head. It compares the
returned per-slot identity against independent selection/admission and retains
the original full qualification-proof assertions. Explicit bounded import policy
is fixture-owned; no ambient import roots or managed activation are granted.
Independent source review passed; this changed joined fixture has not yet run.
The successful run below predates this change and the latest network capture work.

The separate ignored daemon test
`public_retained_runtime_capture_uses_real_pinned_producer` now authors a signed
recorded producer over exact prebuilt fixture bytes, dispatches it pinned through
authenticated HTTP, and calls public product capture using the returned root.
It checks the exact producer/capsule/snapshot, operator, witness and manifest,
mutates the live input to exclude live-path authority, and repeats only capture
to check idempotence. Requests have observation deadlines; on failure the node,
bundle/user inputs and project remain retained for diagnosis, without relaunch.
It passed against a real disposable daemon in 13.29s (root
`T-85a659e6-8354-f59b-22a7-d7d523ffbcc7`), including repeat-capture identity and
live-source mutation assertions. It does not establish runtime
qualification, a completed worker, actual worker restart, or provider acceptance.

Once the single compiler slot and disk headroom are available:

```sh
cargo test --offline --locked -j1 -p ryeosd \
  --features scheduling,model-provider-setup --test external_adapter \
  external_adapter_restart_e2e::public_retained_runtime_capture_uses_real_pinned_producer \
  -- --ignored --exact --nocapture --test-threads=1
```

This uses disposable test nodes and current populated signed core/workflow test
artifacts, never the installed operator node. Do not treat an observation timeout
as permission to dispatch the producer again.

The separate ignored test
`public_codex_runtime_production_captures_real_workspace_output` exercises the
existing Codex production graph with the exact predownloaded large executable.
It uses public import/bind, one durable accepted launch, exact root reads and
public workspace-output capture. It checks the output tree against the input
chunks, inspects authoritative receipts, and repeats capture without repeating
production. It does not qualify the runtime or invoke a model/worker. Source
review and compilation completed. After correcting the fixture bundle path and
removing an invalid protected-PATH override from the signed producer definition,
root `T-8d144a96-1eb3-2fd9-df6d-275ef2304862` and inline child
`T-4e8ab8e9-75a0-354e-0b61-33c4d2bd4ede` completed. Exact tree/chunk verification,
private-generation output and repeated capture assertions passed. The test then
failed an incorrect two-receipt assertion: the action has one receipt, while
the return node contributes the second graph step but no action receipt. Source
now expects one; independent review and read-only retained-state checks confirm
that contract. The full corrected test has not been rerun; completed production
was not relaunched. Its retained witness is
`a4022be908f32037c81d2607bf8012c99d094cc9434dd38a6db14c64a995caae`, manifest
`82415171bc7d06d0410b8d8c007e78107030242507ffe9e3f0b1828dbb555c4b`.
This proves production/capture, not runtime qualification or effect-record replay.
Four bounded input-staging tests and all14 authoring-contract tests passed. Required
inputs are `RYEOS_TEST_PINNED_CODEX`,
`RYEOS_TEST_CODEX_GUEST_RUNTIME_PRODUCER`, and
`RYEOS_TEST_CODEX_GUEST_RUNTIME_PRODUCER_SHA256`. The producer must be the exact
static published payload; enforced isolation and existing resource floors are
not weakened. Pre-boot input staging uses one bounded stable descriptor read,
checks the authored hash before installation, and refuses an occupied target.

Reconciliation with current `next` preserves two distinct identities: the
historical product capture recipe and the later consumer's signed relationship.
Compatible consumption does not recapture/relabel the witness and does not
manufacture qualification. The later signed relationship is retained in the
selection identity; exact producer invocation, product bounds, trusted source,
manifest verification and required qualification remain mandatory. Capture and
qualification creation retain their strict historical relationship checks.
All12 state product-composition tests pass, including later compatible reuse,
incompatible producer/product/bounds refusal and selection-identity movement
without witness relabelling. Actual-daemon later-consumer composition remains
an open joined gate.

Latest public-route fixture (2026-09-23): session50048 passed in97.18s using the
pinned Codex binary and a credential-free local scripted model server. Assertions
covered public bounded-turn completion, the exact completion fence, imported C,
closed writable membership, replay of the retained turn without another command
reservation or controller exchange, independent fixture evaluation of C and D,
integration and publication through the existing services. The fixture evaluator
is not the pending installed external deterministic evaluator. This in-process
AppState/public-dispatch test does not prove actual-daemon active restart,
lost-ack recovery, Render qualification or a Farm solve. No paid model, Render
or simulator contact occurred. Successful fixture node state was ephemeral;
the passing run did not emit all root/C/D coordinates, so it is not a complete
retained acceptance packet.

Earlier public-route run: after the normal focused signed bridge
refresh, root `T-2c093b6b-40fb-3f1b-53d6-3fd94094f560` failed with
`root-owned external candidate cleanup remains unresolved`. Its synthetic
occurrence remains quarantined with activation and termination intents but no
terminal observation. The session is admitted, send boundary none, with no
commands or controller HTTPS requests. The failure state is retained; no
replacement was launched. This is not a passing turn or cleanup proof, and the
returned cleanup error does not establish the original activation failure.
No live provider, paid model or simulator contact occurred in that run.

The subsequent diagnostic correction preserves the exact normal managed-runtime
fallback error through the existing root failure guard when cleanup refuses.
Its typed cleanup marker is non-retryable and carries no arbitrary cleanup
error/source text. It preserves the same root audience as normal fallback; an
open runtime payload is not a sanitized diagnostic. Existing terminal-content
bounds remain in force. The fixture now retains its separate synthetic provider
journal too. Three focused diagnostic regressions and all fourteen terminal
module tests pass in the compiled executor test binary. These checks do not
settle the previous quarantine. The joined fixture has since passed as described
above, without retrying the old root or claiming that old occurrence is settled.

Read-only startup review also found two unqualified boundaries. The signed
readiness timeout is checked at polling-loop entry, but blocking lifecycle
contact can consume a fresh full contact timeout and author Release afterward.
Startup expiry must constrain both contact and the authoritative Release
transition without renewing on recovery; the channel execution deadline is a
different budget. A late Ready must not release the candidate. Separately, the
synthetic adapter has no complete terminal-settlement path for staging or
pre-supervisor failures. Pending safely retains uncertainty, but cannot establish
cleanup liveness. These are source findings, not a diagnosis of the retained
run: absent activation/terminal files or an exited server do not prove that no
descendant was launched.

Both corrections now have authored source, focused regressions and the joined
fixture pass described above. Strict reservation schema 3 retains
one capsule-derived startup anchor/expiry; startup advance must carry the
original live monotonic cap through contact and first Release. Independent
review required preserving the live cap between phases and refusing late child
success after expiry. Six focused Lillux deadline checks and three lifecycle
runner tests passed. Complete late adapter observations require retention
without treating an expired contact as successful continuation. App settlement
now commits late evidence and quarantine together, including duplicate/Pending
observations. Strict adapter decoding
uses closed diagnostics instead of retaining response-bearing error causes.
The first app compilation found four test-only protected-frame Debug bounds;
the assertions were corrected without adding Debug to those frames.

Current focused app execution passes: 59 database/channel/connector tests,
33 placement tests, 7 import/recovery tests and 2 adapter decoder tests. These
cover atomic late evidence/quarantine, original startup caps, exact retained
Release replay, lease ownership and authoritative import fixtures. The private
Unix-socket fixture required host permission after the tool sandbox refused
socket creation. Old fixture expectations were updated to use the readiness
owner and exact applied acknowledgements, not weakened production admission.
An unused test-only frame-application wrapper was then removed. Joined protocol
compilation and the signed hosted-worker source preflight now pass. The public
bounded-turn and actual-daemon execution remain separate gates; these are not
installed proofs.

The synthetic adapter's exact occurrence lock and schema-2 activation phases
separate Staging, SpawnIntent, ServerBound and FencedBeforeSpawn. Only a positive
Staging record can be fenced into no-spawn evidence. Missing state or uncertain
SpawnIntent remains Pending. New executable fault cases reuse the real adapter
over retained state in fresh processes; this is adapter-process recovery, not
daemon restart or installed-provider qualification. The stale-record helper
correction and executable cases passed source review. The first executable group
passed normal activation/exact termination and the Staging fence. The SpawnIntent
fault test instead hit the harness's five-second adapter limit before its expected
failure; its phase was not retained, so no no-process conclusion is justified.
The reviewed fixture correction retains failed journals and gives only debug
artifact activation a bounded 30-second allowance, with a 90-second controller
observation horizon. Production deadlines and exact fault assertions are unchanged.
The corrected protocol binary compiled successfully, and all three activation
cases passed (29.96 seconds). This proves the exact injected SpawnIntent fault
remains Pending through fresh adapter processes; it does not settle the older
public-run quarantine or qualify daemon restart. The signed admission group
passed when rerun on the project filesystem: all three signed-worker admission
cases, missing-runtime-claim refusal and hosted-worker signed-source preflight.
Its first attempt ran out of space copying fixture artifacts on `/tmp`, before
admission; that environment failure is not counted as a product refusal.

## Lifecycle capability admission (2026-09-23)

### Subsequent network-input capture source cut

The public pass above predates the next finite source change. Its focused
capture/journal/supervisor unit tests now pass; the joined public path still
needs rebuilding and requalification. Controller transport schema2 requires
explicit bounded target-local resolver/hosts selectors; bootstrap schema6 carries
them. Fresh supervisor creation captures those inputs through shared Lillux
regular-file mechanics. Journal epoch5/store identity2 retain their exact bytes
and policy digest, and recovery/attachment use retained capture without reopening
the source files. Engine capture retains its existing namespace/app-root checks.

The entrypoint now preserves the original sealed bootstrap; fixed descriptor
rebinding belongs to a separately identity-checked execution projection. Capture
is never included in candidate authority. JSON recovery bounds are enforced
before owned allocation, with fixed decode diagnostics. Independent source reviews
found and resolved the two bounded/diagnostic issues. Current focused results:
Lillux sealed capture2 and network10, state transport4 and supervisor journal12,
and supervisor lib23 passed (one subprocess-only helper is ignored by default).
The first supervisor checks caught a missing test-only base64 import and an
invalid placeholder CA in the recovery fixture; the fixture now uses the shared
valid test CA without weakening TLS validation. Executable-boundary6 and engine
capture4 subsequently passed as well. Joined daemon tests remain a separate gate. Repository
validation15tests and scoped source checks pass.

This is occurrence-local protected capture, not controller attestation of target
DNS bytes, complete network/streaming qualification or installed provider evidence.
No new provider, candidate, evaluation or publication workflow is introduced.

### Real-daemon recovery fixture preparation

The existing signed-adapter daemon restart test only checks bundle retention;
it does not launch an active worker. The in-process public-turn fixture also
substitutes its config and vault in memory. Neither is a substitute for an
active-command crash through actual daemon routes.

A new test-support-only placement credential provisioner verifies an admitted
binding's retained signature/body and current node identity before opening the
installed persistent vault. It provisions through the existing opaque placement
credential API; it does not expose a raw vault key, replace AppState, create an
allocation or author channel readiness. Four unit tests cover vault reopen,
immutable credential-generation refusal, wrong-node refusal and signed-body
tamper refusal. All four now pass. The changed-secret assertion checks the exact
inner immutable-generation cause beneath the store-lock context and verifies
unchanged sealed store bytes. The helper is not a production operator
provisioning service.

Signed worker/profile/recipe and candidate-operation source generation is now
shared in `support/candidate_authoring.rs`. Existing protocol fixtures pass an
explicit repository source root and still own runtime production, qualification,
dispatch and result assertions. All 17 extracted raw/byte-raw source literals
match the retained pre-extraction helper bodies. This is source comparison,
not compiled behavior or full-file equivalence; the old complete protocol file
was not retained separately.

Exact runtime binding authoring needs the semantic identity of the actual worker
consumer's admitted product slot. The existing composition response now projects
`selection_identity_digests` from its reverified resolved selection, using the
same canonical digest method as external-program admission. It does not expose
a bearer grant or accept caller-authored proof. The joined fixture must consume
that response, not fabricate producer coordinates or reconstruct selection JSON.
State identity/admission, application composition9 and pure response-shape tests
pass. The real response-to-binding-to-launch path still requires execution.

Actual-daemon recovery still needs persistent signed worker/runtime fixture
setup using those sources, supervisor traffic through the daemon's real routes,
and a bounded observable active-command cut. An interrupted command is cleanup-only unless the specific
continuation boundary supports recovery. A complete retained export/import is
a separate crash case and must preserve exact C without a replacement turn.

### Lifecycle requirements

External requirement schema 6 adds an explicit
`required_lifecycle_capabilities` set using the existing lifecycle contract
vocabulary. Missing fields, unknown capabilities and predecessor schema 5 are
refused; there is no default or compatibility spelling. Requirements contribute
to the admitted program/profile identity and are reloaded from retained capsule
authority, not reconstructed from the current project configuration.

Before fresh contact and during retained placement preparation, the backend
registry checks the signed workload's requirements against the exact adapter's
inspected capabilities. The current `provider_terminal_occurrence_v1` binding
also requires `ExactTerminalObservation`, independently of optional workload
requirements. An explicit empty workload set does not remove this cleanup floor.

Reconciliation capabilities are not universally required: an uncertain create
may remain quarantined with its reservation held. But an adapter cannot settle
that uncertainty with an undeclared stronger observation. Reconciled allocation,
authoritative no-occurrence, reconciled activation and terminal cleanup each
require the corresponding capability before application-owned state settlement.
`Pending` neither requires stronger claims nor releases capacity. Idempotent
termination is not permission to repeat the existing unique termination mutation.

Focused local evidence: five capability tests and the remaining placement tests
passed (27 in the normal tool sandbox; the native connector peer test required
Unix-socket access and passed separately). Eight state admission tests passed,
including requirement/profile identity movement and strict schema rejection.
Activation and termination cases repeat observations while checking the original
intent, unproved cleanup, retained allocation and one mutation per operation.

This does not prove a real daemon restart through `ExternalPlacementOwner::prepare`
with a retained demanded capability missing from the reloaded registry. That
requires the composed/public fixture with real born-thread/capsule authority.
Normal bundle source/signature refresh, installed runtime qualification and the
actual provider lifecycle remain open. The external profile demands exact terminal
observation only; it does not assert automatic ambiguous-create recovery.

## Native guest feasibility (2026-09-23)

The current Lillux test harness builds with the installed GNU target and static
CRT, without installing another toolchain. Its corrected executable SHA-256 is
`d07e934b98e1421f41f0a86bea33e86d2ac65d94542cd72451de3bd55b5e0c01`.
All three exact ignored `sandbox::imp::namespace_source_tests` cases pass
locally: `pid_proc_supports_exact_realized_and_sealed_executable_after_exec`,
`native_namespace_terminal_export_excludes_descendant_writers`, and
`native_namespace_terminal_export_cancels_before_release`.

The writer fixture initially tried `/probe` in its directory-executable variant,
where that path is intentionally absent. It now uses the mandatory exact
`LILLUX_PROBE_EXECUTABLE` supplied by its launch request. Independent review
confirmed no change to product isolation, four-variant coverage or writer-proof
requirements. These are local operation tests, not provider qualification.

One operator-approved 900-second Starter sandbox in Oregon was created for
feasibility. Read-only diagnostics observed Linux `6.1.155+`, x86_64 and the
expected loader alias. The private test-binary upload required additional
approval and was not performed. The exact sandbox
`sbx-18p4gdaphoumk1f9s7393ih00` was stopped; Render subsequently reported it
terminated at `2026-09-23T00:26:18.476147Z`. No model or simulator was contacted.
Infrastructure charges were not measured. No target capability or installed
worker product is qualified by these metadata observations.

After explicit upload approval, the same corrected artifact was exercised in
`sbx-18p4gdaphu2qjnfac73bq6u6g` (Starter/Oregon/900 seconds/deny-all). Render's
default root launch correctly refused the nested variant. With the required
fixed unprivileged UID/GID 65534 and zero inherited/permitted/effective/bounding/
ambient capability sets, all three native tests passed serially (0.19s, 0.94s,
0.52s). The artifact hash matched before and after execution. No package was
installed and no product isolation requirement was weakened.

The sandbox was terminated at `2026-09-23T00:39:23.920719Z`; both allocations
above are now confirmed terminated. No model or simulator contact occurred;
infrastructure charges were not measured. This proves the tested native guest
operations on that occurrence, not the full-node controller requirements,
protected production bootstrap, pinned guest runtime, authenticated export or
Render lifecycle adapter. Test-host `setpriv` establishes this probe's identity;
production host mechanics still belong to Lillux.

## Current pinned-provider qualification boundary (2026-09-23)

The provider baseline now describes code-mode-disabled as a default, not an
effective-tool-mode prohibition: pinned model metadata takes precedence. Both
native delegation versions are explicitly disabled in baseline and immutable
profile arguments. Parsed feature/agent consistency tests pass for all three
Codex profiles; signatures and full runtime tool-inventory qualification remain
open.

The existing credential-free scripted fixture now attempts a forbidden local
environment write against a retained controller-only canary before remote shell,
remote patch and completion. Both direct and public paths require exact refusal,
unchanged canary and positive remote result evidence. Its evidence-checker
regression and both authored-profile compilation tests pass.

The real pinned-provider fixture did **not** reach those tool calls. It stopped
at product selection, after initial local runtime qualification, because current
verifier artifact reconstruction used the fixture's subsequently selected trusted
controller isolation policy: `realization-member commands require enforced
descriptor-mounted isolation`. No Codex turn, simulator, production lifecycle
provider or paid model was contacted. The same guard/reconstruction exists on
current `next`. Subsequent runs followed reviewed corrections, not blind retries.

The reviewed correction separates current non-spawning executable-identity
verification from admission of a new execution. A consuming projection returns
only the reconstructed artifact identity; its private exact-member checks are
shared with the execution binder, whose enforced-isolation guard remains intact.
Two focused tests pass for child declaration/manifest/member authority, bounded
large-object refusal and unsupported new execution. The joined fixture now also
checks unchanged verified chain heads and retention of the original complete
qualification testimony across product selection. The corrected joined run
passed those assertions, then correctly refused an unbound exact command-runtime
manifest for `config:test/external-candidate-environment` before session creation.
The missing fixture binding now uses shared exact prepared-environment test
provisioning. A subsequent born worker correctly refused the fixture's omitted
`credential_read` effect class; adding that class aligns the fixture with shipped
bounded-turn policy without granting credential write or relaxing admission.

The next run passed those boundaries and stopped at `temporary guard has no
owned scratch descriptor` during dedicated worker startup. The public CoW
creator discarded its original descriptors when returning a pathname layout;
the external transfer correctly requires the missing original authority. The
direct fixture had used a descriptor-retaining creator, hiding this mismatch.
The failed node's CAS/journal is retained and its exact session shows terminal,
send boundary none, zero commands and zero external allocations. No completed
remote turn is established. Preserve the original descriptor through creation
and handoff; do not reopen a diagnostic path or weaken the guard's refusal.

The fresh-creation correction now reuses the existing descriptor-owning creator,
refuses existing/Constructing adoption and retains the original guard through the
public path. All 19 guard tests pass, and the corrected joined run passed that
handoff. It then reached an old signed bridge binary that rejects the new lifecycle
capability field. Normal bundle-artifact refresh is required before proceeding.
The synthetic local lifecycle occurrence was terminated; no session commands,
paid model, provider or simulator contact occurred. Cold retained recovery has a
separate descriptor/cleanup handoff and remains unqualified.

## Historical generic runtime and native lifecycle fixture

The preceding source cut used runtime operator epoch 56, guest-journal epoch 9,
outer-supervisor epoch 4, external requirement schema 5, supervisor bootstrap
schema 5, signed external-placement schema 9, retained placement schema 2,
structured-session profile schema 10 and persistent-session capsule schema 16.
The implementation is split
across a pure provider-neutral lifecycle contract, the external execution
runtime, existing state/app transaction owners, and thin supervisor/launcher
executables. Guest binaries no longer pull the controller app or executor into
their dependency closure. Provider configuration is bundle-owned; concrete
destination vocabulary such as region and plan belongs only to an adapter's
signed settings schema rather than the generic placement contract.

Daemon readiness now waits for recoverable candidate imports to drain, fences
predecessor external candidates, and advances exact cleanup once before normal
thread reconciliation. An unresolved cleanup operation remains quarantined and
periodically retryable; import/fencing failure or timeout fails startup closed.
The terminal result owner selects the exact verified imported generation C for
an external session and does not relabel the unchanged controller workspace B.

`synthetic-lifecycle-adapter/` is an executable, test-only local occurrence
adapter using the exact production lifecycle request/response and descriptor
contract. Its native tests prove exact inspection, allocation and reconciliation;
launch the real supervisor fixed-descriptor entry with the real launcher artifact;
and prove terminal settlement only after the exact occurrence process has ended.
The fixture also found a Lillux defect in repeated inherited sealed-input reads:
descriptor duplication shares an open-file cursor, so Lillux now rewinds its
duplicate before every bounded read and has a direct regression test.

The fixture is published into a private signed test bundle during its E2E test
and resolved through the production bundle/artifact loader. Substitution of the
installed adapter bytes is rejected by the signed executor-manifest chain.
Signed test settings also inject one-shot allocation and activation response
loss; reconciliation observes the original occurrence and running supervisor
without repeating either mutation.

The native composed case now uses production TLS attachment/exchange handlers,
the real supervisor and launcher executables, descriptor-rooted B transfer, the
authenticated export/import path, durable revocation and terminal occurrence
evidence. A guest-only edit produces exact C; the dedicated-session completion
fence and ordinary terminal-result selector then select that retained C. The
same composed case now owns a canonical runtime workspace, current sealed launch
metadata and the actual disabled-isolation Create/Destroy evidence. Exact
provider-terminal authority retires the remote root's view membership without
inventing a local PID; the ordinary executor freeze owner binds C, closes and
removes the B workspace, appends the authoritative capture fact, and advances
the session to frozen with C. The local controller workspace is therefore never
captured or modified as a substitute. Its source and placement are real born
threads carrying the same pinned B authority. External allocation admission
joins the workspace to the placement's exact durable launch claim; it no longer
accepts a role-name string as launch authority, and missing or mismatched claims
refuse before lifecycle-provider contact. All six protocol cases pass serially.
The native composed case now continues from exact imported C through the
ordinary closure validator, an independent evaluator rooted in B, accepted
qualification, an isolated integration process, daemon-mediated signed item
authoring, exact freeze of a direct C descendant D, independent D evaluation
and qualification, and authenticated compare-and-swap publication. Repeating
the exact publication returns the retained idempotent D result without
advancing HEAD again.

Enforced integration deliberately gives the authoring process only a
disposable private input copy. Its signed author-item callback writes the
separately owned retained COW root. Terminal freeze therefore rejects any
process mutation of that retained root and captures its descriptor-pinned
daemon-authored bytes after the hosted contact fence closes. Consuming only the
isolation overlay's mutation list would silently collapse D back to C; the
production-TLS test has a regression for the distinct snapshot, direct C
parent, unchanged policy and authored item.

The synthetic composed acceptance starts the external occurrence and settles
provider completion through fixture composition. A later credential-free,
scripted-model test also joins the ordinary `start_exclusive_capsule` route to
the real pinned Codex app-server, signed connector, authenticated TLS guest,
session/turn observation, and completion fence. It verifies a guest-only patch
before exact C capture and proceeds through B-rooted evaluation and D
publication. This still does not qualify a production lifecycle adapter or a
full shell-enabled authoring environment. Production lifecycle adapter
registration remains empty. Render remains ineligible for automatic allocation because its inspected
API lacks an exact caller-authored create coordinate and authoritative
ambiguous-create reconciliation.

## Protected connector capability provisioning checkpoint

The controller vault now has a separate app-private generation for the local
external-candidate connector capability. It is distinct from placement
credentials and the remote supervisor bootstrap, uses a domain-separated
reserved physical key, and is absent from operator and runtime-bundle reads,
listings, writes, and deletion. Creation is atomic and insert-only; concurrent
ensures select one exact capability and reopening returns that same generation.

The canonical schema-1 document binds one lowercase SHA-256 generation to one
random 256-bit capability. The plaintext is zeroizing and exposed only through
the crate-private connector-configuration accessor. Authentication derives the
hash from the decoded raw capability bytes and compares fixed-length canonical
hashes in constant time. Focused source evidence on 2026-09-21: all 4 connector
vault tests passed, covering concurrent creation, reopen, malformed coordinates,
schema/generation substitution, unknown fields, noncanonical JSON/base64,
failed-provision rollback, immutable replay, default-backend refusal, and
operator/runtime invisibility.

This checkpoint is protected secret provisioning only. It does not persist a
connector occurrence, open a listener, authenticate a peer, grant reconnect or
input-replay authority, configure Codex, or contact a provider.

## Durable one-use connector lifecycle checkpoint

Runtime operator epoch 55 adds a retained controller-local connector occurrence
after the exact authenticated supervisor Ready has been applied and its one
candidate Release has been authored. The record binds the placement, channel
digest, execution binding, signed protocol and artifact coordinates, derived
capability generation, and capability hash. Its only forward states are
`prepared -> connected -> closed` or `prepared -> closed`.

The first authenticated peer wins one SQLite compare-and-swap and retains its
canonical exact Lillux process-incarnation identity. An identical repeat returns
durable uncertainty rather than reconnect authority; a different peer and every
post-close connection are refused. Connection rechecks the live session owner,
workspace readiness, Running channel, sticky revocation, execution deadline,
and deterministic capability generation inside the writer transaction. Reopen
rederives the generation and every channel/artifact join, including closed
history. Capacity settlement is refused until the connector is closed, and the
row and authenticated peer evidence are immutable.

Focused source evidence on 2026-09-21: connector lifecycle tests cover release
gating, exact preparation replay, Prepared/Connected/Closed reopen, same-peer
uncertainty, changed-peer and post-close refusal, revocation/quiescence/stopping/
expiry/orphan races, retained-generation corruption, terminal closure, and
capacity settlement exclusion. The independent production-DDL suite covers the
one-way SQL transitions and passes 26 tests. This checkpoint does not yet open
the owner-private listener, verify the installed peer executable, relay protocol
bytes, generate Codex configuration, or contact a provider.

## Signed connector admission checkpoint

Runtime operator epoch 54, signed external-binding schema 6, external-candidate
requirement schema 3, and outer-supervisor journal epoch 4 make the controller
connector part of exact execution authority. The signed structured-session
requirement admits only `ryeos.external-candidate.connector.v1` with the closed
`connector_only` route; there is no local or automatic fallback spelling. The
node-signed placement generation independently binds that protocol to one exact
connector artifact hash and byte length.

At daemon composition, an installed companion executable is opened and pinned
beside the daemon. Admission joins the signed coordinates to that exact open
file and rechecks both pathname identity and stable bytes before reading a
placement credential or qualifying a provider adapter. Missing installation,
wrong hash, wrong size, pathname replacement, and same-inode byte mutation all
fail closed. The retained connector can also verify an authenticated Unix peer
against the exact executable name, size, and digest; the future start owner must
perform that peer check before authenticating a one-use connector capability.

The persisted-format cut is intentional. Epoch-53 runtime stores can contain
schema-5 placement generations without connector authority, and epoch-3 outer
supervisor journals can contain requirement-schema-2 bootstraps. Neither is
decoded or migrated as current authority. Existing explicit predecessor-reset
classification remains the only runtime-store transition; outer occurrence
journals remain historical/recovery evidence and cannot reopen under epoch 4.

Focused source evidence on 2026-09-21: the bounded daemon/app/API/executor check
passed; 4 state admission tests, all 15 structured-profile tests, all 19 signed
node-loader tests, 16 placement/admission tests, 13 external runtime-journal
tests, 7 outer-supervisor journal tests, and all 25 persistent-session tests
passed. Coverage includes invalid connector routes, exact signed artifact
coordinates, missing and drifted installed artifacts, pre-credential refusal,
retained-generation replay, and predecessor-epoch refusal. No external service,
provider/model, lifecycle API, credential, grant, installation, deployment,
release, or paid resource was contacted or changed.

This checkpoint is admission only. It does not yet mint the occurrence-private
connector capability, start or authenticate a connector peer, generate the
protected provider environment, enable an external session, or qualify the
complete B -> C -> evaluation -> D workflow.

## Protected supervisor executable checkpoint

Runtime operator epoch 53, signed external-binding schema 5, supervisor
bootstrap schema 4, and outer-supervisor journal epoch 3 bind the exact admitted
launcher artifact into placement, activation, durable launch intent, and guest
startup. The production supervisor is now an executable with a closed fixed-FD
boundary: its sealed bootstrap, state root, candidate runtime, candidate-private
parent, launcher, and runtime mount arrive only as inherited authorities. It
accepts no argv, ambient project path, provider credential, node grant, or
mutable launcher selection.

The supervisor independently verifies directory-tree disjointness, the exact
launcher bytes, and the exact admitted runtime tree before attachment or launch.
Its occurrence-private state anchor permits fresh construction only for an empty
state root. Reopen after durable launch intent returns typed recovery-only
evidence and cannot attach again or spawn another launcher. The bounded control
loop distinguishes retryable transport ambiguity from fatal local failure,
honors separate execution and post-capture deadlines, and reaps the exact native
launcher on every terminal path.

Executable-boundary coverage invokes the real binary through Lillux descriptor
mapping. It refuses missing, unsealed, oversized, and noncanonical bootstrap
documents, reaches the next fixed authority only after accepting canonical
bootstrap bytes, and proves a retained launch intent exits recovery-only without
controller contact or launcher execution. That test exposed and corrected a
generic Lillux mismatch: inherited directory authorities no longer attempt to
reopen diagnostic pathnames, while path-opened authorities retain their pathname
binding checks. Missing inherited fixed descriptors are validated before Rust
constructs an owning `File`, preventing an I/O-safety abort on refusal.

Focused source evidence on 2026-09-21: the real supervisor TLS/control suite
passed 19 tests with one subprocess-only helper ignored; the executable boundary
passed 6 tests; the Lillux inherited-directory group passed 8 tests; application
external execution passed 31 tests; placement lifecycle passed 8 tests; signed
node configuration passed 19 tests; shared state external execution passed 51
tests; and the independent production-DDL Python suite passed 25 tests. No
external service, provider/model, lifecycle API, credential, grant, install,
deployment, release, or paid resource was contacted or changed.

This checkpoint does not yet connect the daemon's dedicated-session start owner
to the external placement lifecycle, settle ambiguous start/cleanup through the
compound completion owner, install a provider adapter, or prove the complete
B -> C -> evaluation -> D workflow.

## Controller-owned durable candidate import checkpoint

Runtime operator epoch 52 makes the controller's signed frame transcript the
sole durable staging authority for imported candidate content. Export chunks
remain Retained until the exact seal and the guest's signed Applied evidence for
the matching owner Quiesce are both present. The controller then claims the
complete authenticated export prefix atomically, reconstructs it beneath one
pinned CAS/write guard, validates the exact B -> C closure and writer-exclusion
evidence, and commits the GC roots together with every export-frame Applied
transition. A transaction failure exposes neither roots nor Applied evidence.

The process-local import pool is only a bounded wake/coalescing owner. Duplicate
wakes cannot lose a prerequisite transition, competing seals for one placement
are refused, and daemon shutdown fences new work and waits for live owners.
Ingress discovers eligible work after every authenticated exchange because the
seal normally precedes the guest's later Quiesce acknowledgement. Startup and
periodic recovery discover the same pending or already-claimed seals from the
durable transcript. A crash may therefore repeat deterministic content-addressed
CAS writes, but never candidate execution. The next authenticated poll also
authors the upgraded owner-signed Applied seal receipt from rooted durable
facts; a prior Retained receipt or HTTP success cannot manufacture it.

Focused source evidence on 2026-09-21 covers seven import-owner tests and all 31
application external-execution tests. It includes exact-wake coalescing,
competing-seal refusal, shutdown fencing/timeout, ownership release after an
error, the production exchange-to-pool-to-StateStore path, seal-before-Quiesce-
ACK discovery, claimed-prefix reconstruction after reopening with an existing
partial CAS prefix, cancellation before versus after claim, malformed staged
content refusal, atomic rollback between root insertion and frame application,
exact replay of an already applied import, missing retained-content refusal on
that replay, and publication of the upgraded Applied receipt. The state
external-execution suite remains green at 51 tests. Independent architecture,
security/recovery and testing reviews found no remaining blocker in this
checkpoint. No external network, provider/model, lifecycle, credential, grant,
installation or paid resource was contacted or changed.

This checkpoint proves content retention only. It does not treat imported C as
worker completion, writer qualification beyond the retained native evidence,
evaluation, integration, publication, occurrence cleanup or capacity release.
The persistent-session completion owner and composed B -> C -> evaluation -> D
workflow remain outstanding.

## Cross-machine candidate export checkpoint

Runtime operator epoch 51, guest-journal epoch 8, outer-supervisor journal
epoch 2, and external channel/supervisor-bootstrap schema 3 separate the raw
candidate-content ceiling from the authenticated wire-byte ceiling. A pinned
guest CAS now derives the exact candidate object/blob closure itself, verifies
every complete member before emission, and emits deterministic bounded
`export_object_chunk` frames. It accepts no pathname, archive, peer manifest or
live project reconstruction. Empty blobs and members larger than one chunk
retain exact hashes, offsets and final-chunk boundaries.

All export chunks and the exact `export_sealed` terminator are authored in one
SQLite immediate transaction. A frame-count, encoded-byte, signing or storage
failure therefore retains no partial export prefix. Reconnect reads the earliest
unacknowledged canonical frame from the durable guest journal on every exchange;
a later locally generated acknowledgement cannot overtake export predecessors.
An ambiguous response retries the same chunk bytes and advances only after the
controller's signed cumulative acknowledgement.

Focused source evidence on 2026-09-21: 51 state external-execution tests and 13
executor transport tests passed with one Cargo job, including separate guest and
controller CAS stores, multi-chunk and empty-blob reconstruction, raw-budget
refusal before the first frame, atomic batch rollback, a real-journal ordered
chunk/seal stream, byte-identical retry after a lost response, and replay of a
delivered chunk until a delayed signed receipt advances the durable frontier.
The live-journal transport also crosses only an exact process-locally delivered
acknowledgement when the controller intentionally emits no acknowledgement of
that acknowledgement; the later candidate output remains ordered and makes
progress without weakening durable replay for data or export frames. No external
network, provider/model, lifecycle, credential, grant, installation or paid
resource was contacted or changed.

Independent architecture, durable ownership/recovery, and tests/documentation
reviews found no remaining blocker after the ordering, delayed-receipt, and
acknowledgement-of-acknowledgement regressions were corrected.

This checkpoint proves the guest export source and reconnectable outbound
transport. Controller-owned durable assembly/application, production lifecycle
attachment, executable/provider qualification, and the complete
B -> C -> evaluation -> D workflow remain unqualified.

## Durable external supervisor authority checkpoint

The protected external supervisor now has an occurrence-private rollback-delete
SQLite journal outside the candidate and guest store. Before first attachment it
durably retains the exact sealed bootstrap, a fresh supervisor signing key, and
the canonical attachment request. An ambiguous HTTPS response can therefore be
retried after process restart with byte-identical request and key material; it
cannot silently create a second channel identity.

An accepted binding is committed before candidate preparation. The supervisor
then reserves the exact empty guest database inode, retains that independent
anchor together with the exact launcher specification/bootstrap/artifact
digests, and commits one-way launch intent before native spawn. Reopen may
continue only the already-retained `prepared` or `attached` pre-launch
transition. Once launch intent exists, the recovered type exposes evidence and
validation only; it cannot return to attachment or launch authority. An
abandoned empty guest reservation similarly has no reopen path.

Both outer and guest stores hold an exclusive owner-private directory lock and
verify exact directory/database inode identity. Recovery validates the complete
SQLite table, constraint, index, and trigger SQL—not only application/version
markers and `quick_check`—plus every canonical bootstrap, request, key, binding,
guest anchor, and lifecycle join. Focused tests refuse removed/replaced triggers,
extra tables, same-directory database replacement, retained-content
substitution, guest binding/bootstrap substitution, nonempty or replaced guest
reservations, ambient entries, and competing live owners. They reopen every
pre-launch stage, including launch intent while the guest inode remains empty.
The native HTTPS regression drops and reopens the outer journal between a lost
attachment response and an exact retry after the original bootstrap deadline.

Focused source evidence on 2026-09-21: 6 outer-journal tests and 15 guest-journal
tests passed with one Cargo job. The durable HTTPS retry regression passed
outside the sandbox because it requires a loopback TLS listener; its initial
sandbox failure was only `EPERM` at local bind. No external network, provider,
model, lifecycle, credential, grant, installation, or paid resource was
contacted or changed. This checkpoint still does not provide the production
supervisor executable/control loop or complete remote worker workflow.

## Exact external candidate program checkpoint

Runtime operator epoch 50 and guest-journal epoch 7 cut the external execution
wire to requirement, supervisor-bootstrap, and channel-binding schema 2. The
signed profile now owns one closed credential-free runtime recipe: its exact
content-relative executable, arguments, working directory, environment, mount
destination, output limits, proc policy, process-group containment, and nested
sandbox requirement. The qualified runtime product continues to own the exact
runtime bytes and qualification evidence. Their joined admitted-program digest
is retained in the capsule, placement preparation, supervisor bootstrap,
attached channel, guest journal, and launcher bootstrap.

The dedicated launcher independently verifies that every projected launch
coordinate is identical to the admitted recipe. A 96 KiB preallocation recipe
ceiling reserves enough space for the duplicated program/projection plus the
fixed channel envelope inside the launcher's 256 KiB descriptor limit, so a
recipe cannot pass allocation admission and become unrepresentable only after
attachment. Placement recovery reloads the capsule and reconstructs the exact
private program projection; it does not accept a caller-supplied recipe or
reconstruct authority from provider state.

Focused source evidence on 2026-09-21: 41 state external-execution tests, 15
structured-profile tests, 8 placement-owner tests, 29 application channel tests,
19 node-config loader tests, the structured-session refusal regression, 25
independent production-DDL SQLite tests, 9 protected-supervisor TLS tests, and
the native inherited-descriptor launcher test passed. After review hardening,
the 4 admission tests and 4 launcher recipe/projection tests passed again, as
did the bounded seven-crate test check. Architecture, security/recovery, and
testing review found no remaining authority defect after adding the conservative
recipe ceiling and direct path/budget plus complete projection mutation tests.
No installation, lifecycle, provider/model, provider, credential, grant, or paid
resource was contacted or changed.

This historical checkpoint did not provide the production supervisor executable,
production lifecycle adapter, structured-session connector, or complete
B -> C -> evaluation -> D proof. The later cross-machine export checkpoint above
supersedes its object-transfer limitation.

## Bidirectional candidate transport checkpoint

Runtime operator epoch 49 and guest-journal epoch 6 add the missing candidate
stdout half of the protected protocol. The fixed inherited launcher protocol now
provides bounded output polling over the same descriptor-authenticated channel
used for input and capture. The launcher retains candidate stdout instead of
discarding it, performs an exact-bound EOF/overflow probe, and never exposes an
ambient path or descriptor.

The serialized supervisor signs non-empty candidate output as
`protocol_bytes` and records one distinct `protocol_eof` observation when the
endpoint closes. EOF is supervisor-only and preserves the running or quiescing
phase; it is not candidate success, writer exclusion, export retention,
occurrence cleanup, or capacity-release evidence. The transport driver polls
output only without a pending supervisor frame and retains the exact signed
frame across ambiguous HTTP failure instead of reading the candidate twice.

Transport completion is now typed. Only a controller-signed `applied`
acknowledgement naming the exact locally authored `export_sealed` frame yields
`ExportApplied`; retention, claim, an unrelated acknowledgement, EOF, HTTP
success, or an empty poll cannot manufacture success.

Focused source evidence on 2026-09-21: bounded test compilation passed for
`ryeos-state`, `ryeos-app`, `ryeos-executor`, and the external launcher;
40 state external-execution tests, 20 executor external-candidate tests
(including the real inherited-descriptor child), and 25 independent
production-DDL SQLite tests passed. The regressions cover supervisor-only EOF,
EOF lifecycle preservation, author-failure retention and one-shot EOF, exact-bound
EOF/idle/overflow, byte-identical ambiguous retry without a second read, duplex
progress during partial stdin, no post-capture polling, and exact sealed-export
application. The descriptor child required the explicit test sandbox exception.
No installation, lifecycle, provider/model, provider, credential, grant, or paid
resource was contacted or changed.

This checkpoint still does not provide the protected supervisor executable,
production lifecycle adapter, structured-session connector, or complete
B -> C -> evaluation -> D proof.

## Durable supervisor activation checkpoint

Runtime operator epoch 48 and external binding schema 4 separate occurrence
allocation from the one allowed supervisor-start mutation. The signed binding
retains the exact ordered TLS roots as well as their digest, runtime manifest
and runtime selection. Allocation no longer transports activation secrets.
After an occurrence is bound, the controller first retains a canonical
activation intent, then either performs that exact mutation once or reconciles
it after an ambiguous response or restart. The activation capability remains
non-cloneable, non-debuggable and zeroized on drop.

Recovery recomputes the activation-request identity from the retained binding,
reservation, occurrence and channel-authority hashes. First mutation rechecks
the exact live dedicated-session/workspace owner in its SQLite writer
transaction; exact retained replay remains reconciliation-only after owner
state changes. Channel registration joins the activation transactionally:
pending or positively observed activation may attach, while `not_started` and
attachment exclude one another in both commit orders. Activation and external
termination also share one process-local lifecycle gate, so cleanup cannot
settle while a delayed start mutation remains possible.

Focused source evidence on 2026-09-21: application test compilation passed;
29 runtime allocation/channel tests, 8 placement-owner tests, the exact signed
binding admission/rotation test, and 25 independent production-DDL SQLite tests
passed. Regressions cover orphaned first activation, exact restart replay,
canonical intent/observation digest replacement, both attachment/non-start race
orders, and activation/termination exclusion. Independent architecture,
reservation-owner/recovery, and testing re-review found no remaining blocker
after the specific recovery-validator assertion was corrected. No install, node lifecycle,
provider/model, provider, credential, grant, or paid-resource contact occurred.

This checkpoint still has no supervisor executable, production lifecycle
adapter, dispatch integration, or complete B -> C -> evaluation -> D proof.

## Current program admission slice

Profile schema 10 requires `external_candidate`: either explicit `null` for local
execution or a closed `ryeos.external-candidate.stdio.v1` requirement naming one
runtime product declaration. Capsule schema 15 retains the resolved program and
the provider-owned generated configuration destination in
its authority projection and recomputes it from the signed profile and exact
retained product selections. Omission cannot select local execution. The selected
runtime requires an admitted qualification and the protocol's fixed claims in
the signed product relationship; bare manifest hashes are insufficient.

This is program identity only. It does not grant cloud lifecycle authority.
`reservation.binding_hash` and `channel.execution_binding_hash` retain their
meaning as the protected operator binding generation, separate from the program
digest. A node-owned binding and retained placement owner now join that
generation to the capsule, selected runtime, backend artifact, credential and
narrowed capacity/deadline/byte limits. Existing host-runtime process-scope
bindings do not supply cloud account or credential authority. Fresh admission,
recovered execution, pooled execution, exclusive launch and the bridge must
continue refusing external profiles until the protected connector and qualified
lifecycle adapter are supplied.
Historical capsule inspection remains distinct from permission to execute it.

## Protected placement-binding retention checkpoint

Node admission now retains the exact verified signed binding source, signer
fingerprint and verifying key used by the loader. Before an external allocation
can be reserved, the application journal atomically retains a private canonical
generation containing that source and its decoded binding document. Recovery
re-verifies the signature, joins the signed body to the retained document,
recomputes the binding and stable capacity-owner identities, and checks every
allocation's requested concurrency and timeout against the signed maximums.
Binding generations are immutable while their obligation-aware collection path
remains intentionally unavailable. A failed reservation rolls the generation
insert back with the session-owner transaction.

Runtime operator schema epoch 43 contains this exact retained-generation table,
its immutability triggers, and the schema-2 binding document carrying exact
backend artifact, region/plan, lifecycle policies/deadlines and byte budgets.
Epoch 42 is not decoded under that stronger authority shape. Focused evidence
on 2026-09-20: 17 application
allocation/channel tests, 19 signed node-config loader tests, 21 schema-filtered
application tests and 22 independent Python/SQLite tests passed. The corruption
case widens an otherwise canonical retained allocation after bypassing its SQL
transition trigger and proves startup validation still rejects it against the
signed binding limit.

The application placement owner now loads the authoritative born thread, exact
owning session capsule, retained product selections and workspace generation;
qualifies the backend artifact and protected canonical account credential;
reserves the joined authority; and turns the durable claim into either a
non-cloneable one-shot allocator-contact permit or recovery-only authority.
First contact still requires the binding to be currently installed and the
session/workspace to remain unreleased and launch-ready. Existing contacted or
uncertain obligations instead use the retained binding, credential and exact
adapter artifact generation even after rotation. Adapter generations are keyed
by backend plus artifact identity so an upgrade cannot strand cleanup.

This checkpoint remains offline placement admission, not provider readiness.
The production registry is empty and fail-closed; no cloud/model/worker
execution is enabled by this slice.

The generic lifecycle boundary now distinguishes provider contact from cleanup
settlement. Runtime epoch 44 adds immutable authoritative no-occurrence
evidence, immutable termination intent, and immutable terminal-occurrence
observation. `no_contact` remains possible only before the allocator claim.
After contact, capacity can settle only as `contacted_no_occurrence` from exact
adapter reconciliation, or as `terminated` after an exact occurrence, a
controller-derived termination request, and independent terminal observation.
SQL transition guards require the corresponding retained evidence before they
decrement the stable obligation counter. Timeout, 404, local process death,
request acknowledgement and caller-authored success remain insufficient.

The adapter contract keeps allocate, allocation reconciliation, termination and
terminal reconciliation separate. Only the non-cloneable contact permit can
reach allocate. A process-local contact gate serializes the durable claim with
that call: exact negative reconciliation cannot settle while a delayed original
create remains possible, and the gate cannot create another permit after
`contact_pending` is durable. Recovery authority has no conversion back into
that permit. Every prepared contact or reconciliation authority also retains a
non-acquirable lease on the controller's exact OS-backed operator lock. A
bounded Tokio shutdown therefore cannot release controller exclusion while an
uncancellable blocking allocator, observer or terminator call remains alive;
replacement admission waits for the actual last mutator to stop.
The deterministic fault backend proves a create accepted with its response lost
is reconciled to the same occurrence after database reopen with one create
mutation; the equivalent termination-response loss settles from terminal
observation after reopen with one termination mutation. The composed owner test
also drives the actual permit, reconciliation and cleanup methods. Termination
intent atomically quarantines execution and requires sticky channel revocation
when a channel exists. Settled channels reopen as immutable history without a
live session lock, while new frames and application claims remain refused.
Focused evidence: 20 allocation/channel tests, 6 placement-adapter tests, 9
operator-lock tests, 36 shared state/journal tests, and 24 independent
Python/SQLite tests pass. This
remains an inactive generic adapter contract:
the installed registry has no production backend and the executor's protected
connector still refuses launch.
Independent recovery review found no remaining cross-controller handoff defect
after the operator-lock lease was added; the review remains source-level and
does not qualify an installed provider adapter.

The supervisor/launcher implementation through `f08547e9f` retains native capture
under a durable occurrence receipt and reconciles exact quiesce/export replay.
At the start of this slice, 33 state external-execution tests and the composed
supervisor capture-replay test passed. The composed test uses a recording launcher;
it proves one capture and one release across duplicate quiesce, not a complete
native or remote worker. Current focused checks pass: program resolution and
state-level external capsule roundtrip/tampering (3), profile compiler (15),
executor persistent sessions (25), Codex/OpenCode bundle checks (32 + 5), and
allocation SQLite regressions (22). The capsule fixture is structurally valid;
it is not installed signed-source admission. Launcher regressions (5) and the
bridge's protected-connector refusal test (1) also pass. The bridge check is a
profile refusal test, not a running external connector qualification.

Architecture, security/recovery and test reviews found no remaining defect in
the program identity slice. Review added executor refusal on recovered/pool/
exclusive launch, capsule/profile/proof cross-checks, immediately preceding
schema refusal, and exact-size launcher regression cases. Still required before
activation: valid external fixtures through the real admission/recovery entry
points with provider/allocator contact counters; installed full qualification
closure; and the complete execution lifecycle. A helper-only refusal test does
not establish those entry-point guarantees. Changed source closures and worker
definitions were refreshed and development-signed; full binary/bundle manifest
refresh remains part of final qualification.

Launcher bootstrap validation now rejects path spelling aliases, process-string
NULs and aggregate canonical JSON exceeding the receiver's 256 KiB limit before
preparing a launch. This closes a sender/receiver admission mismatch; it does not
establish placement, runtime integrity or native execution qualification.

## Occurrence-authenticated channel attachment checkpoint

Runtime operator epoch 45 cuts allocation reservations to schema 2. Before the
only allocator contact, each reservation now retains an app-private sealed
channel-authority generation, the exact controller Ed25519 public key, and the
digest of one random 256-bit bootstrap capability. The controller private key
and capability are insert-only generations in the node vault: operator and
runtime-bundle enumeration, reads, mutation and deletion cannot address them.
The protected supervisor generates its own distinct signing key; its private key
never enters the controller vault or candidate inputs.

The signed `/external-execution/channel/attach` route is composed only by the
daemon with an occurrence-specific verifier. The verifier grants no general
scopes, authorized-key class, grant authority or node enrollment. The handler
requires the exact synthetic occurrence principal and re-authenticates the
capability against the bound allocation before registering the supervisor public
key. Ordinary or unverified service principals fail before state mutation.

First registration atomically rejoins the exact occurrence, request, session,
capsule, base, retained lifecycle binding, admitted runtime and both channel
keys. The bootstrap attachment deadline is recomputed from retained authority
inside the SQLite writer transaction, with the production clock sampled only
after acquiring that lock. Lock contention or slow capsule validation therefore
cannot carry pre-expiry authority across registration. Exact same-key replay
returns the original binding; a changed supervisor key or any other binding
coordinate is refused. Channel nonce and execution deadlines are never renewed
by replay.

Focused source evidence after review corrections: 21 allocation/channel tests,
6 placement-owner tests, 4 protected channel-vault tests, 35 API tests selected
by the `external_` filter (including all 4 attach/verifier tests), and 24
independent Python/SQLite tests passed. The vault
tests include concurrent creation, operator/runtime invisibility and reopen.
Independent architecture, security/recovery and test reviews found and corrected
both expiry races: retained authentication across expiry and a clock sample
before writer-lock acquisition.

This is an inactive bootstrap and public-binding checkpoint. It does **not**
qualify a network exchange, TLS/server identity, signed-frame delivery, guest
supervisor deployment, protected Codex execution, or a production lifecycle
adapter. The installed backend registry remains empty and no external or model
contact occurred.

## Authenticated exchange and reconnect checkpoint

Runtime operator epoch 46 and guest-journal epoch 5 add the application-level
exchange required above HTTP. The signed daemon-only
`/external-execution/channel/exchange` route is composed with the same
occurrence-only verifier as attachment; it grants neither an ordinary workload
scope nor node enrollment. A request carries one exact supervisor-signed frame
and the controller returns exact owner-signed backlog, a separately selected
urgent revocation frame when cancellation must overtake an ordinary gap, and
the retained channel frontiers. HTTP completion is transport evidence only and
never advances application state.

Application acknowledgements distinguish the exact target frame from the
cumulative peer receive frontier. Receiving a valid acknowledgement applies
that acknowledgement frame's own no-effect transition atomically, so an
acknowledgement cannot permanently block later input. Exact signed-frame retry
is idempotent; claimed input is never replayed as new work. Reopen validates
both signed transcript and retained application projections.

Cancellation is sticky but does not fabricate negative execution evidence. The
guest may revoke locally retained, provably unclaimed input and acknowledge a
terminal control frame out of band across a missing predecessor. The controller
cannot make that proof about already dispatched input: it retains the input as
uncertain, fences replay, and still accepts late exact claimed/applied evidence.
The urgent lane therefore delivers cancellation without either deadlocking
behind an ordinary gap or converting an ambiguous outcome into non-execution.
Neither cancellation nor a stopped observation proves provider cleanup.

Focused source evidence on 2026-09-21: 38 shared state/journal tests, 13
application-channel tests, 37 API tests selected by the `external_` filter, 24
independent Python/SQLite tests, and the composed supervisor capture/replay test
pass. Independent architecture, reservation-owner/security and
tests/documentation reviews found and corrected cumulative-frontier confusion,
acknowledgement-of-acknowledgement blocking, cancellation behind a transcript
gap, and false controller-side revocation. Re-review found no remaining blocker
in this inactive exchange slice.

This is still not an installed or live network qualification. The production
backend registry is empty, no guest supervisor network loop or TLS/server
identity has been qualified, and no provider, model, provider, or worker contact
occurred. The signed route/service definitions and source checks do not prove a
remote B -> C workflow.

## Guest transport-driver checkpoint

The daemon and future guest executable now share one closed attach/exchange wire
schema from `ryeos-state`; the API handler no longer carries a second private
interpretation of that contract. A generic executor-owned transport driver joins
one exact `ExecutionChannelBinding` to the live protected supervisor. It retries
ambiguous network outcomes with byte-identical signed frames, bounds response
frames and bytes, validates every signed envelope, gives sticky cancellation
priority over ordinary backlog, and resumes partial protocol writes without
starting again at byte zero. Application acknowledgement remains distinct from
HTTP success.

The driver retains the exact cancellation application state. A claimed or
otherwise uncertain cancellation remains `RevokedAwaitingCleanup` across later
acknowledgement-only or empty polls; it cannot become successful revocation
without new durable evidence. Cancellation blocks later candidate input but is
not provider cleanup, occurrence termination, or capacity-release evidence.
Sealed-export application also remains pending until controller-signed
destination retention evidence arrives; the source guest no longer self-applies
its own export.

Focused source evidence on 2026-09-21: all 5 executor transport-driver tests and
the shared state wire-contract test passed, `cargo check -p ryeos-api --tests`
passed, direct formatting checks for the changed Rust files passed, and
`git diff --check` passed. Independent architecture/protocol,
authority/security/recovery, and tests/documentation re-reviews found no
remaining blocker in this checkpoint after cancellation uncertainty and partial
continuation were corrected.

This remains an inactive pure transport checkpoint. It does not provide the
guest HTTP client/executable, a sealed endpoint/TLS identity, lifecycle-adapter
activation, controller-to-guest bootstrap delivery, or an installed B -> C
execution. No network, provider, allocator, model, provider, installation, or node
lifecycle contact occurred.

The sections below retain earlier checkpoint evidence. References there to
missing guest implementation or older schema versions describe those checkpoints.

## Allocation journal

Installed binding configuration: `.ryeos/node/external_execution/*.yaml` is an
app-root-only, current-node-signed section. It retains the exact signed source
and a closed runtime/backend/account/credential-generation/limit contract.
Binding identity changes with signed authority; credential and limit rotation
do not reset the node/backend/account capacity domain. All 26 node-config tests
pass, including real signed admission, forbidden bundle contribution, duplicate
filename identities, limit boundaries and program-coordinate mismatches.
The installed value is not an allocation permit. The exact generation is
retained atomically with its first reservation and reverified during recovery;
only the application owner can convert that reservation into a one-shot contact
permit after the full born-thread/session/capsule/workspace/backend/credential
join succeeds. The first-contact CAS transaction independently rechecks that
the exact owning workspace is still Ready, so a prepared permit cannot cross a
later Active/Orphaned transition.

Protected credentials (inactive placement integration): the existing sealed
NodeVault now has a separate placement domain addressed by an opaque app-created
owner/generation coordinate. Provisioning inserts immutable generations and
allows identical replay only. No deletion API or environment fallback exists.
Operator and runtime secret paths cannot address that domain; CLI listings hide
internal entries and mixed removal requests are rejected before mutation. The
14 core-tools vault tests and 46 app vault tests pass, including the CLI bypass,
generation reopen, malformed-coordinate and unsupported-backend regressions. Architecture
and security re-review found no remaining storage-slice blocker. This does not
qualify placement admission, credential provisioning authority, or cloud cleanup.
The returned secret is zeroizing, but existing sealed-store temporary buffers
are not claimed to provide comprehensive memory erasure.

Protected-owner wiring checkpoint: node-config admission retains the exact
verified signed source bytes and signer without reopening the source path.
All 18 loader tests pass, including signed-fixture admission after in-place
overwrite and atomic pathname replacement. Raw allocation reservation, contact
claim, occurrence binding and channel registration are app-private. The owner
now performs the independent capsule/products and installed-lifecycle join.
Its backend registry remains empty in production until an independently
qualified adapter is installed, so this source boundary cannot contact a cloud
provider yet.

`test_allocation_journal.py` executes the exact production SQLite DDL extracted
from `ryeos-app`, with no Rust build, node, credentials or cloud contact:

```sh
python3 -B -m unittest discover -s tests/e2e/external-execution -p 'test_*.py'
```

It covers atomic guard updates, one-winner contact claiming, reopen after contact,
immutable reservation identity, quarantine, and refusal of local credential,
session or workspace cleanup while external execution remains unsettled.

The Rust API additionally validates exact dedicated-session/capsule/workspace
ownership, canonical bounded records, contact deadlines, capacity across binding
generations, unique occurrence binding and CAS retention roots. The initial
12-test Rust allocation/channel group passed after Cargo was authorized.
Epoch 40 first introduced the stable external-obligation reset guard; epoch 41
adds shared-journal initial-state constraints, so old stores are not silently
reinterpreted under a changed SQLite contract. Epoch 42 retains exact signed
binding generations, and epoch 43 cuts those generations to the complete
schema-2 backend contract rather than decoding prior rows as stronger authority.
Schema mismatch is checked before decoding version-specific journal rows. The
independent stable reset guard refuses destructive history reset even when the
controller's own host lifetime has ended.

Contacted settlement is now represented, but not yet connected to a production
adapter or the compound candidate completion owner. A contacted allocation
cannot be released through elapsed TTL, local worker death, a caller-supplied
success flag, or a missing provider response. Do not enable live allocation
until the composed transport/capture/completion path and installed adapter
qualification exist.

## Authenticated channel and application journal

`ryeos-state::external_execution` owns strict occurrence-bound public bindings
and domain-separated Ed25519 frames. Owner and supervisor keys are distinct;
neither becomes an enrolled node principal. Frames bind the allocation request,
capsule, base, supervisor runtime, fresh channel nonce, role, sequence, previous
digest and peer acknowledgement. Lifetime, individual frame/chunk sizes, message
count and total journal bytes are bounded. Noncanonical bytes, changed keys,
unknown fields and role-inverted controls are refused.
Ordinary traffic cannot consume the separate one-frame, 4 KiB terminal reserve
in either direction. Only Cancel/Stopped use it; acknowledgements do not.

The runtime journal records both directional sequences and a total arrival
order. Reopen verifies the retained signatures, ordering and lifecycle
projection. Exact duplicates do not grant a new application. Application uses
pending -> claimed -> applied; a crash after claim remains uncertain. Cancel
and stop revoke only provably unclaimed execution input and may overtake an
uncertain application. They do not convert it into no-contact or release its
external allocation. Control observations remain distinct from tool bytes.
Recording quiescence does not revoke preceding input: it must drain before
quiesce application. Export application requires that exact quiesce to have
been applied. A sealed export cannot finish application before its validated
content has durable retention roots.

An owner-signed Cancel also has a narrow sticky-revocation path. It commits an
immutable occurrence-bound record independently of contiguous transcript
reconciliation. Missing predecessors, forks, restart and later data backfill
cannot undo it. Pending and subsequently backfilled input is revoked; claimed
input stays uncertain. This path accepts no ordinary command and proves no
cleanup. Its Rust regression covers cancellation before a missing protocol
frame, reopen and non-executable catch-up. Actual supervisor-side persistence
and dispatch must honor this gate before network replay is enabled.

These are source-level protocol/journal implementations. They are **not** a
running network transport, protected admission binding, guest reconnect loop,
or installed qualification. No HTTP route, general daemon grant or enrolled
guest identity has been enabled.

## Native terminal writer exclusion

Held Lillux preparation retains a pidfd for the native child whose readiness
handshake proved it was namespace PID 1. Ordinary native launches do not gain a
new pidfd capability requirement. `terminate_namespace_for_export` kills that exact init,
waits for exact terminal readiness and exclusively reaps it before returning a
non-serializable proof. This is terminal namespace destruction, not live freeze,
cloud occurrence death, restart recovery or a new process-scope backend.

The trusted supervisor must exclusively own the candidate's writable mounts;
the proof does not exclude writers which were never inside this namespace.
Timeout does not yield a proof. The existing process-handle Drop cleanup can
still block while waiting for kernel exit; an outer supervisor/provider cleanup
owner is required before advertising end-to-end bounded cancellation.

Authored native qualification covers realized and sealed executables plus the
nested-sandbox mode: a descendant continuously writes the candidate, leaves the
process group and enters a nested user/PID namespace when permitted, and must
stop before export. Reusing the consumed
termination handle is refused. Held preparation also covers no execution before
release, single-use release, invalid-deadline refusal and cancellation before
release. A valid, exhausted observation deadline retains the exact handle for
subsequent cleanup. An actual stalled kernel termination still needs a dedicated
qualification case. All three focused native terminal-export tests now pass,
including their realized/sealed and nested-sandbox variants.

## Guest candidate and content import

The executor's `external_candidate` component creates new private candidate
inodes from the exact base CAS closure beneath a protected parent. It does not
make shared or hardlinked cache content writable. Runtime mounts are read-only
and outside `/workspace`; extra channels, devices, writable mounts and host
networking are refused. Lillux prepares the target before exec. Only the exact
authenticated owner release opens that boundary.
Piped preparation creates dedicated candidate stdin/stdout/stderr, with
nonblocking protected relay ends. Native child setup installs these exact ends,
never supervisor bootstrap stdio. Internal release/readiness descriptors reserve
0–2 even when ambient stdio starts closed; the sealed native test covers this.
The candidate owner retains stdin privately; only output readers escape.
Its mutable control methods serialize release, bounded nonblocking partial
input writes, cancellation and capture. Each input has one started sequence
and exact offset; neither a blocked write nor retransmission starts it again.
Cancellation closes stdin and discards unsent bytes before native termination.
Quiesce refuses outstanding partial input. A failed release likewise closes
input instead of permitting subsequent command delivery. These in-process
guards do not replace the supervisor's durable application and revocation
journals or authorize reconstruction of an uncertain execution.
Complete input progress means only that bytes reached the pipe—not endpoint
processing, command completion or a candidate fence. Object-level native tests
for failed release, cancellation during partial writes and capture refusal with
pending input remain qualification gates beyond the input-state unit tests.

This component belongs in a dedicated trusted launcher process: native launch
changes the caller's namespaces. It is not an async-daemon launch function.
The outbound transport/control supervisor and executable bootstrap are still
required; no in-process deadline query substitutes for their finite control loop
or for the platform's independent outer lifetime bound.

After quiescence, capture requires the native namespace terminal proof. It uses
the existing project ingestion, immutable base policy and canonical project
snapshot/file/tree objects. The new content assembler accepts bounded canonical
object/blob chunks, checks offsets and hashes, disallows non-project authority
objects, requires the exact base and policy, and refuses members outside the
completed candidate/evidence closure. It fails permanently on a transfer error.
The caller must retain completed roots before releasing its CAS mutation guard.
The private-constructed imported-content value is revalidated against the
receiving CAS, including bounded streaming hash verification of reused blobs,
then retained by `StateStore::retain_external_candidate_import` under its write
permit/guard. The full B/C check occurs outside the global state lock and SQLite
write transaction. Its privately constructed, guard-borrowing proof permits a
short commit that rechecks the exact channel and export coordinates; it cannot
authorize roots in another receiving store. Immutable runtime rows bind the exact authenticated
export frame. GC adds candidate object roots and observation blob roots
separately, including through quarantine. Merely recording a signed export claim
does not add any candidate root. The authored state test exercises closure/blob
survival across guard release, actual sweep and reopen; the full StateStore
completion/GC race remains an installed integration gate.

Capture checks monotonic time during traversal, per-file streaming, collision
verification and before returning a result. It enforces an aggregate byte bound.
These checks are cooperative: kernel I/O stalls and existing blocking Drop
cleanup still need the independent supervisor/provider lifetime bound. Base
materialization checks between files, not inside every kernel copy operation.

An imported closure is **content evidence only**. Supervisor writer-exclusion
testimony is bound and validated, but that does not independently qualify the
supervisor, settle cloud cleanup, complete the worker, evaluate or publish C.
Durable transfer recovery and the existing candidate completion owner remain
integration gates; no fresh assembler may blindly replay an uncertain frame.

Cargo is now authorized, with one build job and the feature worktree's own
target directory. These commands do not install anything. On space-constrained
hosts add `--config profile.dev.debug=0 --config profile.test.debug=0
--config build.incremental=false` to each command (keep those settings consistent
between packages to avoid redundant builds):

```sh
cargo test --locked --jobs 1 --target-dir target -p lillux --lib terminal_export
cargo test --locked --jobs 1 --target-dir target -p lillux --lib \
  terminal_export -- --include-ignored --test-threads=1
cargo test --locked --jobs 1 --target-dir target -p ryeos-app --lib \
  runtime_db::external_execution -- --test-threads=1
cargo test --locked --jobs 1 --target-dir target -p ryeos-state --lib external_execution
cargo test --locked --jobs 1 --target-dir target -p ryeos-state --lib persistent_session_capsule
cargo test --locked --jobs 1 --target-dir target -p ryeos-engine --lib structured_session_profile
cargo test --locked --jobs 1 --target-dir target -p ryeos-executor --lib execution::ingest
cargo test --locked --jobs 1 --target-dir target -p ryeos-executor --lib execution::external_candidate
cargo test --locked --jobs 1 --target-dir target -p ryeos-executor --lib execution::persistent_session
cargo test --locked --jobs 1 --target-dir target -p ryeos-structured-session --bin ryeos-structured-session-bridge
cargo test --locked --jobs 1 --target-dir target -p ryeos-api --test hosted_command_terminal_replay
```

The native test requires the supported Linux namespace/seccomp/mount floor.
Namespace refusal is a failed qualification gate, not permission to skip
isolation or substitute the diagnostic bwrap fixture.

## Still required

- Complete Codex tool/configuration closure, beyond the pinned routing probe.
- Guest supervisor network control loop over the authenticated exchange and
  exact runtime/bootstrap realization, including installed server identity.
- Wiring and qualification of native capture and candidate-only content transfer.
- Connect verified external termination/restart reconciliation to the compound
  completion owner and qualify it through an installed adapter.
- Compound completion/capture admission through existing candidate owners.
- Thin provider lifecycle adapter, signed profile and coherent bundle refresh.
- Real isolated B -> C -> evaluation acceptance and failure/recovery matrix.

Python/SQLite tests and rustfmt parsing do not qualify any of those gates.

## Review and integration ownership

Independent architecture, security/recovery, and tests/documentation reviews
were run twice. Concrete source corrections cover queued-input/quiesce ordering,
terminal control capacity, imported-content GC ownership, opt-in pidfd acquisition,
candidate-only stdio including closed ambient descriptors, and cooperative
capture budgets. Re-review found no further blocker in that correction set;
this is not approval of the unimplemented runtime or Rust/native qualification.

The next admission change belongs in the existing persistent-session capsule
and profile compiler. The protected supervisor remains outside the dedicated
native launcher's namespaces. Bootstrap uses exact retained products and existing
descriptor authority; keys are separate from candidate content. A guest channel
must use the signed route registry with occurrence-only authentication, not an
ad hoc HTTP route, node enrollment, or ordinary workload-client grant.

`dedicated_session_service::terminate_session_with_bounded_outcome` remains the
completion owner. Before `freezing`, it must join the existing exact command
fence with applied quiescence, retained import, qualified writer exclusion and
independently verified external cleanup. Do not bypass the current journal
guards to enable a trial run. Evaluation/integration/publication stay with their
existing owners. No worker profile is enabled by this source checkpoint.

Pre-Cargo local source checks (2026-09-19): 143 authoring-environment, 21 allocation/
channel SQL, 31 Codex bundle and 5 OpenCode bundle tests passed (200 total).
`git diff --check` and standalone Rust syntax parsing passed. No Cargo commands,
node lifecycle operations, installs or external allocations were performed.

## Cargo qualification in progress (2026-09-19)

One-job, offline builds use this feature worktree's `target`, with dev/test
debug information and incremental compilation disabled. Initial results:

- State framing/export: 5 passed, including actual CAS sweep/reopen.
- Persistent-session capsule: 9 passed from the same compiled state harness.
- Application allocation/channel journal: 12 passed.
- Native terminal export: 3 passed with ignored native tests explicitly enabled,
  including cancellation before release and descendant writer exclusion.
- External SQLite schema regressions: 21 passed on independent review.
- Broader Lillux harness: 234 passed, 18 ignored, one stale descriptor-error
  assertion failed outside the tool sandbox. The assertion is corrected in
  source (stdout/stderr remain refused); its rebuilt rerun is pending. The
  tool sandbox additionally refused three Unix-socket operations; all three
  passed in the exact unsandboxed harness rerun, with no runtime weakening.

Subsequent reviewed corrections add reused-blob corruption refusal, move full
verification outside the state lock, and repair the nested-writer fixture to
fork a single-threaded helper before user namespace creation. A valid 1 ns
native termination deadline now exercises pre-poll expiry and exact-handle
retention/retry; it does not prove behavior under a stalled kernel exit. Native
execution also exposed polling through a source pathname masked by setup's
private root. The fixture now observes the exact pinned directory; the live
capture owner likewise retains descriptor authority, without reopening a hidden
diagnostic path. The native group passed after these corrections. State/app
integrity corrections and executor capture still require affected Cargo groups
to be rerun. No live execution
backend, installation, cloud allocation or model contact is qualified here.

The affected state/app rerun was interrupted explicitly (exit 130) when the
home filesystem fell below 1 GiB free. It is not a test failure or passing
evidence. This thread's single-job target occupied approximately 1 GiB; other
artifacts were not deleted. Moving only this worktree's target to a separate
filesystem is awaiting the operator's choice. Existing binaries remain usable
for non-building diagnostics. No Cargo process from this run remains active.

## Next integration boundaries (reviewed, not implemented)

Retain a pre-allocation command/workspace contract in `PersistentSessionAuthority`
and the persistent-session capsule. Do not embed `ExecutionChannelBinding`: it
already names the capsule, which would create a content-address cycle. Admission
derives exact runtime/product, connector and policy requirements before session
birth; occurrence registration checks them afterward. Provider PID, profile lock
and local cleanup stay with the existing dedicated-session owner.

The guest needs a protected single-binding channel journal, not a miniature
RuntimeDb or enrolled node. Share transcript/application/revocation rules and
transaction-level storage mechanics in `ryeos-state`. Node wrappers retain
session/allocation ownership and import/cleanup responsibilities. Guest restart
without the original live launcher cannot recreate it or replay claimed input;
reconnection to that same live owner is different.

Reuse Lillux inherited duplex/deadline and descriptor-transfer primitives between
supervisor and dedicated launcher. A thin generic supervisor executable belongs
under `crates/tools`, with execution mechanics in executor; the isolation adapter
must not acquire session, CAS or cloud lifecycle ownership. The network supervisor
retains occurrence keys outside candidate namespaces.

Use the signed route registry and an occurrence-only verifier. Existing response
modes provide JSON/SSE, not a duplex WebSocket upgrade. Compose bounded ingress
with event-stream egress and durable acknowledgements, or add a generic registered
duplex mode. Neither permits an ad hoc route, general guest grant or command
backlog replay ahead of sticky cancellation. These source-review decisions are
not transport or installed-activation evidence.

### Shared transcript extraction

`ryeos-state::external_execution::transcript` now owns the exact phase projection,
directional sequence/predecessor/acknowledgement checks and urgent-control
classification. Both append and reopen in the node journal use these rules.
Persisted spellings, wire records and SQLite schema are unchanged; these values
grant no dispatch, cleanup or session authority. Independent architecture and
security source reviews found no semantic regression in the extraction. The
21 SQLite regressions and Rust formatting checks pass; the three new Rust
projection/frontier tests await the affected Cargo rerun after space is available.
This is not yet the shared transaction-level guest journal or supervisor loop.

### Controller runtime-configuration gate

Pinned Codex source review and credential-free binary diagnostics now distinguish
ordinary configuration from managed requirements. Empty ordinary MCP tables
merge with existing entries, so immutable argv alone cannot express deny-all.
The actual managed system file suppresses a configured subprocess canary in the
isolated fixture. See the authoring-environment ledger for the exact scope and
the corrected six-tool and optional selected-skill routing evidence.

The source configuration implementation is generic, not a Codex path in executor:
profile schema 8 and capsule schema 13 require an admitted, bounded source-file
inventory with canonical absolute **namespace** file destinations. It uses exact
capsule identities, pinned and sealed descriptors, enforced read-only isolation,
bridge verification before workload start, and collision refusal against
workspace, profile/state, executable/source/runtime mounts, network inputs,
writable views, `/proc`, `/dev`, `/sys`, `/tmp` and protected control paths.
Private `/tmp` is refused because a read-only file beneath a writable parent
could otherwise be replaced by renaming that parent. Source tests cover bounds,
missing sources, retained-contract drift, disabled isolation, sealed bytes,
executable-authority refusal, mount planning, and read-only bridge verification.
Rebuilt native Lillux execution now verifies the sealed absolute configuration,
its read-only ancestors, and write/unlink/parent-rename refusal across realized,
sealed and nested-sandbox executables, including ordinary descendant exec.
The bridge independently uses that existing namespace-path verifier before
provider startup. This is native mechanism evidence, not installed bridge or
complete external-worker qualification.
Existing flat profile-home auxiliary files keep their semantics. The new scope
must not authorize executable lookup or writes to the host's `/etc`. Node-policy
network runtime files are not the owner of signed provider configuration.

Higher-priority cloud-managed requirements can still change the effective MCP
allowlist. Qualification must resolve/control those inputs before any relevant
startup contact; a later status check is insufficient. Provider contact needed
to discover policy cannot be described as zero provider contact. No such
effective-policy admission is implemented by the diagnostic. Runtime configuration
delivery is implemented separately in source, with empty inventories in existing
profiles; no external worker profile is enabled.

### Configuration qualification checkpoint

Bounded offline Cargo builds in the feature target now establish:

- `cargo check --tests` for engine, executor and structured-session passes.
- State capsule tests: 10 passed; external framing/export/transcript: 8 passed.
- Engine structured-profile tests: 14 passed; isolation tests: 41 passed.
- Lillux ordinary suite: 235 passed, 18 ignored.
- Explicit native terminal-export group: 3 passed.
- Explicit native realized/sealed/nested exec configuration test: 1 passed.
- Focused Python/SQLite and bundle checks: 209 passed (151 + 21 + 32 + 5).

The native exec run exposed a fixture collision: two descendant commands shared
a fixed private `/tmp` proc mountpoint. Each now uses a unique disposable
mountpoint; namespace and readonly checks are unchanged. Rebuilt export tests
also exposed foreign-store initialization beneath an active CAS guard. The
fixture now initializes that store before acquiring the import guard; production
guard rules and cross-store retention refusal are unchanged. Reused-blob
corruption refusal, actual CAS sweep/reopen and shared transcript tests pass.

The source closures for all four Codex workers and the OpenCode worker were
recomputed, and changed signed items were re-signed with the existing development
publisher. This is not a full binary/bundle-manifest refresh or installed
admission. The application allocation/channel group subsequently passed all 14
tests; composed runtime acceptance remains outstanding. No installation, node
lifecycle, cloud or model contact occurred.

Architecture, security and testing reviewers rechecked this configuration slice.
Their concrete `/tmp` pathname-rebinding and fixture-construction findings are
corrected. Runtime inventories remain empty until composed provider-policy
qualification; these reviews do not enable external workers.

### Application-owner precondition before shared journal extraction

Node-side claim and finish now check the exact dedicated-session/profile/workspace
owner inside the same transaction, before even idempotent early returns. Existing
SQL triggers already prevent supported owner replacement; this closes a local
validation asymmetry, not a demonstrated normal-path ownership bypass. The
regression first proves ordinary replacement is refused, then removes only that
guard in a disposable fixture to inject corruption and prove pending/claimed/
applied rows cannot advance under a changed owner.

A separate regression proves an already-claimed delivery can still finish after
revocation/quarantine. Pending input stays revoked and the allocation remains
unsettled. Finish does not require a live execution window or `bound` allocation:
historical delivery acknowledgement is not new dispatch or cleanup proof.
Architecture and security reviews accepted this distinction. All 14 rebuilt
application journal tests and 21 independent SQLite regressions pass. Keep this
node ownership check outside the future shared guest transcript implementation.

The subsequent executor persistent-session test build was explicitly interrupted
(exit 130) before exhausting the filesystem, at approximately 164 MiB free.
That test group has not run; prior successful `cargo check --tests` does not
replace it. No Cargo process from this attempt remains active. Only the feature
target has been populated (approximately 1.6 GiB); relocating that generated
directory to `/tmp` while retaining the worktree-local target path awaits the
operator's choice. No other worktree or installation was modified.

### Reviewed shared journal extraction contract

The next complete slice is a transaction-borrowing adapter in
`ryeos_state::external_execution::journal`, retaining the existing transcript
reducers. It owns common channel/frame/revocation tables, immutable transitions,
binding lookup, signatures, sequence/budget projection, sticky cancellation,
claim/finish and reopen validation. It never commits the caller's transaction.

Owner hooks are mandatory and have no defaults: exact owner validation,
authorization of new application, and exact export-retention qualification.
They cannot disable shared signature, sequence, deadline or revocation checks.
Node hooks retain session/profile/workspace, allocation/quarantine and imported
CAS-root ownership in `ryeos-app`; allocation-dependent delete/reset guards stay
there too. The guest owns a fresh, protected single-binding bootstrap journal,
not node session/allocation tables. Its export gate requires its own durable
native-export retention record, never a fabricated node import row or a skip
flag. Reopen validates exact retained authority but cannot recreate/release a
launcher; without the original process-local owner it remains recovery-only.

Cancellation must still commit before a potentially failing contiguous append.
Claim/owner validation and finish/export retention remain atomic. Actual writes
must share the supervisor's serialized revocation gate; a database claim is not
continuing execution authority. Preserve the 14 node regressions through this
extraction, then add guest fresh/reopen, uncertain-claim, cancellation-gap and
export-retention cases. This is reviewed implementation direction, not an
implemented guest journal or network supervisor.

### Continuation checkpoint — 2026-09-20

The ordered continuation handoff is retained locally at
`.tmp/external-candidate-continuation-20260920.md` in the feature worktree.
It records the six-file uncommitted journal extraction, invariant/owner boundaries
and the remaining composed-runtime gates. The corrected extraction now passes
21 state external-execution tests (13 independent shared-journal tests), all 14
node allocation/channel regressions and 22 exact-DDL SQLite checks. Independent
architecture, security/recovery and tests/schema re-reviews found no remaining
blocker in this extraction after terminal-close recovery was corrected.

The shared core binds every selected row back to authenticated digest/direction/
sequence, requires exact retained export coordinates, refuses advanced initial
rows, and reconstructs terminal-close, quiescence and lifecycle invariants on
reopen. Runtime epoch 41 records the trigger change; the external obligation
reset guard still begins at epoch 40. No supervisor, transport or complete remote
worker is enabled by this evidence.

The prior disk blocker is resolved: the latest filesystem read showed 62 GiB
available on the project filesystem. Cargo remains permitted with one job and
the feature-local target; no target relocation, installation or lifecycle action
was performed. Recheck available space before resuming builds.

### Current acceptance checkpoint — 2026-09-22

This checkpoint supersedes the earlier continuation status above; earlier
results retain only their stated scope. All seven tests in the synthetic
lifecycle adapter's `protocol` suite pass with native isolation, run serially.
The composed signed fixture traverses production TLS/controller services through
exact B, authenticated remote C import, completion-fenced freeze and retained
disposition, independent C evaluation, integration D, independent D evaluation,
authenticated B→D CAS publication and idempotent publication replay. The suite
also covers lost allocation response reconciliation against the original
occurrence. It does not prove every controller/guest restart boundary or zero
provider contact on worker-effect replay.

Enforced connector launch mounts exact executable, sealed configuration and
socket authorities. It reserves empty mount targets in the controller-owned
private provider home; sandbox setup still refuses to create targets in retained
source-backed mounts. Reservation settlement is explicit and fallible after
process cleanup. Dropping its handles deliberately retains namespace entries,
and stale targets are refused rather than adopted by name or empty contents.
Exact durable reservation recovery remains an unfinished gate.

Three retirement-settlement regressions, two mount-reservation tests and fifteen
repository-validation tests pass. The credential-free
`../authoring-environment/probe_pinned_codex_command_transport.py` additionally
proves command-transport handshake using the authored pinned real Codex binary
and its own exec-server, and refusal of the disabled local environment. It sends
no model turn. That probe does **not** qualify ryeos connector authentication,
native mounted delivery to the real provider, or a complete hosted Codex turn.

Remaining acceptance includes real-provider qualification, complete bounded
process/diagnostic settlement, restart and ambiguous-response recovery,
worker-effect replay without duplicate provider contact, refreshed signatures
and manifests, and final independent reviews. No installed node or root `next`
was changed by these tests.

The subsequent bridge lifecycle migration passes 33 structured-session tests
(one native fixture gated separately), 13 Lillux pipe/drain tests, and 15
repository-validation checks. Entry-point ownership now retains the child,
diagnostic reader, executable descriptors and broker outside the protocol mutex.
Startup failure and caught panic use bounded cooperative exit observation; no
SIGKILL or enclosing-process cleanup claim is added. Tests cover a noisy HTTP
startup and an ignored-TERM child while the protocol mutex is held. Generic
destructor behavior and other broker/protocol reader paths remain separate gates.
After this migration, targeted hosted-workflow publication refreshed the signed
static bridge and dependent bundle manifests. All seven composed TLS tests passed
again (40.80s) with bridge SHA256
`3db526bfcc18c2bc9a13e5f2d35fc94a0c184b140f84dcabd24c166edbf57f7a`.
This remains synthetic-provider qualification, not real Codex model-turn or
complete restart/replay acceptance.

The connector-retirement correction adds a Lillux deadline join that retains its
task owner on timeout. Explicit session settlement now retains both relay and
mount reservations, observes durable connector closure, and only then removes
the exact reservations. Closure failure/panic stays failed on a second call;
Drop does not join or certify cleanup. Cancellation and late stream publication
are synchronized so authentication cannot miss an earlier stop request.
Five Lillux task tests, fourteen connector/vault tests with native socket access,
eleven retirement-filtered regressions, and fifteen repository-validation tests
pass. Independent review found no remaining blocker in this focused correction.
The subsequent seven-test composed TLS rerun also passed (22.69s), including
the signed-worker route and candidate integration/publication fixture. It is
still synthetic-provider evidence. Exact reservation recovery after daemon
restart remains unimplemented.

### Real-provider probe: authenticated no-model command-environment handshake

The explicit ignored test
`pinned_codex_handshake_uses_authenticated_remote_tls_environment` selects an
absolute `RYEOS_TEST_PINNED_CODEX` path and validates its bytes against the
authored activation pin, including the copied runtime member. Its signed test
profile admits initialization and environment inspection only, with no model
turn route. This is not a completed-candidate test.

The initial native attempt refused during content observation: pinned Codex is
258,278,208 bytes, larger than the small-content manifest's 32 MiB file contract.
The external guest path now carries exact typed small/large manifest descriptor
authority and verifies the complete descriptor-bound realization, including
large-file chunk hashes and file-shaped products. The pinned Codex test uses the
production large-content capture/store instead of widening the small tier.
Focused state, contract, supervisor and executor checks passed; the complete
real-provider path remains unqualified.

The ignored native test passes signed-worker admission, launches the pinned
Codex app-server and accepts its schema-validated `configWarning` and
`remoteControl/status/changed` notifications using rules from the signed Codex
profile. Under the intended trusted-controller isolation policy, its
experimental, no-model `environment/info` request reaches the authenticated
external environment and returns `file:///workspace`. The `local` environment
is refused. The test then cancels and reaps the occurrence, with no credential
home, model turn, completion fence, or candidate. This is a real provider
handshake, not real-provider B→C→evaluation→D→return/CAS acceptance. The
synthetic provider still covers that full production-TLS fixture separately.

The configured `program` is the signed ryeos connector, despite Codex calling
the child an exec-server in its error. Before the policy correction, the
one-node enforced-isolation fixture returned `failed to spawn exec-server:
Operation not permitted (os error 1)`. A live test process showed that exact
connector at `/ryeos/realizations/external-connector/connector` with mode 0500,
owned by Codex's effective UID, on a read-only mount without `noexec`; the
app-server had `NoNewPrivs: 1` and one seccomp filter. Temporarily tagging the
three Lillux seccomp refusal classes with distinct errno values left the Codex
error at EPERM; those tags were reverted. A focused native Lillux test also
launched the signed connector bytes as a child from the same namespace path
with a new process group and piped stdio. It reached the connector's expected
missing-endpoint validation rather than failing at spawn. These individual
mechanics did not explain the composed controller refusal.
The authored full Codex profile was tried as a diagnostic but exited during
initialization in this minimal fixture, before environment inspection; it is
not evidence that the connector path works. Only the generic process-group
child assertion was retained in the native Lillux test.

The original refusal is explained by the **controller** isolation contract,
not the external guest recipe. The first composed fixture ran its controller
with enforced linux-lillux isolation and `trusted_process_group_sessions: true`,
without a retained process scope. The compiled strict-group plan sets
`contain_process_group`, whose Lillux seccomp filter denies `setpgid` with
EPERM. The pinned Codex command-backed stdio environment starts its child in
a new process group. A focused native test proved the exact contrast: the
same child request gets EPERM under strict-group isolation and succeeds under
scope-backed nested isolation. The previous errno-tag diagnostic did not tag
the strict-group `setpgid` rule, so its unchanged EPERM was consistent with
this boundary. No Lillux denial should be relaxed to make this fixture pass.

The intended Render controller profile is trusted, disposable, and has
isolation disabled; the candidate and independent evaluator have separate
isolation authorities. The one-node synthetic full-cycle fixture enabled
enforced isolation to satisfy evaluator admission, accidentally giving
controller Codex the strict-group policy when reused for the real-provider
probe. The focused real-provider handshake now selects a separate trusted
controller policy and passes. Full real-provider acceptance still needs a
split-authority topology matching deployment (trusted controller plus
independently isolated evaluation), or a controller with genuine retained
Lillux process-scope authority. A strict-group controller must refuse this
command-backed provider route before provider contact; it must not be treated
as a supported intermediate topology.

The signed provider declaration now states whether its connector starts in a
new process group. The real Codex declaration requires that capability; the
synthetic connector inherits its group. External-candidate admission checks
the retained declaration against the controller's process-control readiness
before reading the provider credential or contacting the provider. A node's
mere ability to allocate process scopes does not make this route safe: the
external-candidate provider has no retained *controller* scope today. A future
scope-backed controller must actually bind that scope to this provider session
before it can admit the route under enforced isolation.

The reviewed large-content correction and test matrix are recorded in
`.tmp/external-provider-integration-reassessment-20260922.md`. The real test
remains ignored because it proves only a no-model handshake. Default synthetic
tests must not be reported as real-provider candidate acceptance. The focused
real Codex handshake passed after selecting the trusted-controller policy
(14.60s); the native process-group contrast test passed. After the signed
provider process-group declaration, the native synthetic production-TLS suite
passes 8/8 when run serially (one real-provider test ignored), including the
positive signed-worker admission and strict-group pre-contact refusal. The
parallel run exceeded the existing five-second adapter deadline in one older
fault-injection case; its isolated rerun passed in 1.18s. The exact pinned
Codex no-model handshake also passed again (20.05s). Neither result proves a
real model turn or real-provider candidate publication. The fifteen
repository-validation tests also pass after these fixture edits.

## Pinned Codex turn through the signed external route

The next native fixture uses the exact activation-pinned Codex executable with
a credential-free local scripted Responses endpoint. The trusted app-server
starts from the controller's exact B workspace, but the structured-session
bridge now injects the signed external recipe's guest cwd into session and
recovery routes. Previously, `thread/start` received the controller's private
materialization path; the remote `apply_patch` reported success at that path
inside the guest namespace, outside `/workspace`, so C correctly contained no
edit. The bridge correction leaves the physical controller cwd unchanged and
routes the signed guest cwd only when `external_candidate` is admitted.

With the refreshed hosted-workflow source bundles and static bridge SHA256
`44b9eea78d35922727bb42b31eb0c3e73d7cfa6bee27fb26fbde85290585fa32`,
the ignored focused test
`pinned_codex_turn_freezes_remote_candidate_and_evaluates_from_base` passed
(28.88s). It proves the model requested `apply_patch`, the authenticated
remote tool returned success, the file existed in the guest's private candidate
before capture and not in controller B, and the exact imported C retained its
bytes. The ordinary completion fence and freeze owner then ran independent
evaluation rooted in B, integrated an exact descendant D, evaluated D again,
returned it, and completed authenticated B→D CAS publication. No credential,
paid model, or production lifecycle provider was contacted; the signed local
synthetic adapter supplied the external occurrence. The native protocol suite
passed 10/10 serially after the new refusal regression; the two real-Codex
fixtures remain explicitly ignored unless the activation-pinned binary is
supplied. The pinned real-Codex B→C→D test separately passed again (33.72s).

That earlier pass was patch-only. A later native turn now also executes
`pwd; rg --version` through the remote exec-server using a temporary,
independently measured authoring-tools tree. The turn then patches C, freezes
it under its completion fence, independently evaluates C and integrated D,
and completes authenticated B→D publication. The test uses a local scripted
Responses endpoint and a signed synthetic lifecycle adapter: no credential,
paid model or production provider was contacted. This proves the joined
mechanism, not activation of the shipped external worker.

The positive production-TLS fixture signs a temporary test worker. The four
existing local Codex profiles and the OpenCode profile retain
`external_candidate: null`; a distinct signed
`worker:codex/external-hosted-authoring` now declares the connector-only route.
Its guest-runtime product relationship intentionally has no qualification
policy or required claims, so the shipped worker still refuses admission. An
ordinary signed worker-execution dispatch and installed-provider qualification
remain separate gates. The authored Codex development graph deliberately uses
`effects: live`: a distinct new worker launch may produce a distinct candidate
and must not be represented as an `effect_record` replay. The replay guarantee
for this route is the same durable launch and command identity returning its
retained answer without a second provider or model contact.

Codex launch itself is not a new gate. The shipped
`worker:codex/hosted-authoring` already runs the pinned App Server in a local
Ryeos structured session, and `worker_execution:codex/bounded-turn` already
drives a retained candidate through the authored development graph. Its
explicitly trusted counterpart is a separate signed local profile, not an
external-placement fallback. External candidate execution adds an exact
provider-supplied guest lifetime and authenticated return to that existing
session model. The bounded-turn definition selects its worker through the
environment binding, so the distinct external environment can use the same
one-turn public worker-execution contract; a Codex bundle test checks this
authored relationship. The launch-preparer's bounded-turn test now also checks
that an environment-selected worker with an empty workload-client delegation
ceiling retains the same bounded policy; all 13 launch-preparer tests pass.
The present TLS fixture starts its session with
`start_exclusive_capsule` directly; it cannot establish that a second
equivalent *new* graph dispatch should reuse the first candidate. The native
test instead retries the exact completed turn command both before and after
terminal settlement and checks the retained response digest and that no new
provider-command reservation appears. Its scripted model accepts exactly three
requests for the original turn. The first response contains ephemeral session
data; an exact retry returns a root-verified redacted digest, not those
ephemeral bytes. Background authenticated channel frames are not counted as
duplicate model work. A full signed worker-execution
retry/restart must additionally prove the same launch identity survives at its
public entry point.

The existing `config:codex/activation` pins individual controller-side files;
it is not a qualified guest runtime product. Current build-product declarations
accept retained-project or workspace-output sources, not an activation receipt
as a product witness. The external profile therefore needs an authored producer
graph that assembles a bounded guest tree from exact admitted inputs, retains
that tree as a product, and obtains the five required external-candidate claims
through an independent qualification policy. Its product relationship must
name the distinct external worker and the same runtime declaration ID as the
signed profile. Separately selected Python, command-tool and simulator products
must remain separate admitted guest mounts with their own executable-search and
environment identities; they should not be silently folded into a Codex
archive. Merely mapping the pinned Codex executable into a new worker, or
treating the temporary TLS fixture's pre-qualified selection as production
evidence, would leave the guest closure unauthoritative.
The verifier cannot establish the first qualification by dispatching the same
external Worker: `ExternalCandidateRequirement::resolve` requires the retained
runtime selection and all five claims *before* that Worker can start. Its
bootstrap qualification must instead run a separately admitted, bounded
adapter-level probe over the exact product and provider contract, retain
negative/refusal and lifecycle evidence, and return a typed result through the
ordinary independent product-qualification service. Only then can a public
`worker_execution` request select that exact witness and qualification hash.
The current controller implementation already projects distinct admitted
realizations, typed process-environment values and executable-search entries
into the authenticated guest input identity. This is implementation evidence,
not yet the acceptance test that runs a separately selected Python/tool product
against C. The wire validator now also refuses executable search through a
private writable scratch mount; search must stay inside immutable admitted
product or source inputs.
The signed external runtime recipe also rejects a literal `PATH`; when an
authoring environment supplies executable search, the controller derives PATH
from the exact admitted realization destinations. Focused contract and state
admission tests cover both refusals and show that a second immutable command
product changes the authenticated guest-input identity. This does not yet
prove a shell command executed in the TLS guest.
The first command-tools experiment selected only upstream `zsh` and `rg`.
Shell discovery reported zsh, but a real guest `exec_command` failed with
`ENOENT`: the upstream zsh's `/lib64/ld-linux-x86-64.so.2` interpreter was
absent from the private guest. This was an incomplete content closure, not a
reason to expose host libraries. The external Codex environment now selects
the already-authored `authoring-tools` identity at its fixed mount, which
contains a relocated shell and exact loader/library closure. The native test
uses the selected original zsh/rg bytes and the exact authored ELF input
digests, applies the existing relocation policy, measures a distinct temporary
manifest, and signs that fixture's environment. In that guest, `pwd` returned
`/workspace` and the selected `rg` ran successfully.

The historical authoring-environment selection records shell SHA256
`9573fabf…`; the current exact relocation operation produced
`d1aac73d…` in the temporary fixture. These are **not** treated as equivalent
artifacts or bindings. The difference is reproducible from the exact selected
inputs: the September 7 producer applied `--set-interpreter` before
`--set-rpath` and reproduces the recorded `9573fabf…` shell; the September 9
producer applies them in the opposite order and produces `d1aac73d…`.
The latter order was introduced to protect the interpreter of another dynamic
runtime. A regression in the native Codex fixture checks both identities.
The old exact artifact remains a distinct possible selection if it is retained
and imported under its own authority; the current producer cannot silently
re-create that pin. Any newly produced selection, the signed consumer digest,
and independent qualification must agree before the shipped external
environment can be activated. The native fixture does not claim the historical
pinned artifact has been mounted or qualified for external Codex. The earlier
`ref_binding_resolution_authority_missing` fixture refusal was corrected by
supplying B's verified pinned materialization to ordinary launch preparation.
The oversized unoptimized synthetic provider now selects the existing
large-content tier rather than widening ordinary content bounds.

The Codex bundle now authors `config:codex/guest-runtime-activation`, a
`tool:codex/guest-runtime/produce` operation, its recorded producer graph and
large-content product recipe. Its static producer streams only the exact
activation-pinned `bin/codex` bytes through Lillux's pinned input and atomic
output authorities into a fresh private workspace tree. Unit tests prove exact
copy, no replacement, wrong-digest and size refusal. A distinct signed
`worker:codex/external-hosted-authoring` and environment now select that product
relationship and compile the connector-only profile; the four existing local
workers retain their original local execution routes. The relationship has no
qualification policy or required claims, so admission must refuse it. The
affected signed Codex source bundle passes isolated preflight, but there is no
qualified product or completed installed producer run. Authored objects and
source preflight alone do not establish an installed external Codex turn; the
joined temporary signed fixture above is the current native execution evidence.
The product recipe also decodes through the current state contract in the
focused authored-recipe regression. The required external-candidate claims
include candidate-only execution, native writer exclusion and no local
fallback; a verifier that only checks `bin/codex` bytes cannot truthfully
issue those claims. The qualification route must exercise the corresponding
runtime behavior and retain its exact product/placement evidence before a
signed external worker may select this product.

Focused durability regression evidence on 2026-09-22: 58 state
`external_execution` tests, 23 app `external_placement` tests, 49 app
`runtime_db::external_execution` tests, and the executor's external-candidate
capsule-authority test pass. The external-execution runtime suite passes 25/25
with native permissions. The app placement and runtime suites each had one
initial sandbox-only `EPERM` failure on local IPC; the same compiled suites
passed with native permissions. Those tests establish individual journal,
placement and transport invariants. The later credential-free joined test adds
one complete shell-enabled Codex turn, but does not prove worker-effect replay,
controller restart or installed-provider qualification. On September 23 the
focused native joined test passed again with the exact historical shell pin
reproduced under the old relocation order and the separately measured current
closed shell executing `pwd` and `rg` inside `/workspace`. Its synthetic TLS
listener now uses a bounded per-exchange idle deadline so a valid model turn
does not close the controller before the completion request.

The two new replacement-controller placement tests reopen the same retained
state under a new controller lock. Before any provider I/O, startup fencing
settles a reserved/uncontacted allocation as `no_contact`; an ambiguous
contact instead remains `quarantined` and recoverable, including on repeated
fencing. This proves the startup fence's classification across a state reopen,
not resumption of a predecessor's live Codex process after a daemon restart.
An additional retained-StateStore regression loses the first allocation
response, replaces the controller state lock, applies the startup fence, and
reconciles the original occurrence in quarantine. It then sends one exact
termination request, loses that response too, and reconciles terminal proof.
The fixture observes one create and one terminate mutation across the
replacement, with no second create or release of the quarantined candidate.
This tests the durable allocation/cleanup owners, not restart of the full
Codex session, connector, TLS channel, or candidate freeze.
The joined production-TLS fixture cannot model replacement by opening a
second StateStore while the predecessor remains live: the retained filesystem
lock correctly excludes that overlap. A process-level test must stop the
predecessor daemon, preserve its provider occurrence and state directory, then
start the replacement with the same identity before checking startup fencing,
import recovery, cleanup, and no duplicate contact. The existing daemon E2E
harness now registers a separately signed synthetic external-adapter bundle
without replacing its manifest. Its focused ignored test builds the daemon
from Cargo's exact `CARGO_BIN_EXE_ryeosd`, takes the five adapter executables
from an explicitly selected built-artifact directory, kills the first daemon,
and respawns the same node against retained state. This passed on September 23
with the identical signed manifest before and after restart. It first exposed
that the engine's closed source-bundle projection rejected the external
declarations already accepted by the publisher; the projection now includes
and validates those declarations. This proves signed-adapter admission across
a real daemon process restart, not a live Codex session, provider occurrence,
candidate freeze, or no-duplicate-contact recovery. A joined restart test must
still place the provider and session before killing the predecessor. It must
not select a daemon or provider binary from ambient `PATH`, duplicate
`main.rs` under another package identity, or reopen the StateStore beside its
live predecessor.

The process-level adapter check is opt-in because the daemon test package does
not build the synthetic package's five executables. Build those exact test
artifacts first, then select their directory explicitly:

```sh
CARGO_INCREMENTAL=0 cargo build -p ryeos-synthetic-external-lifecycle-adapter --bins --jobs 1
RYEOS_TEST_SKIP_BUNDLE_REFRESH=1 \
RYEOS_TEST_SYNTHETIC_BIN_DIR="$PWD/target/debug" \
CARGO_INCREMENTAL=0 cargo test -p ryeosd \
  --features scheduling,model-provider-setup --test external_adapter \
  external_adapter_restart_e2e:: --jobs 1 -- --ignored
```

The refresh opt-out applies only when the staged Core, Knowledge, Directive and Graph bundles are
already current; it is not evidence that stale published bundle bytes are valid.
On September 23, the four replacement-controller placement regressions passed
after a real retained store reopen. The dedicated-session terminal replay suite
also passed 10/10 after its synthetic profile was updated to declare the
current required `workload_client` field. Those tests prove their respective
recovery owners; they are not a joined daemon-restart production-TLS test.
The signed-worker protocol fixture also admits an exact capsule, removes the
connector capability before launch preflight, and proves refusal with no
unsettled allocation. It does not claim that provider I/O began.
The same fixture removes one required runtime qualification claim; the typed
product-selection constructor refuses that incomplete testimony before worker
admission and leaves no allocation. This is a pre-contact selection refusal,
not evidence that an ordinary public request has supplied a qualified product.
The real-supervisor activation fixture loses the first activation response,
then reconciles the original operation twice and checks byte-identical
supervisor-start testimony. It similarly retries exact termination after
terminal proof and checks the retained observation is unchanged. This passes
through separate adapter processes; it is ambiguous-response idempotency
evidence, not a replacement-daemon session test.

The production-TLS fixture also evaluates a complete B→C→D candidate and
then advances project HEAD to a different descendant E before publication.
The ordinary B→D publication service refuses the stale base and leaves E as
HEAD. The stale-base and successful-publication cases pass consecutively in
one process. On September 23, the native protocol suite passed all 14 runnable
cases, including the checked-in-definition preflight; two
explicit real-Codex fixtures remain ignored by default. The activation-pinned
Codex scripted turn separately passed through B→C→D after the supervisor
descriptor correction. None of these checks proves outer worker-effect replay
or a production provider contact ceiling.

The protocol suite also runs signed-source preflight over the checked-in
Codex and OpenCode bundles with an isolated development-publisher trust root
and explicit core/standard dependencies. Preflight initially refused all five
local workers because the current worker kind requires an explicit
`external_product_slots` declaration. Each now declares an empty list; their
source digests and affected signatures were refreshed, and both bundles pass
preflight. The newly authored external Codex worker also passes signed-source
preflight with its nonempty product slot. On September 23 the hosted-workflow
bundle set was rebuilt and published from this worktree with the development
publisher; the focused checked-in Codex/OpenCode signed-source preflight then
passed, as did all 40 bundle contract tests. This source evidence does not
replace the missing product qualification or installed external-worker
admission.
The same signed-worker fixture now enters the ordinary root preflight and
dispatch path with an empty caller selection. Root classification succeeds,
then persistent-session dependency admission refuses with the exact inner
cause `product slot has no admitted selection`; the external allocation count
remains zero. The fixture engine retains an exact test bundle-generation
lifeline so this exercises the daemon generation guard instead of bypassing
it. This is public dispatch refusal evidence, not successful public selection
or installed runtime qualification.

The production supervisor now rebases provider-local guest input and product
manifest descriptors to disjoint fixed supervisor slots. Activation has
already consumed and verified the exact base snapshot transfer, so its stale
provider-local descriptor is normalized to a reserved, non-inherited slot in
the supervisor projection. This prevents a base or second product from
colliding with a live manifest descriptor. The sealed activation bootstrap
remains retained verbatim; recovery compares its semantic guest authority
after deterministic descriptor normalization, while the executable still
verifies every live inherited authority. A retained-state regression accepts
changed provider-local descriptor numbers for the same input identity but
refuses changed guest content at the exact sealed-bootstrap comparison. The
two-product unit regression, six executable-boundary tests, 21 native
supervisor library tests, and pinned
Codex production-TLS B→C evaluation passed on September 23. The synthetic
provider's staging and inherited-descriptor fixture is evidence for this
boundary, not installed-provider qualification.
The source-local host-capability ownership and dependency-layer validators
also pass against the current worktree (6 and 48 checked files respectively);
these are finite source sweeps, not an exhaustive OS-boundary review.
After the source-bundle manifest update, the full `ryeos-engine` suite passed
914/914 unit tests and all runnable integration groups. Its previously stale
test fixtures now serialize the current typed isolation policy, declare the
Worker's explicit empty product slots, and include the required raw-content
digest. Those fixture corrections do not weaken production admission.

That consecutive run exposed a generic authoritative-root-fact cache error:
two independent retained state stores may legitimately use the same thread
coordinate in local fixtures, but the process-global replay cache previously
keyed only on that coordinate. The cache now reuses an index only while its
weak owner upgrades to the exact current StateStore. The cross-store unit
regression and the paired production-TLS test pass. This is an acceleration
identity correction, not a change to authoritative root replay semantics.

### Public recorded ordinary execution: receipt projection boundary

The September 24 real-daemon recorded fixture completed one graph and its exact
external child, with an independently terminated synthetic occurrence. It banked
the result, but its first action receipt reported `effect_record` rather than
`executed`. The fixture stopped before restarting the daemon or launching the
equivalent second graph; this run does not prove restart/replay or zero contact.
Its lifecycle witness records allocation, supervisor activation and termination.

The traced cause is the outer execute envelope's
`result_project_snapshot_hash: null`. Ordinary callback validation rejected that
extra field after execution and banking, then recovered the same child through
the newly published record. The correction shares the managed path's strict
execute-to-callback projection, preserving original in-band dispatch evidence.
It does not change record lookup, infer execution from a record's producer, or
relax the callback wire contract. Focused and public verification of this
correction remain separate gates.

The replay fixture requires exact action/effect/record equality, no new child,
and unchanged lifecycle-contact evidence after restart. `effect_record` by itself
is not proof of no contact: same-operation recovery can retrieve a record after
execution has already occurred. The contact witness excludes qualification
inspection subprocesses and makes no provider-spend claim.

The corrected September 24 public test subsequently passed after a fixture-only
chain assertion correction: `threads/chain` exposes outbound `spawned` edges
even when the child's chain is independent. The harness now verifies exact root
membership, no successor, and the exact unique `spawned`/`dispatch` child edges;
replay requires neither children nor edges. Its focused regression rejects
wrong/missing/duplicate edges and extra continuation members.

The passing run executed once (`executed`/`inserted`), restarted its disposable
daemon, then replayed once (`effect_record`/`not_applicable`) with identical
action/effect/record identities. No new child or lifecycle call occurred on
restart/replay. The retained evidence is in the feature implementation ledger
and `.tmp/public-recorded-external-replay-chain-20260924.log` (SHA-256
`cc05cd31305223cf75409137c7fe52b30dc18d7cb166c3607b6da1e3600edbe1`).
The dispatch projection correction is committed as `1a9dc807b`; the public
fixture ran against the matching dirty source before that commit.

This proves ordinary recorded external Tool execution and completed-work replay
on the local synthetic lifecycle backend. It does not prove active-worker crash
recovery, external B-owned candidate evaluation, installed provider qualification,
or the Farm research loop. Those remain separate acceptance gates.

### Guest-package budget authority

Placement binding schema 10 signs separate `max_guest_package_regular_bytes`
and `max_guest_package_framed_bytes` ceilings. The package includes B, runtime
products and supervisor artifacts; neither `max_workspace_bytes` nor the
execution-channel `max_transfer_bytes` authorizes that upload. Runtime-store
epoch 69 refuses predecessor retained bindings before decoding them under the
new contract. The producer and guest importer must both use the exact retained
limits; the HTTP stream has its own matching 4 GiB hard ceiling. These signed
fields do not yet connect the producer to the lifecycle adapter or authorize
Render contact. A prepared package's exact bytes/digest must be durably bound
to the existing one-shot activation and occurrence before upload.
