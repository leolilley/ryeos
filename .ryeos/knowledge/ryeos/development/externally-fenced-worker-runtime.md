<!-- ryeos:signed:2026-12-18T16:24:12Z:d7e4a4a39cb78c1373a3b40530c8f9090a483eaa96030ddfbc9cb8548f7742a2:ed25519.xD2f9PPrPu5dETKr5oBS/uFv5xLo5VhY20qz+jh1q7L/b5KaJRByz8tEo1uIEMxM3rw2l34e3PmkzjWWfjyWAQ==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
```yaml
category: ryeos/development
name: externally-fenced-worker-runtime
title: Externally fenced worker runtime
description: Generic authority and qualification boundary for single-tenant externally supervised worker sites
entry_type: implementation_guide
version: "1.2.0"
```

# Externally fenced worker runtime

An externally fenced worker site is one ordinary configured RyeOS remote whose
complete execution incarnation is owned by an independent deployment
supervisor. It is not a Lillux host and not an alternative worker protocol.
Each site owns one node identity, private persistent app-root state,
target-local credential profiles, launch recovery state, and retained candidate
evidence. The existing remote-worker workflow transfers the exact project,
reconciles one launch, and returns the existing target-signed candidate result.

Projects may select or narrow a named protected lifecycle profile, slot
requirement, and budget. Exact provider service IDs, regions, image and public
configuration ceilings, lifecycle bindings, credential handles, and mutation
authority belong to protected source-node installation state. They are not
project authority or RyeOS development constants. A hosting platform, a
managed container service, or a future deployment backend can bind this
contract only after its installed adapter and evidence satisfy the same generic
authority requirements.

## Distinct runtime products

A general hosted workflow-node image may coordinate work without claiming hard
worker containment. A hard-contained OCI worker is a separate product with an
administrator-prepared Lillux binding and signed required-isolation profile.
An externally fenced restricted worker is a third product: it uses independent
site-lifecycle fencing and a closed model-tool inventory. No product may claim
the authority of either other product merely because it contains the same
RyeOS binaries or bundle inventory.

The ordinary hosted-authoring worker gives a model a shell and file-editing
loop. It is admissible only under independently qualified containment. An
external restricted profile is admissible only if startup evidence proves a
closed tool inventory that excludes built-in shell, unified execution,
patch/file mutation, browser, MCP, plugin, and every other ambient execution
route. Project-owned admitted RyeOS operations may then provide bounded editing
and verification. A feature flag, prompt instruction, self-reported tool list,
or failed shell command is not qualification evidence. Until this gate is met,
launch must refuse before model-provider turn contact.

A trusted disposable authoring placement is a fourth, deliberately weaker
product. Its signed node policy may enable `trusted_process_group_sessions`,
and the session protocol the node then selects declares
`cleanup_authority: trusted_process_group`. RyeOS then
owns the exact direct process-group lifecycle, retained candidate, completion
fence, and independent evaluation, but does not claim hard containment or
hostile descendant-death proof. This lane exists for single-tenant managed
containers such as a dedicated hosted service while the lifecycle-adapter
product remains under qualification. It must not use
`external_placement_incarnation`, satisfy that product's acceptance claims, or
silently fall back from a missing local process scope.

The trusted holding is selected by the node, never by a separate worker item:
the signed node policy enables it, and the one authoring worker lists both the
contained and the trusted session protocols, so the node picks the protocol
whose declared holding it reports. Ordinary and hardened workers remain
fail-closed. One placement
should run one worker campaign at a time; import and freeze the candidate
before recycling it. Deployment, signing, competition submission, and
publication credentials stay outside the worker service.

## Authority split

The source workflow owns configured-remote selection, exact workflow intent,
aggregate concurrency policy, and recovery. Project configuration may select
or narrow one named protected lifecycle profile, slot requirement, and budget;
it cannot supply authority-bearing provider coordinates to broad credentials.
The source-node operator installation owns the adapter binary and content
identity, NodeVault credential handle, provider account/project ceiling,
allowed slot identities, expected image/configuration, and permitted
operations. The deployment operator provisions or revokes that protected
binding and retains explicit break-glass authority. Each target owns its node
identity, credential-profile home, provider session, target launch, private
candidate, and candidate testimony. Lifecycle credentials never enter a
target or project generation.

Four terminal facts remain separate:

1. The provider turn and exact hosted command completed.
2. Writers were excluded and the target signed the frozen candidate result.
3. The exact frozen candidate closure was imported into source-retained CAS
   without applying or publishing it.
4. The external placement occurrence ended and its slot became reusable.

The target can prove the first two. The source import path proves the third.
The target cannot prove its own future death or
safe replacement. `service:node/status` therefore cannot satisfy external
placement-incarnation cleanup, even if it returns plausible provider IDs or
digests. The installed adapter must retain an independent lifecycle release
receipt and compose it with, never replace, provider completion, candidate,
and source-import receipts.

## Provider adapter contract

The provider adapter controls only preconfigured site lifecycles. It does not
transport projects, launch provider turns, reconstruct candidates, sign project
content, or publish results. Its protected binding names the exact provider,
account or project boundary, configured remote site, expected image and public
configuration, and permitted lifecycle operations. Credentials remain in the
source node's private authority.

The adapter reconciles a durable mutation intent and returns an exact observed
placement occurrence. The source first pushes the project to the target, which
prepares and signs exact launch admission without starting a worker or
contacting the model provider. The controller verifies the prepared admitted launch capsule,
exact program, retained session protocol, target key, and authenticated boot,
then composes and issues a one-use lifecycle admission grant from the protected
adapter evidence. The grant binds the adapter and binding generation,
configured remote and slot, source site/work/operation, prepared target launch,
provider-observed placement occurrence, expected image/configuration,
observation generation, and cleanup requirement. The target atomically
consumes it for that exact prepared launch before starting the worker. A
general statement that a site is externally fenced is not launch authority.

Grant expiry gates first consumption only. After durable consumption, the
placement reservation and cleanup obligation remain active until an exact
release or quarantine settlement. Expiry cannot orphan a running placement or
authorize another grant for its unresolved slot.

The provider evidence remains controller-observed correlation unless the
provider supplies independently verifiable attestation. Boot binding requires
a controller-minted one-use challenge answered under the pinned target key;
a deployment identifier echoed by the target is insufficient.

Unknown mutation contact remains unknown. RyeOS reconciles the exact provider
operation before retrying and quarantines the slot when absence or termination
cannot be proved. A new campaign attempt may intentionally repeat provider work
under a new identity; it is not replay and must not be described as proven
non-contact.

Successful-candidate replacement cannot release capacity until the candidate
closure is durable in source CAS and the adapter establishes that the old
placement occurrence is fenced and no stale target can authenticate as the
current slot. A failed or cancelled launch may instead settle as
`candidate_absent`: a typed non-publishable terminal or lost disposition with
provider-contact accounting and no candidate-result claim. Ambiguous outcomes
remain quarantined. Candidate capture alone does not release the site or
credential profile. Equivalent recorded workflow replay performs no lifecycle
mutation and no model-provider contact.

The durable phase order is:

```text
lifecycle intent
→ allocation reconciliation
→ authenticated boot binding
→ target readiness and project push
→ target-signed prepared launch admission without worker/provider contact
→ source verification and lifecycle admission grant
→ atomic grant consumption and target launch
→ provider completion and frozen candidate
→ source CAS import or typed candidate-absent disposition
→ release intent
→ placement fence/release proof or quarantine
→ final composed receipt
```

External cleanup is only a cleanup fallback. Admission also requires exact
filesystem realization, a closed model-tool inventory, supervisor and
credential separation, and writer-exclusion qualification. A lifecycle grant
cannot waive any of those gates.

## Restored guest product measurement

The snapshot-backed external guest route has a separate content-measurement
contract. It does not turn the ordinary configured-node lifecycle described
above into proof that a snapshot contains an admitted runtime. The controller
derives expected content from the authenticated retained product witness and
its exact CAS manifest. Provider snapshot identifiers and readiness responses
identify provider observations; they do not supply expected content hashes.

The current guest owner product uses a fixed four-entry ABI rooted at
`/ryeos/guest-runtime`: `bin`,
`bin/ryeos-external-guest-occurrence-owner`, `controller-root.hex`, and
`guest-owner-profile.json`. Product production, upload and measurement share
the layout observer
`ryeos-external-execution::guest_import_authorization::ObservedGuestRuntime`.
Owner bytes, controller root and bounded profile may vary within that ABI;
their exact content changes the product identity. A different layout requires
a coordinated product-format change rather than a caller-selected path.

`ryeos-external-guest-restoration-verifier` is delivered separately from the
snapshot as an independently admitted executable. It receives only a bounded
controller challenge, measures the exact installed tree through pinned
filesystem handles, and returns the challenge digest, manifest hash, owner
executable hash and observed controller root. It does not receive expected
hashes that it can merely echo. The controller compares that result with its
independent retained expectations.

The result becomes usable evidence only through the authenticated adapter run
for the exact restored occurrence, exact checker/upload identities, complete
bounded output and successful exit. The daemon retains the observation and
rejoins it to the snapshot/product/owner coordinates when consuming the
qualification. Snapshot creation, restored allocation, checker execution and
termination retain distinct durable operation records; uncertain contact does
not authorize another attempt. Changing a nonce or deadline cannot remint
checker contact authority.

These are implemented source contracts, not a statement that a particular
provider generation has passed live qualification. The local
`cli_profiles` integration test executes one built checker over two disposable
owner products at the fixed root, checks canonical output and challenge/content
identities, and rejects crossed product expectations. It covers the executable
boundary beyond the shared measurement function; it does not allocate a
provider or establish network containment. A point measurement does
not prove lasting immutability or writer exclusion. Provider terminal status
does not prove whole-scope settlement or containment. The authenticated
provider transport and admitted adapter remain part of the trust assumption;
the observation is not hardware attestation. Each stronger claim requires its
own accepted evidence, and an ordinary successful checker run is insufficient
for activation or publication.

## Guest-wire qualification

The guest owner product earns `external_guest_inputs_v5_launcher_v4` through
`tool:codex/qualification/guest-wire-verifier` and
`config:codex/guest-wire-qualification-policy`. The claim says the measured
owner, supervisor and launcher executables performed the guest-inputs (schema
5) and launcher (spec schema 4) exchange. It is proved under an ephemeral
controller key and a test configuration. A live session remains the proof of
operation under the real controller key, connection and credentials.

The scenario declares the launch shape it qualifies: controller transport,
sandbox network-policy kind, and the resolver and hosts sources a launch
captures. The verifier builds its bootstrap from the declared sources and
refuses unless the supervisor's Ready reports exactly those sources with the
digests of the provider's real files. The proof retains the shape as
`verified`. A qualification that built nothing under its shape (a local
verifier) retains the shape its signed policy declares as `declared`. Launch
does not branch on that basis: it compares the binding's transport, policy kind
and network-input sources with the retained shape, and refuses a proof that
retained none.

### A Worker-less remote lane

The restored-sandbox machinery already carries a remote consumer attempt:
create, owner measurement, consumer attempt, terminate, attempt journals and
`remote_consumer_attempt` corroboration. But the existing consumer lane is
welded to a Worker consumer, and the owner runtime has no Worker. Rather than
narrow the claim or use the opaque lane, policy v5 adds a Worker-less remote
scenario beside it:

- A scenario's `remote_probe_input` is signed, bounded, opaque data, digested
  into the scenario source digest. It is exclusive with
  `consumer_worker_request`. A policy without a consumer execution context
  requires a probe input on every remote scenario; a policy with one requires
  a Worker request. `recipe_ref` is optional only for probe scenarios.
- `RemoteProbeInputRecord` has no Worker requirement. Its prerequisite is
  the daemon-retained owner measurement of the restored product, never a
  value the verifier supplies.
- The Q-transcript requirement applies only when a consumer execution
  context exists.
- The claim string appears only in signed data. The verifier checks
  `claims_on_success` against its compiled schema pins and refuses a
  mismatch; the mechanism never names the claim.

### Why the probe re-produces the product

The owner needs euid 0 and verifies imports against the controller root baked
into the subject. Nobody in the guest holds that key. So the guest role
re-measures the subject, requires it to equal the prerequisite, and produces
an equivalent owner product from the same owner bytes and profile under an
ephemeral key. It mounts that product over `/ryeos/guest-runtime`, with tmpfs
over `/ryeos/activation` and `/ryeos/occurrences`, in a private mount
namespace (`lillux::sandbox::enter_root_overlay_namespace`). The subject tree
and snapshot are never touched. It then runs the shipped owner through its
real privilege drop. The claim binds the subject's owner executable digest
and manifest hash, never the probe manifest. The probe key and product never
leave the guest.

### Why a loopback controller

The supervisor's relay transport still rejects relay bootstraps, and the
controller file relay is structured-session only. The HTTP bootstrap accepts
any https origin, including an IP literal, with a pinned TLS root. So the
guest role serves a minimal HTTPS channel controller on 127.0.0.1 with an
ephemeral root (`loopback_tls.rs`, `guest/controller.rs`) and drives the real
supervisor and launcher through Bootstrap, Ready, Apply and Applied.

### Archive members

The supervisor and launcher must reach the guest as named bytes. A remote
verifier names them as `archive_members` (member name to `bin:` ref) in the
same bundle as the scenario. The retained verifier source records each
member's sha256 as registered in the installed bundle
(`archive_member_digests`); the guest's evidence reports the digests it ran;
the origin compares them. Dual payload ownership is refused by the release
validators, so `codex` owns both binaries and `render-sandbox` and
`modal-sandbox` carry byte-identical copies through
`scripts/release/shared-static-payloads.yaml`. Hosted-workflow nodes load
`codex` but not `render-sandbox`.

### Settlement and controller key

The policy requires `scope_empty` settlement for the verifier root. That is
observable only on a host class with delegated per-scope cgroups (`local`
with `process_scopes: required`). A `local_direct` origin cannot issue the
claim. Do not weaken the policy to `trusted_process_group_absent`.

The owner product carries `controller-root.hex`, so the relationship
`owner_to_guest_wire_verifier` produces it per controller through
`graph:codex/guest-owner-runtime-production-for-controller`. The shipped
relationship carries the RFC 8032 test-vector key as a placeholder, and the
verifier refuses a subject rooted at it
(`refuse_placeholder_controller_root`). A bundle must be re-signed with the
real controller key before this claim can be issued for that controller.

## Credential and command boundary

Every site uses an independently enrolled target-local credential profile.
Private credential homes are never copied from the controller or between
sites. Profile locks and subject identity continue to use existing RyeOS
credential/session owners. Subscription concurrency ceilings are enforceable
policy; provider-reported usage is observation, not an authoritative monetary
ledger.

Even a restricted profile keeps node identity, lifecycle authority, controller
channels, result-import grants, signing material, other candidates, and
persistent admission state outside the model-command trust domain. A model
process receiving a durable personal-account refresh credential has durable
account-compromise potential, not merely temporary runtime access.

## Staged acceptance

1. Validate the closed schemas and refusal-before-contact behavior.
2. Exercise a fake lifecycle adapter with contact counters across stale
   placement occurrence, ambiguous mutation, overlapping replacement, crash before
   capture, crash before release, and duplicate acceptance.
3. Run a synthetic non-secret worker on one configured destination.
4. Qualify command and credential separation without production credentials.
5. Run one explicitly authorized live worker candidate.
6. Enroll a second independent site and prove aggregate concurrency limits.
7. Run a project base-to-candidate-to-independent-evaluation workflow.

No stage grants publication, project signing, competition submission, node
lifecycle, or general daemon authority to the worker. A passing candidate is
retained for the existing independent evaluation and integration process.
