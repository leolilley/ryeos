<!-- ryeos:signed:2026-12-07T18:25:59Z:156f7ef7c1c0cdf6d96c4c4ed93161ac62fd325c407f7df85262f8d8374f1a7d:y1jw/E5l70hbC4dtwrxfNzpafBHtmCuvgAXHtn5lUMp3NkG2yDp1cupgaxO+JzkC6romwcGfvkZWhIMhjtXSBA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
```yaml
category: "ryeos/development"
name: "signed-offline-operations"
title: "Signed Offline Operations: Design Rationale"
description: "Why stopped-node changes are signed requests applied at the top of ryeosd startup, what they protect against, and the invariants changes to that code must keep"
entry_type: decision
version: "1.0.0"
```

# Signed Offline Operations: Design Rationale

Some node changes need no daemon holding the state lock: policy replacement,
`policy-apply`, external-execution compose and its snapshot and
qualification-session forms, capacity reissue and reanchor, `allow-restart`,
the resets and the authorization reset. A signed offline operation carries
each of these as a signed request that `ryeosd` applies itself, before any
other startup check. Usage is in `deploy/composition-images.md` and the root
`README.md`. This entry records why the mechanism is shaped this way.

Code: `crates/daemon/ryeos-node/src/offline_operation/` (contract, envelope,
table, apply, ledger, deliver), the startup hook in
`crates/bin/daemon/src/main.rs`, and the CLI in
`crates/bin/cli/src/lifecycle_offline_operation.rs`.

## Why not a shell

Each of these changes used to be a CLI lifecycle command that assumed an
operator with a shell inside the node's filesystem. On a hosted node that
shell disappears exactly when it is needed. A held container runs no daemon,
fails the platform health check, and is unhealthy; a platform SSH gateway may
refuse sessions to an unhealthy instance and may replace it. The other routes
were worse: a pre-entrypoint command override runs as root, and the
entrypoint changed state from unsigned environment variables. None of that
was audited.

## What it protects against

Attackers fall into three classes:

| Class | Can | Signed offline operations |
|---|---|---|
| A. Environment only | set env vars and platform secrets, choose the image | refuse anything without a valid signature from an authorized signer |
| B. Inbox only | drop files into the node's inbox | refuse unsigned, tampered, replayed or stale requests |
| C. Volume writer or root | write the persistent volume, run commands as root before start | do not stop. The node key, operator key and grants all live on that volume. |

On a hosted node the platform is trusted, and this design does not change
that. It delivers four things instead: no shell on any platform, a signed
request and a node-signed receipt for every applied change, refusal of
classes A and B, and the retirement of the unsigned environment routes. The
ledger's chain tip makes a later rewrite of history by class C detectable
against an earlier tip. It does not prevent one. Keeping class C out needs a
key the volume cannot reach, which is later work.

A remote signer only authorizes. The daemon holds no operator private key, so
what the node writes while applying a request is signed by the node key. A
document that records the operator's consent (capacity re-issuance, re-anchor
and policy-amendment documents, and the init completion reseal) carries the
operator-signed request that authorized it and that request's digest in its
signed body; verifiers accept it as the operator's authority only through that
request. The operator signs only in the command-line tool: the request itself,
and for a rotation the succession statement and the new genesis; installing the
operator's new private key is also the command's step. Receipts are signed with
the node key.

## The request

A request (`ryeos/offline-operation-request/v1`) names the target node, the
signer and the digest of its grant, one operation id, exact arguments, the
digests of its inputs, the expected result and the precondition facts it was
signed against.

- **No ambient inputs.** A handler reads only its arguments, its
  digest-verified inputs and the node's own state. It is given no ledger
  path and no way to read the process environment (`HandlerContext`).
  Operations that produce bytes pin the result, and the handler refuses
  before committing when the result differs.
- **Policy replacement uses the image seed only.** The request names the
  measured seed digest, node profile, host class and substrate image digest,
  so a request signed for one image cannot apply on another.
- **Every request pins `init_completion` and `ledger_head`.** Pinning the
  ledger head totally orders requests: of two requests signed against the
  same head, at most one applies.
- **Replay** is refused by the request's own digest in the ledger. There is
  no separate nonce.
- **Lifetime** defaults to one hour and may not exceed 24 hours. `issued_at`
  may lead the node's clock by at most two minutes.

## Who may sign

- The node's configured local operator.
- A `remote_principal` grant. Its signature is checked against the grant's key,
  the grant is re-read for every request and must still have the digest the
  request names, and the request must name the grant's origin site. This is
  a separate path from the online `require_admitted_operator`, which needs a
  forwarding proof an offline document cannot carry.
- Never a `remote_node` grant.

A facts report read for a key (`facts --json` for its `--signing-key`, the
facts route for its authenticated caller, `facts --remote` for the delegated
operator) names that key's authority under `signer`: `local_operator`, or the
grant's current `grant_digest`, `origin_site_id` and `principal_class`. `sign`
takes the grant digest and origin site from there and has no flag for them; it
refuses facts with no signer, facts read for another key, and a key with no
usable grant (`grant_error` says why). A facts document assembled by hand from
a startup log must carry the `signer` object itself.

Each operation has an exact scope, `ryeos.offline.<operation>`. Wildcard
grants never satisfy it, so a broad grant made for product pushes carries no
offline power. `authorize-client` refuses wildcard patterns under that prefix,
and only the local operator may grant an exact offline scope. At startup the
node reports any grant that would have matched under wildcard rules.

Some operations change what the node trusts or runs: policy replacement,
`policy-apply`, the compose forms and the authorization reset. Granting one
is equivalent to granting all. A remote signer may request one only when the
node's signed maintenance policy lists it under `remote_offline_operations`.
That is profile data: the `hosted-controller` profile delegates exactly
`node.external-execution.compose`, every other shipped profile delegates
nothing. The authorization reset is local-signer only whatever the policy
says.

## Why the table is compiled in

Application runs before node configuration can load, and configuration may be
exactly what is broken. So the operation table is compiled into the binary
(`table.rs`): id, argument check, input slots with byte bounds, precondition
and result facts, the authority-bearing and local-only flags, the handler and
its recovery rule. The handlers are the existing stopped-node cores, a closed
and mechanical set. Which operations a remote signer may request stays
policy data. No new engine kind was added; `kind: service` descriptors with
`availability: stopped_node` remain the command registry for services.

Every handler declares how a rerun is safe after a crash between its effect
and its receipt: it either finds its recorded request digest and returns, or
it converges over the effect. A handler without a recovery rule is not
registered.

## Why it runs first

`apply_pending_offline_operations` is called at the very top of `ryeosd`
startup, before `require_initialized`, the state lock, the restart-inhibition
check and bundle-set recovery. Each of those can refuse, and several are what
these operations repair. Application takes the state lock itself and releases
it before normal startup continues. The CLI applies its own requests through
the same code (`apply_local`).

`ryeos start` refuses an inhibited node before it spawns `ryeosd`, so it first
applies the inbox in its own process: a request that clears the inhibition is
then in effect before that check. Three operations, `node.bundle.replace`,
`node.bundle.apply-staged` and `node.bundle.apply-staged-plan`, are applied
only by the daemon's own startup, because they need the node's full
configuration composed as the daemon composes it (`daemon_start_only` in the
table). On any other host such a
request stops the pass: it stays queued, it is not counted against its three
startups, and the log line says
`offline-operations: waits for the daemon's start: <operation> request <digest>`.

A `node.bundle.apply-staged` request states its `mode`, `next_start` or `live`,
and it is required: a request that does not say when it applies is refused. The
start-time applier applies `next_start` requests only and answers a `live`
request `apply_mode_mismatch`, writing no marker, so the stage stays applicable
by a request of the right mode. Only a `live` request, judged against the
completion the running node pins, can authorize a successor completion.

`node.bundle.apply-staged-plan` is the plan-level sibling of
`node.bundle.apply-staged`: it applies several already-staged bundles in one
start, in the order the signed request names them. The request pins the bundle
set the whole plan leaves and each stage's publication record hash, and the
node checks every stage against it before installing any. If an install is
refused part-way, the receipt is `partially_applied` and names the applied
prefix and the stages left staged. A fault of the environment on the first
stage is retried at the next start; a fault after a stage is in place is not,
because that install moved the registrations the request pins: the receipt is
`partially_applied` with code `install_fault`, it consumes the request, and the
operator signs a new plan for the stages left staged. A crash part-way keeps
the intent record, and the next start resumes it, counting a stage that is gone
as applied when the installed bundle of its name has the plan's tree digest.

`node.bundle-set.update` applies one exact catalog set at the next start. It is
fetched and verified at SUBMIT, never at start: a running node's submit handler
fetches the exact coordinate through the pinned remote as the node, verifies it against the catalog high-water as of
then, writes the closure into the CAS, and writes one node-signed staged record
(`bundle-set-update-stage`, stored under the request's digest and naming it)
that roots that closure for the CAS sweep; a failure answers at submit and
queues nothing. Start applies from that staging and makes no network call: it
re-verifies the record, the coordinate, the high-water as of now and the CAS
digests, prepares the set with the node key signing under the signed request,
compares the resulting bundle set with the request's `expected_bundle_set`
before any copy, and runs the same stopped-node transaction as
`ryeos node bundle-set update`. A refusal is a typed receipt (for example
`bundle_set_update_unstaged` when the record or a staged object is gone) that
keeps the record; the node starts on its old set and a refusal never blocks
start. The signed `catalog_rollback` is `"refused"` or `"allowed"`, always
stated: `"allowed"` is accepted only from the local operator and is refused
`catalog_rollback_not_delegable` for a delegate, both when applied and when read
back. The receipt records the signer class (`operator`, or `delegate` with the
grant digest), the `catalog_rollback` applied and the one selection the request
authorized. A node-signed deployment authorization is never authority alone:
the selection names the request it was issued under, and it is accepted only
with the node-signed receipt that records that request, which is the evidence
for a delegate, whose own signature cannot be checked on read. The stopped verb
`ryeos node bundle-set update` (operator key on the host, applied at once) and
this operation (signed anywhere, submitted to a running node, applied at start)
are the two paths: use the verb when the node is stopped and holds the key, the
operation when the key stays off the host.

Each stage of a plan names `replace` and `allow_rollback`, both required. A
stage with `replace: false` installs a bundle the node does not hold; a held
name is refused `bundle_already_installed`. A stage with `replace: true`
updates a publication-lane bundle the node already holds, in place: under the
registry lock the node reads the installed bundle's lane marker as it stands
then and refuses the update, typed and with nothing changed, when the
publisher or the node differs from the marker's, when the stage's index
sequence is below the marker's, when the same version arrives under another
record hash, when the version is not above the installed one, when it is the
installed record already, or when another installed bundle's requirements
would be left unmet. `allow_rollback: true` lifts only the version order;
nothing else. A native bundle is never replaced this way. An accepted update
swaps the tree in one step and rewrites the marker with the new record hash,
index sequence and version; a failure leaves the old tree and marker byte for
byte as they were.

`node.registry.pin` and `node.registry.unpin` set and remove a registry pin: a
node-signed record at `.ryeos/node/registries/<name>.yaml` naming a registry
node's base URL and the fingerprint of the key that signs its index. A pull by
name (`bundle/pull` with `source` `<bundle>@<version>` and `from`, or
`ryeos pull <bundle>@<version> --from <name>`) resolves names through it;
`ryeos registry add` and `ryeos registry remove` sign and queue the two
operations with the node's operator key. Both take arguments only (`name`, `url` and
`node_fingerprint`; `name` alone for the removal), pin the `registries` fact,
and bear authority as `node.remote.pin` does: not local-signer-only, and open
to a remote signer only where the node's signed profile delegates them. A pin
grants nothing: the publisher pin and the node key still bind every pulled
byte. Removing a pin that is not there converges.

One exception keeps an inhibited node startable. When the earliest ready
request is daemon-only and a later ready request clears a gate `ryeos start`
refuses on (`clears_start_gate`, set for `node.allow-restart`), the start pass
applies the clear instead. The requests it passes were signed against the
same ledger head, so they are refused `stale_ledger_head`, and the refusal
names the clear that superseded them. Sign them again after the node has
started. The daemon's own startup never makes this exception: it applies the
earliest-issued request.

## Application rules

- Bounds first: a request is at most 64 KiB and the inbox holds at most 16
  requests. Reads do not follow links.
- Envelope checks in order: node fingerprint, signature, grant and its
  digest, exact scope, the authority-bearing rule, expiry, issue time.
- Each input is opened once and hashed from the open descriptor; the handler
  gets those bytes and never re-reads a path.
- After an authority-bearing operation applies, application stops and
  startup proceeds with the new state. Later requests wait for the next
  startup and are checked against the state that now exists.
- The authorization reset is applied alone in its startup. Its receipt lists
  every discarded grant digest and is written before the swap.
- **Refusal never crash-loops.** A refused request moves to `refused/` with a
  node-signed refusal receipt; `refused/` is bounded by count and bytes. A
  request whose handler fails three startups running is refused as stuck.
  Application is time-bounded (15 minutes) and stops at a request boundary.
  An error in application itself is logged and the ordinary startup checks
  run next.
- Every startup prints the node's precondition facts to standard error, so a
  hosted node in a crash loop publishes what a request must be signed
  against in its platform log.

## Delivery

Two channels feed one inbox under `.ryeos/state/offline-operations/inbox/`:

1. A running node takes `POST /offline-operations`, checks the envelope and
   the preconditions it can measure cheaply, and stores the request. It
   stops only when asked (`--stop`), as a plain operator stop with no restart
   inhibition. The supervisor or platform starts the next incarnation. A
   remote operator reaches this route through its origin node
   (`submit --remote`), which forwards under the operator's delegation; the
   route admits the operator as principal, so the delivering key is still the
   request's signer, and its reply names `delegated_via`.
2. A node that cannot start gets the request from the platform. The
   entrypoint copies `RYEOS_OFFLINE_OPERATION_REQUEST` and
   `RYEOS_OFFLINE_OPERATION_INPUTS` into the inbox as root, verifies nothing,
   and never blocks the start on a copy failure.

## The ledger

Receipts form a hash chain under `.ryeos/state/offline-operations/ledger/`. No
handler and no reset may write there. The ledger rotates by count with a
checkpoint that carries the chain tip forward. Routes and the CLI return
digests and receipts, never input bytes.

## What this retired

- `RYEOS_RESET_NODE_POLICY_GENERATION` and
  `RYEOS_EXECUTION_HISTORY_SCHEMA_CUT` now refuse the start when set; the
  signed `node.reset.policy-generation` and `node.reset.execution-history`
  replace them.
- First-boot re-seed refuses when the volume already holds a node identity
  or an init completion, so a deleted bundle directory cannot silently
  re-initialize a node under the platform's profile.
- `RYEOS_OPERATOR_HOLD` stays as break-glass for nodes whose operator has a
  shell. No procedure depends on it.
- Hosted health checks use `/_ryeos/health` (liveness) instead of
  `/_ryeos/ready`. No HTTP is served while application runs, because it runs
  before the listener binds.

## Not covered

Credential provisioning, bundle-set update and the stopped-node bundle
services are not offline operations. Credential inputs would need sealing to
the node's vault key so that no secret sits in the inbox or ledger.
