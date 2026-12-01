<!-- ryeos:signed:2026-12-01T08:42:31Z:a42a13242f5c6225bada00cacc8fad93ab63ab2cc2e41656ede884079540d1cd:ohYe67tvyJbd8qIg7IIs0LbLvlIE6EOUguSU2bO705aAmk71qL5jzTrlMBv+1sNfIapo5W31L1qfN81M8H0PDA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
# RyeOS Codex

First-class signed integration for hosting the pinned Codex App Server on a
RyeOS node. Codex-specific structured-session semantics live in signed bundle
data; the generic `ryeos-structured-session-bridge` is core-owned and shared
with every structured-session workload, while durable process, session,
workspace, authorization, and publication authority remain in generic RyeOS
substrate.

This bundle does not provide RyeOS local inference and does not place ChatGPT
credentials in NodeVault or bundle content.

Installed knowledge separates the generic substrate from this integration:
`knowledge:ryeos/core/execution/worker-hosted-execution` defines worker-hosted
execution, while `knowledge:codex/hosted-activation` defines the Codex
activation and release-acceptance runbook shipped by this bundle.

## Runtime contract

The integration admits OpenAI Codex `0.147.0` as external large content and
runs its App Server behind the signed `ryeos-structured-session-bridge` using
the admission-compiled profile embedded in `worker:codex/hosted`. This is the common closed
structured-session boundary, not a Codex kind or a Codex branch in the engine.
Authentication is Codex's supported ChatGPT device-code flow. Codex durably manages `auth.json`
inside one daemon-owned, mode-0700 opaque profile `CODEX_HOME`; RyeOS never
parses or copies the token document. The common bridge applies an owner-only
creation mask and reasserts owner-only access on the exact pinned home root at
worker IPC boundaries; stopped homes receive the complete bounded
descriptor-relative validation before attachment. The exact mode-0700 pinned
root is the privacy boundary; descendant mode bits remain opaque workload
state. This is generic private-home enforcement, not knowledge of Codex
filenames. For `worker:codex/hosted`, the pinned `ryeos-workspace-only`
permission profile denies the filesystem root, reopens only Codex's minimal
runtime paths, and keeps the private CoW project writable while command
networking stays disabled. Security-critical settings are repeated as immutable
signed process arguments and are the sole configuration authority, including
the built-in OpenAI provider and an empty MCP-server map. RyeOS atomically
resets the mode-0400 compatibility config before every worker generation; the
workload may rewrite that seed, but it is neither retained policy nor a
same-UID integrity boundary. When a generic RyeOS isolation backend is enabled
it also overlays that file read-only, but Codex activation does not require
RyeOS's node isolation backend. OpenAI's pinned standalone package does require its own packaged
`codex-resources/bwrap` companion for restricted Linux command execution. The
activation imports that exact workload-owned file beside Codex; it does not
select RyeOS's isolation backend, install or discover a host `bwrap`, or
provide BusyBox.
There is no custom credential bridge, token injection, local-LLM route, worker
pool, or cross-session process reuse.

`worker:codex/hosted-authoring` and
`worker:codex/trusted-hosted-authoring` share one exact authoring profile with
ordinary Codex shell/edit tools and `approval_policy=never` (a signed approval
setting: the worker never pauses for an approval).
The former requires a qualified local process scope. The latter can run only
when signed node policy explicitly enables trusted process-group sessions. It
is intended for a single-tenant disposable placement and makes no filesystem,
kernel, credential-secrecy, or hostile-descendant containment claim. The
operator must keep project signing, publication, submission, Kaggle, and
deployment-control credentials out of that placement; candidate acceptance
remains an independent RyeOS operation.

Credential enrollment follows the same explicit split. The existing
`worker_execution:codex/login` selects the hard-contained
`worker:codex/hosted`. A node that deliberately enables trusted process-group
sessions instead uses `worker_execution:codex/trusted-login`, backed by the
minimal `worker:codex/trusted-hosted` profile. RyeOS never falls back between
these items: distinct signed refs, grants, protocols, activation bindings and
launch identities keep the weaker containment choice explicit.

The exact Codex executable, same-version code-mode host, packaged command-
sandbox companion, and the package's `zsh` and `rg` runtime resources are
selected from OpenAI's pinned standalone package by two signed acquisition
recipes. `config:codex/activation` supplies the hard worker's five file
realizations; `config:codex/trusted-activation` supplies the same verified
bytes under the trusted worker's distinct consumer binding.
`config:codex/environment-activation`
supplies the default environment's self-contained `bin/{zsh,rg}` developer-
tool tree from the same verified archive. The generic `external-content
activate` service downloads or reuses the exact archive, verifies its archive
and member digests under node policy, imports through the existing manifest
authority, publishes ordinary consumer bindings, and records one compact
node-signed completion receipt per consumer. There is no public assembly
directory, installed assembler, manually authored manifest, or second
realization authority.

Persistent subprocesses and managed acquisition are deliberately disabled
when their node-owned policies are absent. Before starting the daemon, apply
an external-content policy with no named roots and an explicit managed
activation host/resource ceiling, plus the exact persistent-session limits.
Then, while the configured operator is still local to that node, run
`ryeos external-content activate config:codex/activation online` for the hard
worker or `ryeos external-content activate config:codex/trusted-activation
online` for trusted enrollment, plus `ryeos external-content activate
config:codex/environment-activation online`. The
complete typed YAML and ceremony live in `knowledge:codex/hosted-activation`.
A bundle never silently enables network acquisition, storage, or node-wide
worker capacity.

## Operator flow

This workflow is intended for a dedicated hosted endpoint. Complete Codex
managed activation and node policy setup with the hosted node's own local
operator. Keep that target-local signing key on the target. The source
operator's private key remains only at the source; the target receives its
public key later in a node-signed `remote_principal` grant. Separately admit the
source node key on the hosted target as `remote_node` with only the generic
forwarding-attestation scope:

```sh
FORWARDING_SCOPE='ryeos.attest.request.forwarded-operator'
# Hosted target, while its daemon is still locally maintainable:
ryeos admission-token --class remote_node --membership-class '<class id>' \
  --label 'hosted operator forwarding node' \
  --scopes "$FORWARDING_SCOPE" --ttl-secs 600
# Source node, using the one-time token printed above:
ryeos remote admit --remote hosted --token '<one-time-token>' \
  --label 'hosted operator forwarding node' --scopes "$FORWARDING_SCOPE"
```

Then stop the hosted daemon and install the source operator's public key in a
target-node-signed `remote_principal` grant. A fresh hosted node has no incumbent
grant for that fingerprint and needs no semantic conversion. If an exact
incumbent grant for that source key is being reclassified or rebound, use
`--allow-semantic-conversion` explicitly and never merge scopes across the
transition:

```sh
HOSTED_SCOPES='ryeos.runtime.dedicated_session.start,ryeos.runtime.dedicated_session.command,ryeos.runtime.dedicated_session.terminate,ryeos.execute.config.codex/environments/default,ryeos.execute.worker_execution.codex/login,ryeos.execute.worker_execution.codex/session,ryeos.execute.worker_execution.codex/bounded-turn,ryeos.execute.worker_execution.codex/bounded-turn-recovery,ryeos.execute.service.node/status,ryeos.execute.service.events/chain_replay,ryeos.execute.service.launch/status,ryeos.execute.service.launch/cancel,ryeos.execute.service.objects/has,ryeos.execute.service.objects/put,ryeos.execute.service.system/push-head,ryeos.execute.service.threads/tail,ryeos.execute.service.credential-profiles/create,ryeos.execute.service.credential-profiles/get,ryeos.execute.service.credential-profiles/list,ryeos.execute.service.credential-profiles/revoke,ryeos.execute.service.credential-profiles/confirm,ryeos.execute.service.credential-profiles/abandon-login,ryeos.execute.service.credential-profiles/delete,ryeos.execute.service.worker-executions/status,ryeos.execute.service.worker-executions/command,ryeos.execute.service.worker-executions/command-observation,ryeos.execute.service.worker-executions/approvals,ryeos.execute.service.worker-executions/resolve-approval,ryeos.execute.service.worker-executions/terminate,ryeos.execute.service.worker-executions/checkpoint,ryeos.execute.service.worker-executions/resume,ryeos.execute.service.worker-executions/handoff-preflight,ryeos.execute.service.worker-executions/handoff,ryeos.execute.service.worker-executions/start-candidate-evaluation,ryeos.execute.service.worker-executions/qualify-candidate,ryeos.execute.service.worker-executions/start-candidate-integration,ryeos.execute.service.worker-executions/publish,ryeos.execute.service.worker-executions/validate-candidate-closure-and-base,ryeos.execute.service.worker-executions/discard,ryeos.write.project.live'
RYEOS_APP_ROOT=/path/to/hosted-app-root ryeos authorize-client \
  --public-key "<configured_operator_raw_ed25519_base64>" \
  --label "hosted operator forwarded from source" \
  --origin-site-id "site:<source>" \
  --scopes "$HOSTED_SCOPES"
```

That default grant authorizes only hard-contained enrollment. For a target
that deliberately uses trusted process-group enrollment, replace the exact
`ryeos.execute.worker_execution.codex/login` member with
`ryeos.execute.worker_execution.codex/trusted-login`; do not grant both.

`worker_execution:codex/bounded-turn-recovery` is the explicit recovery-
qualification variant. After the exact turn completion fence it waits for the
same placement and admitted capsule to attach at a strictly newer worker boot
epoch before candidate termination. Ordinary remote work continues to use
`worker_execution:codex/bounded-turn` and never requires a daemon restart.

Use the exact `site_id` from the source node's identity. The operator grant is
an allowed-source constraint, not source proof by itself. Each forwarded
request is signed first by the configured operator and then co-signed over the
exact request authorization by the separately admitted source-node key. The
target accepts `remote_principal` only when both grants, the co-signature, the
site, and the caller-signed required-origin assertion agree. A key holder
calling the hosted daemon directly has no source-node proof and is rejected.

Those are owner-facing Codex/session scopes. Portable placement does not add
its internal services to the operator grant. Instead, each placement peer's
node key receives the provider-neutral exact node ceiling documented in
`knowledge:ryeos/core/execution/worker-hosted-execution`: bounded closure read,
worker-placement preflight/prepare/adopt/abort, and follow-terminal delivery.
The source and target daemons use those node-authenticated contracts only
after the owner has authorized `handoff`; the peer node never becomes the
session owner. This separation permits handoff back to a node whose operator
key remains an ordinary local client.

The hosted node's own local operator and the forwarded source operator are
different principals with different authorized-key files. Local-only
external-content maintenance therefore uses the target-local operator without
reclassifying the forwarded source grant: finish or terminate hosted sessions,
then run only the exact maintenance scopes through the target's local CLI.
When narrowing that target-local bootstrap grant from `*`, replace its scope
set explicitly through the same verified node-signed grant writer:

```sh
MAINTENANCE_SCOPES='ryeos.execute.service.external-content/activate,ryeos.execute.service.external-content/release,ryeos.execute.service.external-content/scrub'
RYEOS_APP_ROOT=/path/to/hosted-app-root ryeos authorize-client \
  --public-key "<target_local_operator_raw_ed25519_base64>" \
  --label "hosted target local maintenance" \
  --scopes "$MAINTENANCE_SCOPES"
```

Same-class grant creation and scope replacement use descriptor-pinned
compare-and-swap publication and daemon hot reload. A real class or origin
transition additionally requires `--allow-semantic-conversion`, mechanically
acquires stopped-node authority, and refuses while the daemon owns it. Perform
maintenance through the target-local operator; the independently stored source
`remote_principal` grant is unchanged throughout. Never merge scopes across a
class or origin transition.

The bundle registers daemon-local terminal aliases, but an activated hosted
target deliberately rejects direct operator-key HTTP requests because they
lack the source-node co-signature. Drive it from the source RyeOS node through
the provider-neutral `service:remote/run` seam. For example, create the empty
credential profile with a projectless, wait-mode service execution:

There are three independent authorities in these examples. The leading
`--no-project` selects the source invocation context, the nested
`execution_policy` selects the destination execution context, and
`outbound_principal` selects the identity forwarded by the source node: the
caller under its own signed delegation (`delegated`, the default for any caller
that is not the node itself) or the source node (`node`). None is inferred from
either of the others. Sign the delegation first with `ryeos remote delegate
--remote hosted --scopes <exact scopes>`.

```sh
ryeos --no-project execute service:remote/run --input - <<'JSON'
{
  "remote": "hosted",
  "item_ref": "service:credential-profiles/create",
  "ref_bindings": {},
  "outbound_principal": "delegated",
  "parameters": {"profile_id": "personal", "activation": {"kind": "ceremony"}},
  "execution_policy": {
    "schema_version": 2,
    "ownership": "daemon_owned",
    "recovery": "restart_recoverable",
    "response": "wait",
    "target": {"kind": "here"},
    "environment": {"kind": "none"},
    "project": {"kind": "projectless"}
  }
}
JSON
```

Open the projectless login worker through the same seam, this time retaining a
launch coordinate and using `accepted` response semantics. The example selects
the hard-contained item. On an explicitly trusted process-group node, select
`worker_execution:codex/trusted-login` before launch instead; never retry a
failed hard launch by changing the item behind the same coordinate:

```sh
LOGIN_LAUNCH_ID="L-$(uuidgen | tr -d '-')"
ryeos --no-project execute service:remote/run --input - <<JSON
{
  "remote": "hosted",
  "item_ref": "worker_execution:codex/login",
  "ref_bindings": {},
  "outbound_principal": "delegated",
  "parameters": {"credential_profile_id": "personal"},
  "launch_id": "$LOGIN_LAUNCH_ID",
  "execution_policy": {
    "schema_version": 2,
    "ownership": "daemon_owned",
    "recovery": "restart_recoverable",
    "response": "accepted",
    "target": {"kind": "here"},
    "environment": {"kind": "none"},
    "project": {"kind": "projectless"}
  }
}
JSON
```

Retain the returned remote `thread_id` as `LOGIN_SESSION`. Send the first
structured command with a projectless wait-mode `service:remote/run` envelope
like the first example, changing only `item_ref` and `parameters`:

```json
{
  "item_ref": "service:worker-executions/command",
  "parameters": {
    "chain_root_id": "LOGIN_SESSION",
    "idempotency_key": "login-1",
    "route_id": "credential.login.start",
    "payload": {}
  }
}
```

The device URL/code in the result is ephemeral: display it and do not journal
it. After the browser ceremony, use the same command service with route
`credential.account.read`; terminate the login execution through
`service:worker-executions/terminate`; read and confirm the profile through
`service:credential-profiles/get` and `service:credential-profiles/confirm`.
On a node the CLI addresses directly, `ryeos codex login device <profile-id>`
runs these steps as one command. Confirmation refusals are typed HTTP 409
codes (`credential_confirm_lock_held`, `credential_confirm_expired`,
`credential_confirm_wrong_state`). An expired, unfinished login is cleared
explicitly through `service:credential-profiles/abandon-login` (CLI:
`ryeos credential-profile abandon-login <profile-id> <login-epoch>`).
The exact parameter schemas are the signed service items. App Server
notifications are pushed into the root RyeOS thread chain before worker
acknowledgement; reattach/replay uses the ordinary thread/event surfaces, not
a second Codex journal.

When the client and hosted node have different absolute project paths, first
configure a standard full-project remote binding and create the remote HEAD
under the configured operator. Then launch through the provider-neutral
`service:remote/run` seam so the destination path comes from that binding
rather than from the client path:

```sh
# The destination path must already be a valid, canonicalizable project root
# on the hosted node. The binding keeps host-local paths out of execution
# authority and selects full-project snapshot transport.
ryeos remote bind-project hosted \
  --project /local/project \
  --remote-project /hosted/project \
  --sync-scope full_project

# This push signs the destination HEAD as the calling principal under its
# delegation. Pass --outbound-principal node for node-owned push semantics.
ryeos remote push hosted \
  --project /local/project \
  --outbound-principal delegated

REMOTE_LAUNCH_ID="L-$(uuidgen | tr -d '-')"
ryeos remote run hosted worker_execution:codex/session \
  --project /local/project \
  --outbound-principal delegated \
  --parameters '{"credential_profile_id":"personal"}' \
  --ref-bindings '{"environment":"config:codex/environments/default"}' \
  --launch-id "$REMOTE_LAUNCH_ID" \
  --execution-policy '{
    "schema_version": 2,
    "ownership": "daemon_owned",
    "recovery": "restart_recoverable",
    "response": "accepted",
    "target": {"kind": "here"},
    "environment": {
      "kind": "project_overlay",
      "include_operator_vault": false,
      "name_policy": {"kind": "declared_required"}
    },
    "project": {
      "kind": "pinned",
      "source": {"kind": "current_head"},
      "realization": {
        "kind": "cow",
        "terminal_publication": {"kind": "retain_current_head"}
      },
      "child_policy": {"kind": "inherit"}
    }
  }'
```

The signed Codex environment declares only its exact non-secret developer-tool
tree. Authentication comes from the selected credential profile's private
home, so this launch must keep `include_operator_vault: false`; the worker has
no operator-vault dependency or access.

If a later handoff preflight reports that the peer's owner project HEAD is not
the placement base, stop before handoff and explicitly converge the two valid
project histories. Supply both observed hashes and choose which generation's
tree/policy wins; RyeOS publishes a two-parent generation remote-first and
then locally under a durable recovery job:

```sh
ryeos remote reconcile-project-head hosted \
  --project /local/project \
  --expected-local-head '<local-head>' \
  --expected-remote-head '<hosted-head>' \
  --winner remote
```

This is ordinary provider-neutral project synchronization. It neither adds a
handoff override nor broadens the hosted operator grant: the target-side calls
reuse its existing object upload/HEAD scopes, and the peer node's bounded
closure-read authority supplies the exact remote generation.

The source operator key exists only at the source endpoint. The hosted target
retains only its public key in the origin-bound grant above. Operator-owned
push and launch deliberately preserve that source principal; ordinary node-key
remote authorization cannot create or control the workflow. Classifying the
source key as a plain `local_client` at the target is incorrect because it
erases forwarding origin and is rejected by this activation contract.

Placement preflight captures the exact target-signed `remote_principal` grant
as `AdmittedOperatorAuthority`: principal class, source origin, signed grant
digest, and sorted scopes. The target proves it covers the retained effective
and parent-delegation capability ceilings, seals it into the target capsule and
placement, and rechecks it before placement publication and private-state
installation or recovery. A revoked or rewritten grant fences progress. If
the source writer cut is already committed, recovery requires restoration of
the exact signed grant bytes; merely re-authoring the same visible scopes
creates a different authority. This restoration rule governs runnable
recovery and every path that can open the worker or credential-private state.
An exact target-signed terminal settlement is immutable historical testimony:
its source-node-authenticated replay is independent of later grant changes and
cannot launch a worker or reopen credential-private authority.

The coordinate is printed before remote contact; retain it until the accepted
response echoes the same value. The returned `result.thread_id` is the remote
RyeOS root/session ID. Drive its projectless status, command, approval,
termination, validation, publication, and discard services through
projectless wait-mode `service:remote/run` calls from the source node, always
selecting `outbound_principal: delegated`. This generic service path
is also the backend contract for a future RyeOS UI, but neither the current UI
browser-session principal nor this bundle supplies that configured-operator
forwarding workflow. Direct target requests are intentionally rejected because
operator-key possession alone does not prove source-node transit. No shared
filesystem pathname is required after admission.

Approval decisions require the exact pending request digest. The minimal
hosted profile retains immutable `on-request`. RyeOS may display a bounded
request and send decline; it may send accept for a command-execution or
file-change request only when the request carries no permission delta and every
reviewable field, and the node's approval ceiling allows that class for the
run's recorded host class with isolation `enforce`. A file-change accept must
also name the digest of the newest patch delivered for its item. Permission
requests stay deny-only. Authoring profiles instead use immutable `never`, so a
bounded turn under that profile cannot pause for or obtain an approval. Termination is
explicit and publication is a separate terminal CAS.
Use the same projectless remote service envelope with the signed generic
services `worker-executions/resolve-approval`, `terminate`,
`validate-candidate-closure-and-base`, `publish`, or `discard`; their exact
parameters and digest fences are declared by their signed service items.

`terminate` accepts exactly `completed` or `cancelled`. A completed project
session freezes its candidate and can then be checkpointed; cancellation is a
direct terminal disposition and cannot be checkpointed. `resume` consumes the
exact frozen `manifest_ref` and creates a fresh placement under the stable
chain root. For cross-site handoff, wait for the completed placement to become
`frozen`, publish its checkpoint, then run `handoff-preflight` and finally
`handoff` with that checkpoint manifest. Preflight is bound to the immutable
post-checkpoint source head; running it while the placement is live cannot
produce a usable handoff authorization.

Target preparation also uses its credential-generation reservation to fence
the exact configured-operator project HEAD through the source writer cut.
Ordinary HEAD publication and compact GC are refused while this fence is
active. Pre-cut abort releases both credential and project authorities;
successful or recovered adoption releases the project fence only after the
authoritative target branch exists.

The remote operator grant must carry only the exact execution and service
scopes for the Codex worker-execution item, its declared environment config,
credential-profile endpoints, worker-execution endpoints, chain-event replay
and tail attach, object upload, project HEAD publication, and live project
publication.
External-content services are local-only and must not be present. The separate
source-node `remote_node` grant needs only
`ryeos.attest.request.forwarded-operator`. The hosted admission policy rejects
wildcard grants; the feature does not broaden a client's authority.

Profile homes are plaintext node-private state visible to the node operator.
They are capped at 2 GiB and survive sessions until explicit revoke/delete.
Sessions have a seven-day hard lifetime and one active worker per profile.
Pushed batches, individual facts, bridge queues, and command/result ledgers are
bounded. A session accepts at most 1,048,576 worker events across all worker
epochs; SQLite keeps only one cumulative settled predecessor frontier and any
ambiguous outbox body. Complete retained observations use the ordinary root
thread-chain retention contract rather than a second Codex journal. RyeOS
records live OpenAI inference using Codex-managed ChatGPT
authentication; reported plan type is an observation, not proof of a
subscription tier.

The Codex worker profiles do not author a `spend_usd` limit. Their runtime has
no provider financial authority, and Codex does not expose authoritative
ChatGPT-subscription charges to this contract, so a numeric allowance here
would not be enforceable spend. A root can instead bound the exact
resources RyeOS can prove before contact: whole-tree duration, logical worker
executions, and bounded hosted-turn contacts.
