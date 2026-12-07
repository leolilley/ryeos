<!-- ryeos:signed:2026-12-07T21:37:36Z:c38f4d76ee0d8c0b0529b857e77674fb814a501cfdfa98c7a03107022449e0a2:IG8r6Hb0armoqxnd07pUnKt4JQRj+tErX7DaGYePEUHMsnGyneZLXNAWyBSQkTCc9A1GKSsAq+n30yjINRvmBg==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
---
category: ryeos/standard
tags: [remote, worker, placement, grants, delegation, runbook]
version: "1.1.0"
description: >
  How `ryeos remote worker run` starts one source-owned workflow on a remote
  node, with its siblings `status`, `resume` and `pull-result`: what each node
  holds, the preconditions, the order of steps, and exactly which parts have
  run in CI and which have not been exercised end to end.
---

# `ryeos remote worker run` and its siblings

`ryeos remote worker run` starts one source-owned workflow on a remote node.
The delegating node (the source) keeps the record of the run; the target node
runs the worker under its own activation. The source holds no worker
credential.

## What is proven

Proven in CI: the start is accepted by the target under a narrow delegated
grant (test `remote_worker_start_is_accepted_under_the_narrow_scope_list`).
Nothing else on this page has been run end to end. Resume to completion,
verification of the target's testimony, restart safety and `pull-result` are
described from the code and marked "not yet exercised end to end" below.

## Preconditions

- The target project path (the remote project path in the `full_project`
  binding) must already exist on the target as a canonical directory. The
  operator creates it there, the same contract as `remote execute` and
  `remote run`. If it is missing, the target refuses with a `400
  method_invalid_arg` whose text names the path and the cure: create the
  directory on the target, or bind a different remote project path
  (`ryeos remote bind-project ... --remote-project <path>`).
- The target project needs `.ryeos/manifest.yaml` with a project name. Without
  it the candidate result fails with "declares no project name".
- For the current start, the delegator must be an operator signer on the
  target, or the project path must be a registered checkout of the owner.
  Delegation to a non-operator key is not claimed.
- The start asks the target for a project overlay that does not expose the
  target's operator vault, so the delegated principal needs no
  `ryeos.use.vault.operator` grant. The worker takes its credential from the
  target's own credential profile.
- Throwaway nodes only for a proof, each with its own fresh app root. Provide
  the model credential to the target by variable name through its own `.env`;
  never type, paste or print a value.

## What each node holds

Target: a `remote_node` admission for the source node's key (claimed with a
one-time token), a `remote_principal` grant for the source operator's public
key bound to the source site with the narrow scope list below, the worker's
executable and runtime activated under the target's own policy, and the model
credential by name in its own environment.

Source: a remote record for the target (name, url, site id, principal id,
pinned signing key); a `full_project` binding from the local project to the
target project path (any other binding scope is refused); a retained
delegation for that remote, signed by the operator; the workflow Config in the
project and its declared project name.

## Steps

On the target:

1. Mint the one-time token:
   `ryeos admission-token --class remote_node --scopes ryeos.attest.request.forwarded-operator --origin-site-id site:<source> --ttl-secs 600`
   (see `ryeos admission-token --help` for the installed build's flags).
2. Stop the target daemon and write the grant for the source operator's raw
   ed25519 public key:
   `ryeos authorize-client --public-key <raw-ed25519-base64> --origin-site-id site:<source> --scopes <narrow list> --label <purpose>`
3. Create the project directory the binding will name, then start the daemon.

On the source:

4. `ryeos remote configure`, then `ryeos remote bind-project` with the
   `full_project` scope.
5. `ryeos remote admit --remote <name> --token <token> --scopes ryeos.attest.request.forwarded-operator`
6. `ryeos remote delegate --remote <name> --scopes <the same narrow list>`.
   The target caps a delegated call to the intersection of its grant and the
   delegation.
7. Start: `ryeos remote worker run <remote> <workflow_ref> <credential_profile_id> --input '<json>'`.
   The input object holds `task` (an object, at most 64 KiB), optionally
   `source_snapshot_hash`, and `target_product_selections`. The accepted result
   carries `source_work_id` and `allowed_next_action: resume`.

Steps 1 to 7 up to acceptance are the part exercised in CI.

## The sibling verbs

- `ryeos remote worker status <source_work_id>` reads the source's own
  orchestration state and its allowed next action. It never contacts the
  target and never advances recovery.
- `ryeos remote worker resume <source_work_id>` explicitly drives launch
  recovery or one exact target-completion observation, using only
  `source_work_id`. Not yet exercised end to end.
- `ryeos remote worker pull-result [<remote>] <chain_root_id>` pulls one
  terminal candidate from the remote and applies it to the exact clean-base
  project. Not yet exercised end to end.

`start`, `status` and `resume` need the
`ryeos.execute.service.remote/admin` capability on the source operator.

If a workflow operation was started by an earlier build and is not finished,
its retained launch contact was computed over the old policy; resuming it
refuses with the typed, non-retryable code
`remote_worker_retained_contact_differs` (HTTP 409). Start a new run instead.

## Scopes

On the target, the grant must cover each service the start flow calls: first
`service:node/status`, then the project snapshot push (`objects/has`,
`objects/put`, `system/push-head`), then the workflow launch and follow
(`launch/status`, thread reads). The list the CI test uses is the narrow list
that was accepted; whether it suffices to finish a run has not been shown.
For the Codex worker, the codex bundle README holds the written hosted list.
For another worker, add scopes only as a refusal names them, one at a time.

## Refusals

- No delegation on the source: refused locally before the target is
  contacted, code `remote_delegation_missing`.
- No grant or no `remote_node` admission on the target: the target refuses
  the first call (`service:node/status`); the source wraps it as "inspect
  target runtime readiness", so the typed code is in the target's response
  body. Not yet exercised end to end.
- A grant missing a scope: the target's response names the scope. Not yet
  exercised end to end.
- Target project path absent or not a directory: see Preconditions.

## What this page does not claim

Operation by a delegator who is not the target's operator; a hosted platform
form; that the scope list is the narrowest possible; read-back after a restart
of either node.
