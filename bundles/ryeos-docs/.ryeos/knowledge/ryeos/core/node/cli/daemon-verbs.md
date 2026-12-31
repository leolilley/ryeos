<!-- ryeos:signed:2026-12-22T08:17:08Z:692cc457a997f4e7d4d62e398ea29cf4d3d66b4af239be0e41ab49975cc62e36:ed25519.j7vLlbPA/Qm1ylfcVTqxqugEvGOH34Pazb21uVY8lp9RzB+D0+eTnyTCyuCXdZjFc4N0IOnNKdgo3GvXI37aCA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
---
category: ryeos/core/node/cli
tags: [reference, cli, daemon, bundles, remote, aliases]
version: "1.0.0"
description: >
  CLI reference: core daemon-backed verbs, bundle management, workflow verbs, remote operations, aliases.
---

# Daemon-backed verbs

Part of the [CLI reference](../cli-reference.md).

## Core daemon-backed verbs

- `ryeos external-execution status` — list unsettled external allocations, open
  Q local starts, superseded snapshot binding generations open work still
  references, and held credential-profile locks, each with its owner,
  attention and fix. Local configured operator only; the doctor's
  `external_capacity` and `credential_profiles` rows read it.
- `ryeos execute <ref> [params...]` — execute an item by canonical ref.
- `ryeos content pin <ref> --id <declaration>` — atomically complete a signed
  external-content pin through the daemon-owned, local-operator authoring path.
- `ryeos external-content bindings <consumer-ref> <installed_bundle|pinned_project> [project-snapshot-hash]`
  — list a consumer's content bindings and whether each still authorizes it at
  that generation; read only, local operator.
- `ryeos external-content product publish <producer-ref> <product-name> [--activation <config-ref>] [--from-thread <thread-id>] [--push-to <remote>]`
  — produce, capture, admit and optionally push one product, as one client
  composite over the verified commands; see
  [Retained products](../../execution/retained-products.md).
- `ryeos admission submit <subject-hash> [--policy <id>] [--claim accepted]` —
  admit a local CAS root under the node's local admission policy (idempotent
  per subject and policy).
- `ryeos external-content push-product <remote> <witness-hash> <admission-hash> [maximum-bytes]`
  — push an admitted product; the bound defaults to the declaration's.
- `ryeos external-content rebind <prior-binding-hash> <project-snapshot-hash>` —
  renew a pinned-project content binding for a new snapshot or re-signed
  consumer; local operator, refused with a typed code when the consumer changed.
- `ryeos fetch <ref> [--with-content] [--verify]` — resolve/read an item. Alias: `f`.
- `ryeos sign <ref> [--source project|user]` — sign an item. Alias: `s`.
- `ryeos external-execution inventory <section>/<binding-id>` — list, read
  only, the sandboxes and snapshots the provider holds for one installed
  `external_execution` or `runtime_snapshot_production` binding's owner scope,
  through its adapter and vault credential. Each row is joined with the node's
  allocation, bootstrap-source, qualification-occurrence and snapshot journals
  of the same backend and classed `known_live`, `leaked` (the node's record
  ended, the provider still runs it), `unknown` (no node record: another node,
  a hand-made resource, or a quarantined allocation's lost answer) or `gone`
  (the node holds it open, the provider no longer runs it; only from a
  complete listing, and a record of another account of the same backend can
  show here). Nothing is deleted. The result is a node-signed CAS receipt;
  the reply carries its digest, the rows and the counts. Listing is bounded
  (256 rows); a cut listing is `complete: false`.
- `ryeos external-execution settle-unknown-allocation <placement> <reason> <inventory-receipt>`
  — release one quarantined allocation that never bound an occurrence, citing
  an inventory receipt by digest. Refused with `settle_inventory_refused`
  (409) unless the receipt is this node's signed, complete listing of the
  allocation's provider backend and account, taken after the allocation's
  last possible contact, with no `unknown` running sandbox created inside the
  allocation's contact window (two minutes of clock skew either side). The
  reason stays free text; the receipt digest is recorded with it. A receipt is
  an unreferenced CAS object, so `ryeos maintenance gc` may collect it; take a
  fresh inventory then.
- `ryeos verify <ref-or-.ryeos-path> [<ref-or-.ryeos-path>...]` — verify one or more items' signatures, trust, and path anchoring.

When the daemon refuses a buffered request with the typed
`process_creation_busy` 503 (see [HTTP API](../http-api.md)), the CLI prints
the wait and reissues the same request, freshly signed, after the daemon's
`retry_after_ms`, for up to 30 seconds. The daemon raises that refusal only
before it admits the request, so the retry repeats nothing. Every other
failure, and a streamed run, is reported at once.

## Bundle Management

- `ryeos bundle install <name> <path>` — install bundle offline. `--replace`
  updates an installed bundle; a replacement that strands an installed binding
  is refused unless each is named (see
  [Bundle replacements that strand a binding](maintenance.md#bundle-replacements-that-strand-a-binding)).
- `ryeos bundle list` — list installed bundles.
- `ryeos bundle remove <name>` — remove installed bundle offline.

## Workflow verbs

Workflow verbs come from the bundle that owns the work. Core contributes the
thread, event and command verbs, such as `thread list`, `thread get` and
`events replay`. The `scheduling` bundle contributes the scheduler verbs, such
as `scheduler register`, and the `knowledge` bundle contributes `compose`.

## Remote Operations

Remote verbs cover cross-node configure/status, push/pull, execute,
threads, token-based admission, remote authorization, staged bundle
install, and vault proxying.

- `ryeos remote pin <name> --descriptor <file>` — pin a remote from its
  signed v2 descriptor without contacting it, as a node-signed pin record; a
  descriptor without a URL pins an inbound-only remote (outbound commands
  refuse it with `remote_inbound_only`).
- `ryeos node offline-operation sign --operation node.authorize-client|node.remote.pin|node.bundle.replace ...`
  — wire a hosted node that delegates these operations: a remote grant, a
  remote pin (`--input descriptor=<file>`) or a bundle installed from an
  archive (`--input archive=<file.tar.gz>`). See "Wiring a hosted node
  without a shell" in [Remote Operations](../../remote/remote-operations.md).
- `ryeos node offline-operation facts|submit|list --remote <name>` — read a
  remote's facts, deliver a request signed with your own key (with its input
  files), or read what the remote queued and applied, through your own node
  under the delegation you stored for that remote. The delegation must lend
  `ryeos.execute.service.offline-operations/facts`, `/submit` and `/status`
  (`ryeos remote delegate --remote <name> --scopes ...`); an inbound-only
  remote is refused with `remote_inbound_only`.
- `ryeos node offline-operation sign --facts <file>` signs under the authority
  the facts name for the signing key (`signer`): the local operator signs
  without a grant, and a remote operator's request takes its grant digest and
  origin site from the facts. `facts --json` reports the signer for
  `--signing-key` (default the operator key), `facts --remote` for you as the
  delegated principal. Facts without a signer, read for another key, or for a
  key the node holds no usable grant for are refused with
  `offline_operation_facts_without_signer`,
  `offline_operation_facts_for_another_signer` and
  `offline_operation_signer_ungranted`.
See [Remote Command Reference](../../remote/remote-command-reference.md).

## Aliases Quick Reference

| Alias | Verb |
|---|---|
| `f` | `fetch` |
| `s` | `sign` |
