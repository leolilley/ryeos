<!-- ryeos:signed:2026-12-18T16:24:15Z:39f386199c7fcfe37aadd3bdfdb33c6903aabad96ac434fcd01f6b7afe2d7489:ed25519.FSmvl+agwa1q28deTfRRTB1N/DQui0GuYxsy7o2987aKSGzEK8AqVXfJvyFGRCz2eOEfAi9z3J2htiGxEA5/CA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
# Future: Tool Runtime Authority Model

## Status

Not a new runtime binary yet. The current implementation provides the first
safe resource-authority slice: direct tool executions may receive exact,
bundle-event, runtime-vault, item-authoring, and project-snapshot capabilities
derived from a signed bundle manifest. The callback protocol also exposes a
baseline thread-local method surface, described separately below.

This document records the full target model so future work does not accidentally turn tool metadata into a self-grant surface.

## Problem

Directive and graph executions already have a callback authority path:

```text
directive/graph item
  -> compose permissions
  -> policy_facts.effective_caps
  -> callback token effective_caps
  -> daemon-enforced runtime callbacks
```

Direct tool execution now uses the signed `tool_callback` protocol. That
descriptor explicitly requests the daemon socket, callback token, thread-auth,
thread, and project bindings; callback-free protocols mint and expose none of
them. The callback token still carries only daemon-derived `effective_caps`; an
empty set is deny-all for capability-gated resource operations.

The remaining design question is broader tool callback authority: what daemon
APIs beyond the current signed-manifest slices may a directly executed tool
call, and who decides?

## Non-goals

- Do not let tool YAML declare arbitrary callback authority.
- Do not reuse `required_caps` as callback authority.
- Do not let runtime API callers provide or spoof `bundle_id`.
- Do not grant wildcards for bundle events.
- Do not introduce cross-bundle bundle-event access in the default direct-tool path.
- Do not use unsigned `manifest.source.yaml` as runtime authority.

## Current branch implementation

Direct tool manifest-backed runtime authority is intentionally narrow:

1. The daemon resolves and verifies the direct tool item.
2. The executor derives `effective_bundle_id` from the verified canonical tool ref.
3. The executor locates the resolved tool's containing `.ryeos` directory.
4. The executor reads signed generated `.ryeos/manifest.yaml` only.
5. If the signed manifest declares runtime authority, `manifest.name` must match the derived `effective_bundle_id`.
6. The executor mints only exact caps requested by the item and declared by the manifest, including:
   - `ryeos.append.bundle-events.<bundle>/<event_kind>`
   - `ryeos.scan.bundle-events.<bundle>/<event_kind>`
   - `ryeos.<operation>.project-snapshots.live`
7. The daemon runtime API still derives bundle identity from the callback token and enforces those exact caps.

Missing or empty manifest declarations produce no resource caps. That is deny-
by-default for capability-gated bundle, vault, authoring, and snapshot
operations, not backward-compatibility authority.

## Baseline thread-local callback surface

`tool_callback` selects callback transport and two server-side proofs. Some
UDS methods are exact-thread or chain-local lifecycle operations rather than
resource-capability operations: for example marking/finalizing the tool's own
thread, appending its thread events, polling its own input, publishing an
artifact, and bounded chain reads. A valid callback token (plus thread-auth
where that method's access class requires it) can reach that baseline even when
`effective_caps` is empty.

That preserves the current local execution model, but it is not a complete
least-privilege method-surface model for hostile tenants. Hosted tool execution
should eventually narrow allowed callback methods per protocol/token or place
every such operation behind explicit capabilities in addition to the outer
cgroup and VM/microVM/worker boundary.

## Manifest shape

Bundle manifests may declare bundle-event authority like this:

```yaml
runtime_authority:
  bundle_events:
    - event_kind: email_event
      operations: [append, scan]
    - event_kind: suppression_event
      operations: [append, scan]
  project_snapshots: [status, log, show, create]
```

The manifest declares only bounded resource identities and typed operations.
It does not declare the bundle namespace for bundle-scoped caps. That namespace
comes from the verified executing tool ref and must match `manifest.name` when
declarations are non-empty.

Project snapshots require two independent proofs. The caller-derived project
proof is the sealed `ExecutionProjectAuthority`, created only after admission
authorized the required live-project access and retained through recovery. The
runtime proof is the executing item's corresponding signed-manifest snapshot
operation. A tool's `required_caps` gates launch and never becomes callback
authority or a thread-auth transport scope.

## Why not tool `permissions`?

For directives and graphs, permissions compose through an execution item that controls downstream callbacks. Tools are the executable code itself. A generic tool `permissions:` block would let the code being executed request arbitrary daemon authority:

```yaml
permissions:
  - ryeos.*
```

Unless paired with a separate delegation/narrowing model, that is self-grant. The branch deliberately avoids it.

## Why not `required_caps`?

`required_caps` gates whether a caller may launch a tool. It is a launch authorization requirement, not authority granted to the running subprocess.

Using `required_caps` as callback caps would confuse two directions of permission flow:

```text
caller -> may launch tool     required_caps
tool   -> may call daemon     callback effective_caps
```

Those must stay separate.

## Future full model

The eventual `ToolAuthority` model should separate three concerns:

```text
execution mechanism       = subprocess / native runtime / streaming runtime
authority derivation      = signed manifest + install policy + caller delegation
callback enforcement      = daemon callback token effective_caps
```

A future managed tool runtime may standardize launch behavior, isolationing, streaming, cancellation, and resumability, but it should not itself be the source of authority. Authority should remain a daemon-side derivation from signed metadata and explicit delegation.

Any future per-tool isolation profile must only narrow the immutable node-owned
policy. It cannot enable a disabled node boundary, add mounts/network access,
or override node limits.

Profiles should express typed isolation requirements, not backend names or
backend-specific flags. Backend selection remains deterministic node-owned data
and follows `ryeos/core/node/execution-isolation`.

Per-tool profiles are not a substitute for hosted workload isolation. The
current inner boundary deliberately does not provide CPU/memory/process cgroup
quotas, cross-principal PID/signal isolation, or immutable closure capture for
all transitive imports and assets. Hostile workloads still require a cgroup and
a VM, microVM, or dedicated outer worker together with principal-scoped data,
secrets, network, accounting, and cleanup. The existing shared launch boundary
is what lets those future layers be added once, beneath every tool/runtime path.

## Future triggers

Revisit a full managed tool-runtime authority design when direct tools need any of:

- generic callback APIs beyond the current manifest authority blocks;
- cross-bundle bundle-event or vault access;
- caller-delegated caps narrower than the caller but broader than self-bundle authority;
- user-visible approval grants;
- per-tool isolation profiles tied to authority;
- nested tool execution authority;
- long-lived or resumable tool sessions;
- install-time namespace ownership and revocation.

## Future guardrails

- Tool callback authority is always minted by the daemon, never accepted from runtime input.
- Runtime APIs should continue to reject caller `bundle_id` unless an explicit cross-bundle delegation model exists.
- Signed manifest declarations should be exact and enumerable, not wildcard based.
- Bundle namespace binding must be explicit and auditable.
- Direct/local dev mode may offer test helpers, but production callback authority should come from signed generated manifests.
