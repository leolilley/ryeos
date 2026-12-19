<!-- ryeos:signed:2026-12-18T16:24:58Z:79e0e1033443cfc079fce35cdd30383a1c0aed606f5117fce3ae0c48782441b5:ed25519.R6bKqjwF+OB4Tzln2WCnIjbkabgiBCsiwPJ3Z66eG2SxxX0T10VN4WiLB5lnRRSuoyhVo8CWebVUTD3erslPDQ==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
---
category: ryeos/core/kinds
tags: [kind, service, daemon, offline, availability]
version: "1.1.0"
description: Service kind reference.
---

# Kind: service

Invariant: `service` items are executable in-process daemon endpoints registered by endpoint name and gated by required capabilities.

- Directory: `services/`
- Formats: signed YAML
- Composer: identity
- Execution terminator: `in_process` registry `services`
- Metadata: `endpoint`, `class`, `issues_authority`, `required_caps`, `schema`, `description`, `availability`

## Class and authority

Every service declares two required fields. Neither has a default: an item that omits or misspells one is refused when it is admitted, with a typed code.

- `class`: `operator_only`, `owner_filtered` or `node_public`. Missing is refused as `service_class_missing`, any other value as `service_class_unknown`.
- `issues_authority`: `true` or `false`, whether the handler can write authority (authorized-key grants issued, extended or revoked, principal-pin and trust-record writes, node-policy apply, enrolment, endorsement). Missing is refused as `service_issues_authority_missing`, a non-boolean as `service_issues_authority_invalid`.

The fields confer nothing at runtime; each handler keeps its own checks. They are data for other code to read, and a repository guard checks that the handler agrees with both.

## Availability

Services declare an `availability` field that determines whether the CLI can
run them without a daemon:

- `offline` — runs in the CLI process. Used for source-tree authoring
  operations like `sign`, `verify`, `fetch`.
- Omitted or `daemon` — requires a running daemon. Default for runtime services.
- `both` — may run either way; CLI prefers offline when safe.

The descriptor is the source of truth for availability. The CLI reads
service descriptors from installed bundles on disk and dispatches
offline-capable commands in-process. The CLI's offline handler registry
is only an implementation lookup — it does not decide which commands may
run offline.

Services avoid subprocess overhead for daemon-internal operations such as thread queries, bundle management, object fetches, vault calls, and health/status checks.
