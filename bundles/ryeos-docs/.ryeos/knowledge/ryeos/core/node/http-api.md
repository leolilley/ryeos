<!-- ryeos:signed:2026-12-31T23:32:03Z:8219beb7b2d7035f1313a027592c376101a3af462951fcb62b4af8c2d8bc51e4:ed25519.jerg97HsWKcO1+cyyff9PTWhROJqtNcdKEtjCTqpdeqR/pBQSp87q+4BtYySbr4E6DJ6ody9Sa6SrlLt9uMtAw==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
---
category: ryeos/core
tags: [reference, api, http, routes, remote]
version: "1.1.0"
description: >
  The daemon HTTP API — routes, authentication, service mapping, and
  remote-operation surfaces.
---

# HTTP API Reference

The daemon exposes an HTTP API for CLI, MCP, and remote daemon access.
Most endpoints require `ryeos_signed` authentication: Ed25519-signed
requests from a key present in the target node's authorized-key store.

Unauthenticated discovery endpoints:

- `GET /health`
- `GET /public-key`
- `GET /ingest-ignore`
- `POST /admission/claim` (token-gated bootstrap; see below)

All other routes require signed auth and then enforce the capabilities
listed by the target service descriptor.

## Route authentication modes

A route declares exactly one `auth` mode:

- **`ryeos_signed`**: the request is signed by a key in the authorized-key
  store. The route's service then enforces its required capabilities against
  that key's grant.
- **`browser_session`**: the request carries the `ryeos_session` cookie of a
  live browser session. The session holds only the authority its mint granted
  (the minter's scopes intersected with the node's `ui_browser_sessions`
  `session_scopes` ceiling). An expired, ended or unknown session answers
  `401`; a session an operator revoked answers `401` with
  `error_code: browser_session_revoked`. See
  [Identity Model](../identity-model.md).
- **`none`**: no caller identity (discovery routes and the one-time launch
  link). Such a route can grant nothing by itself.

### Browser session routes

- `POST /ui/api/launch/mint` (`ryeos_signed`, `service:ui/launch/mint`):
  mints a launch token. Optional `scopes` narrows the session below the
  ceiling; the response carries the effective `granted_caps`.
- `POST /ui/api/session/end` (`browser_session`, `service:ui/session/end`):
  ends the calling session and clears its cookie.
- `GET /ui/api/sessions/list` (`ryeos_signed`, `service:ui/sessions/list`):
  configured local operator only. Required cap
  `ryeos.execute.service.ui/sessions/list`.
- `POST /ui/api/sessions/revoke` (`ryeos_signed`,
  `service:ui/sessions/revoke`): configured local operator only, body
  `{session_id}`. Required cap `ryeos.execute.service.ui/sessions/revoke`.

## Execution Routes

### `POST /execute`

Execute an item or service. Authenticated.

- **Source:** dispatch engine / service registry
- **Max body:** 10 MB
- **Timeout:** 5 minutes
- **Request:** JSON execution envelope (`item_ref`, `parameters`,
  `project_path`, and optional project source fields)
- **Response:** execution result envelope

#### Transient refusal: `process_creation_busy`

When the daemon cannot create a handler process it needs to resolve the
requested item, because fork-sensitive descriptor authority stayed held past
the five-second setup deadline, it refuses with HTTP 503 and:

```json
{
  "code": "process_creation_busy",
  "error": "process creation is busy; retry after 250 ms",
  "retryable": true,
  "retry_after_ms": 250
}
```

The refusal is raised only while resolving the root item, before the request
is admitted, so nothing ran and the same request may be reissued after
`retry_after_ms`. The body names no holder; the daemon log records the held
lease sites. A stranded fork window or a missing handler binary is not this
refusal and is not retryable.

#### Service refusals: `service_cap_denied` and `service_refused`

Both are HTTP 403 and neither is retryable.

- `service_cap_denied` means the caller's scopes do not include the
  capability the service requires. The body names the required capability and
  the caller's scopes.
- `service_refused` means the capability check passed and the service's own
  handler then refused the request (for example, a session cookie is required
  or has expired). The body carries the service reference and the handler's
  own reason; it does not name a capability.

A client should show the handler's reason for `service_refused` and must not
present it as a missing capability.

#### Secret floor: `secret_floor_withheld`

A service answer to a caller that is not the node's operator is checked last,
after its disclosure tier is applied. If it contains, byte for byte (raw,
JSON-escaped or ASCII-escaped), a secret value the node holds (the sealed
operator store or the provider environment), the whole answer is refused with
HTTP 403 and the code `secret_floor_withheld`. The body names neither the
value nor where it was. If the node cannot read its secrets to check, the
answer is withheld the same way. The operator's own answers are never
filtered.

The floor has limits, and the node's capability report states them in its
`secret_floor` section (`service_answers_withheld`, `event_streams_masked`,
`matching`, `minimum_matched_bytes`, `note`):

- The match is an equality match, so a reader who controls the text of an
  answer can confirm a guessed secret. It protects high-entropy secrets only.
- Secret values shorter than `minimum_matched_bytes` are not matched.
- Encoded, hashed, split or shortened values, and values the node does not
  hold, are not matched.
- Event and stream records are masked, not withheld (`event_streams_masked`
  is `true`): in a record served to a caller other than the operator, each
  matched secret is replaced by the fixed marker `[withheld]` and the record
  is kept. A stored thread event or snapshot that holds a secret is refused
  whole to a raw object read.
- Matching is per record. A secret streamed across two records, part in
  each, is not matched in either.

### `POST /execute/stream`

Execute with an SSE response stream. Authenticated.

- **Source:** launch dispatcher
- **Max body:** 1 MB
- **Timeout:** none; stream uses keep-alives
- **Keep-alive:** 15s
- **Response:** Server-Sent Events

## Discovery and Identity Routes

### `GET /health`

Health check. No auth required.

- **Source:** `service:health/status`
- **Response:** daemon health/status JSON

### `GET /public-key`

Return the daemon node public identity. No auth required.

- **Source:** `service:identity/public_key`
- **Response fields:** `principal_id`, `fingerprint`, and vault
  fingerprint fields used by remote configuration

### `GET /ingest-ignore`

Return the node ingest-ignore rules. Requires a signed request.

- **Source:** `service:system/ingest-ignore`
- **Used by:** `ryeos remote configure`, `remote push`, and
  `remote execute`
- **Response:** ignore config, typically `{ "patterns": [...] }`

### `GET /sync-table`

Return the roots below `.ryeos` that a pushed project may carry to this node,
as the node composes them from its installed bundles' signed manifests.
Requires a signed request from a key holding
`ryeos.execute.service.system/sync-table`.

- **Source:** `service:system/sync-table`
- **Used by:** `remote push`, before it captures, to drop the roots this node
  would refuse
- **Response:** `{ "schema": 1, "entries": [{ "root": ".ryeos/...", "shape": "directory" | "file" }] }`

A sender treats the answer as data from another node: an unknown schema, more
entries than its bound, or an entry that is not a well-formed root refuses the
push `remote_sync_table_malformed`. A project's own `sync_include` block never
adds a root.

### `POST /authorize-key`

Authorize a public key with scoped capabilities. Authenticated.

- **Source:** `service:identity/authorize-key`
- **Required cap:** `ryeos.execute.service.identity/authorize-key`
- **Request:** `{ public_key, label, scopes, lifetime_secs? }`; an absent
  lifetime is the caller's role limit `issued_grant_lifetime_secs`, and a
  larger one is refused with `grant_lifetime_exceeds_policy`
- **Response:** authorized-key metadata including fingerprint, scopes and
  `expires_at`

### `POST /renew-key`

Renew an authorized-key grant with a new expiry. Authenticated; only the
principal that granted the key or the node operator may renew it.

- **Source:** `service:identity/renew-key`
- **Required cap:** `ryeos.execute.service.identity/renew-key`
- **Request:** `{ fingerprint, lifetime_secs? }`
- **Response:** `{ fingerprint, label, principal_class, scopes,
  previous_expires_at, expires_at, authorized_by, schedules: { resealed,
  paused } }`; renewal re-seals every schedule pinned to the superseded
  generation whose capabilities the renewed grant still covers and pauses the
  rest with `authority_narrowed`
- **Refusals:** `grant_not_found` (404), `grant_renewal_not_permitted` and
  `grant_renewal_scopes_not_covered` (403), `grant_never_expires` (400),
  `grant_lifetime_exceeds_policy` (400)

### `POST /revoke-key`

Revoke an authorized-key grant and leave a node-signed tombstone.
Authenticated; only the principal that granted the key or the node operator
may revoke it, and the configured operator's own grant is offline only.

- **Source:** `service:identity/revoke-key`
- **Required cap:** `ryeos.execute.service.identity/revoke-key`
- **Request:** `{ fingerprint, reason, leave_running?, keep_delegates? }`
- **Response:** `{ fingerprint, revoked: [{ fingerprint, grant_digest,
  revoked_at, revoked_by, reason, already_revoked, cascaded_from? }],
  delegates_kept, schedules: { resealed, paused }, live_work: { left_running,
  cancelled, failed } }`
- **Refusals:** `grant_not_found` (404), `grant_revocation_not_permitted`
  (403), `grant_is_operator` (409), `grant_revocation_reason_invalid` (400)

### `POST /admission/claim`

Claim a one-time local admission token. No prior authorized key is
required, but the request is token-gated and self-signed by the node key
being admitted.

- **Source:** `service:admission/claim`
- **Auth:** none; validates token hash file, token expiry, requested
  scopes subset, nonce/timestamp, and claimant signature
- **Request:** `{ protocol_version: 4, token, public_key, principal_class, origin_site_id?, label, scopes, signed_at, nonce, custody?, signature, forwarding_key_id?, forwarding_signature? }`.
  `principal_class` must equal the class the token admits; a
  `remote_principal` claim carries the origin node's co-signature in the
  `forwarding_*` fields.
- **Response:** authorized-key metadata including fingerprint, class, scopes
  and `expires_at` (bounded by the token role's `lifetime_secs`)
- **Refusals:** an unknown, spent, expired, old-format, unreadable or
  unsigned-by-this-node token gets one refusal, 403 `invalid or already-used
  admission token`; `admission_token_invalid` (400) is for a stored token with an
  inconsistent origin site;
  `admission_class_mismatch`, `admission_origin_site_mismatch`,
  `admission_cosignature_missing`, `admission_cosignature_invalid` (403)
- **Role:** the token names a role installed on the node, and the grant a
  claim writes gives that role beside the token's scopes; the role is read
  live at each request. At mint the role must be installed
  (`admission_role_unknown`, 400) and the minter must hold every capability
  of the role, at its scope and with its conditions, with leave to pass it on
  (`issuer_not_holding`, 403). The node signs the token record at mint and
  checks the signature at claim. Only the local operator may mint a
  `remote_node` token (a peer node).
- **Used by:** `ryeos remote admit`

## Thread Routes

### `GET /threads`

List the threads the caller may read. Authenticated.

- **Source:** `service:threads/list`
- **Query:** all optional: `limit` (1..200, default 50), `cursor`,
  `if_revision`, `sort` (`default` | `newest` | `watch`), `status`, `kind`,
  `requested_by`, `active`, `facet_key` with `facet_value`,
  `exclude_item_prefixes`, `project` (a `pid:v1:<hex>/<name>` identity; a
  path is refused `thread_list_project_not_identity`), `include_exact_id_only`
- **Response:** the shared read envelope: `schema`
  (`ryeos.read.threads.list/v1`), `as_of`, `revision`, `coverage`
  (`observed`, reason `projection_locator_not_exhaustive`), `rows`, `page`
  (`next_cursor`, `total`, `total_basis`), `signers`. A row's `project` is
  `{identity, name}` or null. Rows are only threads the caller may read: a
  project's threads to the keys of its owner, a projectless thread to the key
  that launched it.
- **Used by:** `ryeos remote threads`

### `GET /threads/{thread_id}`

Get thread detail. Authenticated.

- **Source:** `service:threads/get`
- **Used by:** `ryeos remote thread-status`
- **Response:** thread status, result, artifacts, and facets

### `GET /threads/{thread_id}/events/stream`

Stream thread events in real time. Authenticated.

- **Response:** SSE event stream
- **Keep-alive:** 15s

### `POST /threads/{thread_id}/cancel`

Cancel a running thread. Authenticated: only the thread's owner may cancel it.

- **Source:** thread cancellation control surface
- **Body:** optional `reason` — free text of at most 512 bytes, recorded with
  the stop request on the thread (`thread_stop_requested`). A reason that is too
  long, empty, holds a control character or holds a value the node keeps
  secret is refused with `400 stop_reason_refused`.
- **Response:** cancellation confirmation or error
- **`409 stop_pending_settlement`:** SIGKILL reached the thread's process
  group, but the group was still present at the 5-second settle bound. The
  stop request is durable; recovery is woken at once and finalizes the thread
  once the group is gone. Poll the thread rather than retrying the cancel.

## Object and CAS Routes

### `POST /objects/has`

Check whether typed CAS entries exist on this node. Requests carry separate
`object_hashes` and `blob_hashes` arrays; responses partition each namespace
into found and missing hashes. A digest found as a blob never satisfies an
object request, or vice versa.

- **Source:** `service:objects/has`
- **Required cap:** `ryeos.execute.service.objects/has`
- **Request:** `{ root, object_hashes, blob_hashes }`; `root` is required.
  Hashes outside the root are answered absent whether or not the node holds
  them, so the call never reveals objects outside the caller's scope.
- **Used by:** remote push/execute upload planning (under the `project_head`
  root of the project being pushed)

### `POST /objects/put`

Upload CAS blobs/objects to this node.

- **Source:** `service:objects/put`
- **Required cap:** `ryeos.execute.service.objects/put`
- **Used by:** remote push/execute

### `POST /objects/get`

Fetch CAS blobs/objects by hash, under a root.

- **Source:** `service:objects/get`
- **Required cap:** `ryeos.execute.service.objects/get`
- **Request:** `root` (required) plus the typed hash batches or one chunk
  request. A request with no root, or any hash not reachable from the root, is
  refused with `object_not_in_scope` (403).
- **Used by:** remote pull, remote execute pull-back, remote bundle install
- **Failure mode:** callers should treat missing requested hashes as
  fail-closed errors

### `POST /objects/get-any`

Operator-only unscoped read by hash.

- **Source:** `service:objects/get-any`
- **Required cap:** `ryeos.execute.service.objects/get-any`, and the caller
  must be the configured node operator. Never part of a recommended grant.
- **Used by:** CLI artifact export

### `POST /push-head`

Write a principal-scoped pushed HEAD snapshot for remote execution.

- **Source:** `service:system/push-head`
- **Required cap:** `ryeos.execute.service.system/push-head`
- **Request:** `{ project_path, snapshot_hash }`
- **Used by:** remote push and remote execute

## Bundle Routes

### `POST /bundle/export`

Export an installed bundle as CAS file hashes.

- **Source:** `service:bundle/export`
- **Required cap:** `ryeos.execute.service.bundle/export`
- **Used by:** `ryeos remote bundle-install`

## Vault Routes

### `POST /vault/set`

Set a secret in the node vault.

- **Source:** `service:vault/set`
- **Required cap:** `ryeos.execute.service.vault/set`

### `GET /vault/list`

List secret names in the node vault.

- **Source:** `service:vault/list`
- **Required cap:** `ryeos.execute.service.vault/list`

### `POST /vault/delete`

Delete a secret from the node vault.

- **Source:** `service:vault/delete`
- **Required cap:** `ryeos.execute.service.vault/delete`

Vault route bodies are protected by request signing for authentication
and integrity, but `vault/set` sends secret values in the HTTP body.
Use TLS in production.

## Remote Flow Map

Remote commands are local orchestrators that call this HTTP surface on a
target node. See [Remote Command Reference](../remote/remote-command-reference.md)
for command syntax and the local-capability vs remote-scope matrix.
