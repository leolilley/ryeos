<!-- ryeos:signed:2026-12-01T02:09:58Z:3fabfa46c8f0ca0f60e16fc04a337b237a58e776f713c24e0bc74cc74558f869:ZlR6Re0jk1XgxnlkMk/ZAvVVQbp7NRkfwQDuqutwlWXfYxyoZIYOqz6yPoTJikVb+URWfowODOxHzLZ064AXDw==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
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
- **Launch mode:** `execution_policy.response = wait` only.

#### Target on another site

When `execution_policy.target` names another site, the node runs the same
admission, push and pull/apply as `POST /execute` to that site, and the
destination executes the item as its own local launch in accepted mode.

1. The first frame is `remote_stream_descriptor`: `job_id` (the node's sync
   job), `target_site_id`, `audience` (the destination's principal id),
   `thread_id`, `transport` (`sse`), `method` (`GET`), `path` (the destination
   thread's own stream, `/threads/{thread_id}/events/stream`), `follow`
   (`thread`), `after` and `relay_path` (`/remote/stream-relay`).
2. The node never opens the destination stream itself. The client signs a
   request for exactly that `path` with the destination as audience, and posts
   it to `POST /remote/stream-relay`.
3. When the relayed thread's terminal event has arrived, the node sends a
   second frame, `remote_stream_result_descriptor`: `job_id`,
   `target_site_id`, `audience`, `launch_id`, `thread_id`, `method` (`GET`),
   `path` (the destination's `/launches/{launch_id}/result`) and
   `relay_path`. The client signs that read the same way and posts it to
   `POST /remote/stream-relay`; the relay answers
   `remote_stream_result_fetched` and hands the answer to the run.
4. The node verifies the destination's `ryeos-launch-result-attestation-v1`
   signature over the answer with the key pinned by `remote configure`, for
   exactly that read, the launch id and thread id bound when the launch was
   accepted, and the item ref it sent. Only then does it pull and apply the
   result as `POST /execute` does. The last frame is
   `remote_execute_completed`: the destination's signed launch result.

Refusals and failures:

- Any `response` other than `wait` is refused before anything runs: HTTP 400,
  `remote_stream_launch_mode_unsupported`.
- A result read that is missing, refused, or whose signature does not verify
  ends the stream with a `stream_error` frame,
  `remote_stream_result_unattested`, naming `job_id`. The sync job fails and
  nothing is pulled. No unsigned thread read ever feeds a pull or an apply.
- A destination that stops before the terminal event ends the stream with a
  `stream_error` frame, `remote_stream_lost`, naming `job_id`. The sync job is
  left `retryable` for sync-job recovery; nothing is pulled.
- A caller that disconnects leaves the job the same way as an interrupted
  `POST /execute` forward: the node holds no authority to keep reading.
- Any other forward failure ends the stream with a `stream_error` frame
  carrying the same code `POST /execute` would return.

### `POST /remote/stream-relay`

Relay the destination thread's stream of the caller's own streamed run.
Authenticated.

- **Source:** `remote_stream_relay`
- **Timeout:** none; stream uses keep-alives
- **Keep-alive:** 15s
- **Request:** `{ job_id, target_site_id, audience, path, after?, signed:
  { key_id, timestamp, nonce, signature } }`. `signed` is the caller's own
  `ryeos-request-v1` signature of `GET path` (empty body) for `audience`.
  `after` resumes after that sequence; it is sent to the destination as its
  `Last-Event-ID` cursor.
- **Response:** the destination's frames, in order, each with its own event
  type and id, and data `{ site_id, frame }`: the destination's site and its
  frame whole. The node co-signs the caller's request as the forwarding node
  and relays what the destination returns to that caller under its own
  ownership check and secret floor; it neither rewrites, keeps nor logs a
  frame.
- **Stream end:** the thread's terminal event; or `stream_error`
  `remote_stream_dropped` (`retryable: true`, `after`: the last sequence
  relayed), after which the client signs a fresh request starting after the
  last sequence it delivered; or `remote_stream_target_unreachable`; or
  `remote_stream_open_refused` with the destination's `status` and body.
- **Refusals (before any stream):** `remote_stream_binding_unknown` (404: no
  live streamed run of this job is the caller's), `remote_stream_target_mismatch`
  and `remote_stream_path_refused` (403: another destination, or a path other
  than the stream of the thread the run launched),
  `remote_stream_signer_mismatch` (403: signed by another key than the
  caller's), `remote_stream_open_stale` and
  `remote_stream_open_signature_invalid` (401),
  `remote_stream_open_replayed` (409: the node already relayed that exact
  signed request), `remote_stream_open_cursor_invalid` (400),
  `remote_stream_result_not_ready` (409: the result read before the thread's
  terminal event).
- **Result read:** a request whose `path` is the run's result read (from
  `remote_stream_result_descriptor`) is fetched for the run, not relayed: the
  stream carries one frame, `remote_stream_result_fetched`, or a
  `stream_error`.

### `GET /launches/{launch_id}/result`

The signed terminal result of one accepted launch. Authenticated; owner-bound
exactly as `GET /launches/{launch_id}`: a launch that is not the caller's
answers as one that does not exist (404).

- **Source:** `service:launch/result`
- **Response:** `{ launch_id, thread_id, thread: { thread_id, chain_root_id,
  status, successor_thread_id }, result: { outcome_code, result },
  result_project_snapshot_hash, result_attestation }`
- **Attestation:** `result_attestation` is the node's signature under schema
  `ryeos-launch-result-attestation-v1`, binding `signer`, `request_digest`
  (this read's own signed request), `launch_id`, `thread_id`, `item_ref` (the
  item the launch ran) and `result_digest` (the answer without its
  attestation). A forwarding node verifies it with the key it pinned for this
  node before it pulls anything.
- **Refusals:** `launch_not_terminal` (409) while the launch's thread has not
  settled.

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

### `POST /authorize-key`

Authorize a public key with scoped capabilities. Authenticated.

- **Source:** `service:identity/authorize-key`
- **Required cap:** `ryeos.execute.service.identity/authorize-key`
- **Request:** `{ public_key, label, scopes, lifetime_secs? }`; an absent
  lifetime is the `local_client` maximum of the node's authorization policy,
  and a larger one is refused with `grant_lifetime_exceeds_policy`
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
- **Request:** `{ protocol_version: 3, token, public_key, principal_class, origin_site_id?, label, scopes, signed_at, nonce, signature, forwarding_key_id?, forwarding_signature? }`.
  `principal_class` must equal the class the token admits; a
  `remote_principal` claim carries the origin node's co-signature in the
  `forwarding_*` fields.
- **Response:** authorized-key metadata including fingerprint, class, scopes
  and `expires_at` (bounded by the authorization policy for that class)
- **Refusals:** an unknown, spent, expired, old-format, unreadable or
  unsigned-by-this-node token gets one refusal, 403 `invalid or already-used
  admission token`; `admission_token_invalid` (400) is for a stored token with an
  inconsistent origin site;
  `admission_class_mismatch`, `admission_origin_site_mismatch`,
  `admission_cosignature_missing`, `admission_cosignature_invalid` (403)
- **Membership:** the token names the membership class of the admitted key.
  The node signs the token record at mint and checks the signature at claim
  and on every later request. A person's key (`local_client` or
  `remote_principal`) is judged against its class on every request: a grant
  whose retained token record is missing, unsigned, altered, classless or names
  a class the node's membership policy does not hold is refused
  `membership_class_unknown` (403), and the key's scopes are cut by the class
  scope ceiling. A `remote_node` grant (a peer node) is never a member and keeps
  its explicit scopes; only the local operator may mint one.
  A browser session minted for a member keeps the scopes it was cut to at
  mint: a later change to the class or its ceiling reaches that session when
  it expires, not before. The member's class is judged on signed requests;
  a session does not carry it yet.
- **Used by:** `ryeos remote admit`

## Thread Routes

### `GET /threads`

List threads. Authenticated.

- **Source:** `service:threads/list`
- **Query:** `limit` optional
- **Used by:** `ryeos remote threads`

### `GET /threads/{thread_id}`

Get thread detail. Authenticated.

- **Source:** `service:threads/get`
- **Used by:** `ryeos remote thread-status`
- **Response:** thread status, result, artifacts, and facets

### `GET /threads/{thread_id}/events/stream`

Stream thread events in real time. Authenticated; only the thread's owner may
open it, and any other caller is answered as for a missing thread (404).

- **Response:** SSE event stream; each durable event's id is its sequence
- **Resume:** `Last-Event-ID: <sequence>` replays from after that sequence
- **Keep-alive:** 15s

### `POST /threads/{thread_id}/cancel`

Cancel a running thread. Authenticated.

- **Source:** thread cancellation control surface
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
