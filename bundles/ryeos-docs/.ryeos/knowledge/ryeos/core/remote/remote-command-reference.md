<!-- ryeos:signed:2026-12-25T15:48:36Z:e3ca267a2d215307cd63700bfceb9996fb3cc985897db99bbeb487ffafad9beb:ed25519.EQQwwaY3oW4gYb0sQEEX6NcXWcSxFDbAkwqPH2v3Nf+n+x2QucPqIGBme8rN9zhmdn3ZJyBQFy72lt8WdztDCw==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
---
category: ryeos/core/remote
tags: [remote, cli, reference, manpage, capabilities]
version: "1.1.0"
description: >
  Manpage-style reference for ryeos remote commands, including local
  capabilities, remote authorized-key scopes, routes, examples, and
  failure modes.
---

# Remote Command Reference

Remote commands are local daemon services that call another ryeos daemon
through signed HTTP requests. Read this page together with
[Remote Operations](remote-operations.md), [HTTP API](../node/http-api.md),
and [Services: remote](../services/remote.md).

A remote command can require authority in two places:

1. **Local service capability** — the caller must be allowed to invoke
   the local `service:remote/...` orchestrator.
2. **Remote authorized-key scopes** — the target daemon must authorize
   the caller node key for the remote routes touched by the operation.

Remote HTTP requests are signed by this node's key. When a principal asked for
the call, the request also carries that principal's own signed delegation
(`x-ryeos-delegation`), and the target admits the principal, not the node: the
principal needs a `remote_principal` grant on the target bound to the source's
canonical `site:` ID and exact scopes, and the delegation caps what the node
may do for it. The target must also admit the source node key as `remote_node`
with `ryeos.attest.request.forwarded-operator`; each delegated request is
co-signed by that key. The principal's grant is an allowed-source constraint;
the co-signature is the transit proof. Sign a delegation with
`ryeos remote delegate` (below). `remote/push`, `remote/reconcile-project-head`,
`remote/run`, `remote/authorize`, `remote/pull`, `remote/bundle-install`
and the other outbound commands act as the caller under that
delegation by default; the operator is one more principal that signs one. A
call made by the node itself is signed by the node key alone.

## Authority Matrix

| Command | Local service cap | Remote scopes on target | Remote routes used |
|---|---|---|---|
| `ryeos remote configure` | `ryeos.execute.service.remote/configure` | none | `GET /public-key` (ingest-ignore rules come from the pinned descriptor) |
| `ryeos remote pin` | `ryeos.execute.service.remote/pin` | none | none |
| `ryeos remote-descriptor` | daemon service (read-only) | `ryeos.execute.service.remote/descriptor` | none |
| `ryeos admission-token` | local tool execution | none | none |
| `ryeos remote admit` | `ryeos.execute.service.remote/admit` | none before claim; claim creates requested grant | `GET /public-key`, `POST /admission/claim` |
| `ryeos remote list` | `ryeos.execute.service.remote/list` | none | none |
| `ryeos remote status` | `ryeos.execute.service.remote/status` | signed auth probe only after the complete configured identity matches | `GET /health`, `GET /public-key`, then `GET /threads?limit=1` only on an exact identity match |
| `ryeos remote doctor` | `ryeos.execute.service.remote/doctor` | signed auth probe; project status if `--project` is supplied, both only after the complete configured identity matches | `GET /health`, `GET /public-key`, then `GET /threads?limit=1` and optionally `POST /project/status` only on an exact identity match |
| `ryeos remote authorize` | `ryeos.execute.service.remote/admin` | `ryeos.execute.service.identity/authorize-key` | `POST /authorize-key` |
| `ryeos remote revoke` | `ryeos.execute.service.remote/admin` | `ryeos.execute.service.identity/revoke-key` | `POST /revoke-key` |
| `ryeos remote push` / `service:remote/push` | `ryeos.execute.service.remote/push` | `ryeos.execute.service.objects/has`, `ryeos.execute.service.objects/put`, `ryeos.execute.service.system/push-head`, `ryeos.execute.service.system/sync-table` | `GET /ingest-ignore`, `GET /sync-table`, `POST /objects/has`, `POST /objects/put`, `POST /push-head` |
| `ryeos remote reconcile-project-head` | `ryeos.execute.service.remote/reconcile-project-head` | the delegating operator: push scopes; peer node: `ryeos.execute.service.objects/closure/get` | `POST /objects/put`, `POST /objects/closure/get`, `POST /objects/has`, `POST /push-head` |
| `ryeos remote pull` | `ryeos.execute.service.remote/pull` | `ryeos.execute.service.objects/get` (reads are scoped to the `root` the command names; `objects/get-any` is operator-only and never granted to a peer) | `POST /objects/has`, `POST /objects/get` |
| `ryeos remote execute` | `ryeos.execute.service.remote/admin` | push scopes + `ryeos.execute.service.objects/get` + caps required by the executed item | `GET /ingest-ignore`, `POST /objects/has`, `POST /objects/put`, `POST /push-head`, `POST /execute`, `POST /objects/get` |
| `ryeos remote run` | `ryeos.execute.service.remote/admin` | caps required by the executed item; accepted/recoverable orchestration also needs `ryeos.execute.service.launch/status` and `ryeos.execute.service.launch/cancel` | `POST /execute`, or `POST /execute/launch` followed by exact launch status/cancel control when required |
| `ryeos remote threads` | `ryeos.execute.service.remote/admin` | signed auth; no extra thread service cap in v1 | `GET /threads?limit=N` |
| `ryeos remote thread-status` | `ryeos.execute.service.remote/admin` | signed auth; no extra thread service cap in v1 | `GET /threads/{thread_id}` |
| `ryeos remote admit --as-principal` | `ryeos.execute.service.remote/admit-principal` | none (the remote's token and the origin node's co-signature are the authority) | `POST /admission/claim` |
| `ryeos remote delegate` | `ryeos.execute.service.remote/delegate` | none | none (the node stores the signed delegation) |
| `ryeos remote delegation list` | `ryeos.execute.service.remote/delegation-list` | none | none |
| `ryeos remote delegation revoke` | `ryeos.execute.service.remote/delegation-revoke` | `ryeos.execute.service.identity/revoke-delegation` (lent by the delegation; the remote operator may instead run `ryeos delegation tombstone`) | `POST /revoke-delegation` |
| `ryeos node offline-operation facts --remote` | `ryeos.execute.service.remote/offline-operations-facts` | `ryeos.execute.service.offline-operations/facts` (lent by the delegation) | `GET /offline-operations/facts` |
| `ryeos node offline-operation submit --remote` | `ryeos.execute.service.remote/offline-operations-submit` | `ryeos.execute.service.offline-operations/submit` (lent by the delegation) plus the exact `ryeos.offline.<operation>` scope in the grant; `--stop` also needs the exact `ryeos.execute.service.offline-operations/stop` scope, in the grant and lent by the delegation | `POST /offline-operations` |
| `ryeos node offline-operation list --remote` | `ryeos.execute.service.remote/offline-operations-status` | `ryeos.execute.service.offline-operations/status` (lent by the delegation) | `GET /offline-operations` |
| `ryeos remote bundle-install` | `ryeos.execute.service.bundle/install` | `ryeos.execute.service.bundle/export`, `ryeos.execute.service.objects/get` | `POST /bundle/export`, `POST /objects/get` |
| `ryeos remote vault-set` | `ryeos.execute.service.remote/admin` | `ryeos.execute.service.vault/set` | `POST /vault/set` |
| `ryeos remote vault-list` | `ryeos.execute.service.remote/admin` | `ryeos.execute.service.vault/list` | `GET /vault/list` |
| `ryeos remote vault-delete` | `ryeos.execute.service.remote/admin` | `ryeos.execute.service.vault/delete` | `POST /vault/delete` |

Notes:

- `GET /health` (it answers only that the node is alive) and
  `GET /public-key` (the node's own public key material) are the
  unauthenticated discovery endpoints. `GET /ingest-ignore` requires a
  signed request; `remote configure` takes the rules from the signed
  descriptor it pins.
- `remote execute` must also satisfy the capabilities required by the
  executed item once the remote daemon dispatches `/execute`.
- `remote execute` and `remote run` default to
  `include_operator_vault: false`. A policy that exposes the target's operator
  vault needs `ryeos.use.vault.operator` locally for the caller and in the
  target grant of the principal that signs the request; the target refuses it
  otherwise with `operator_vault_capability_required`. Do not add it to remote
  caller node grants by default.
- An accepted remote launch is not safely retryable from transport failure
  unless its exact owner can query the caller-retained `launch_id`. Include
  `service:launch/status` and `service:launch/cancel` in an exact remote grant
  for every workflow that uses accepted/restart-recoverable launch semantics.
- `remote.admin` is a **local** umbrella capability for high-impact
  remote orchestration commands. It is not automatically sent to the
  target daemon and does not replace remote authorized-key scopes.
- `remote push` reads the remote's sync table first and sends only the roots of
  this node's table the remote also has. Each root it drops is reported in the
  result's `left_out` as `receiver_lacks_root` (the remote has no such root) or
  `receiver_root_shape_differs` (it has the root as a file or directory the other
  way). The optional `strict` argument (`true`) refuses the push instead, with
  `remote_sync_root_missing` naming the roots, before anything is uploaded. A
  remote that is outside its own table refuses a root at `push-head` with
  `project_root_not_in_sync_table`.
- `outbound_principal` on `service:remote/push` and `service:remote/run` is
  `delegated` (the caller under its signed delegation, the default) or `node`
  (the source node key alone, the default when the caller is the node itself).
  A delegated caller pushes and runs as itself. `node` makes the node key sign,
  so it is the node's admitted operator's alone: any other caller asking for it
  is refused `outbound_principal_node_operator_only`, with no fallback.
  A retained-current-HEAD accepted launch is always delegated. The target grant
  and independently admitted source-node co-signature preserve remote origin,
  so these calls do not satisfy local-only operator checks. Their remote HEAD
  and session ownership are the delegating principal's and do not interoperate
  with a HEAD previously pushed under the node principal. With no stored
  delegation the call is refused with `remote_delegation_missing`, naming
  `ryeos remote delegate --remote <name>`.
- `remote authorize`, `remote pull` and `remote bundle-install` take no
  `outbound_principal`: they always go out as the caller under its stored
  delegation, or as the node key alone when the caller is the node itself.
  The delegation must carry the scopes in the Authority Matrix row for the
  command (`identity/authorize-key`; `objects/has` and `objects/get`;
  `bundle/export` and `objects/get`), and the delegator's grant on the target
  must hold them too, since the effective scopes are the intersection.

## `ryeos remote pin`

Pin a remote from its descriptor without contacting it.

```bash
ryeos remote pin origin --descriptor ./origin.remote.yaml
```

The descriptor is the trust anchor: the entry's key, principal, site and vault
fingerprint come from it alone, so it must reach this node through a channel
its operator trusts. It must be a signed version 3 descriptor (it always
carries the node's `site_id` and `vault_fingerprint`); a version 1 or unsigned
one is refused with `remote_descriptor_unsigned`, and a version 2 one with
`remote_descriptor_malformed` (re-export it on the remote). The pin is written as a
node-signed record under `.ryeos/node/remotes/` with `pin_source:
descriptor_without_contact`. Descriptors exported by `ryeos remote-descriptor`
carry the node's `ingest_ignore` rules; a remote pinned without them is one this
node never pushes to: push, execute and project sync refuse with
`remote_ingest_rules_missing`. A descriptor without a `url` pins an
inbound-only remote, which every outbound command refuses with
`remote_inbound_only`. Pinning again replaces the record and keeps its project
bindings. A hosted node applies the same pin through the signed offline
operation `node.remote.pin`.

## `ryeos remote delegate`

```bash
ryeos remote delegate --remote prod \
  --scopes ryeos.execute.service.remote/run,ryeos.execute.service.remote/push \
  --lifetime-secs 3600
```

Signs, with the caller's own key, a bounded delegation that lets this node act
for the caller, as the caller, on one remote (a delegated caller pushes and runs
as itself; `outbound_principal: node` stays the operator's alone), and stores it (node-signed) under
`.ryeos/node/auth/delegations/<fingerprint>/<remote>.toml`. A later delegation for
the same remote replaces it. `--scopes` is required: the capabilities lent to
the remote, a subset of what the caller's grant on the remote allows. The
effective scopes on the remote are the grant intersected with the delegation.
`--lifetime-secs` defaults to 8 hours; the node refuses more than 30 days. The
caller needs the local grant `ryeos.execute.service.remote/delegate`. The
daemon never holds the signing key: the CLI signs and the node only stores.

`ryeos remote delegation list` shows the caller's stored delegations.
`ryeos remote delegation revoke --remote prod` asks the remote to record a
tombstone for the delegation's digest, then deletes the local record;
`--local-only` skips the remote. On the remote, its operator revokes any
delegation by digest with `ryeos delegation tombstone --delegator <fp:...>
--delegation-digest <digest>`. See
[Remote operations](remote-operations.md#identity-requirements) for the model
and the typed refusals.

## `ryeos remote configure`

Add or update a named remote in local node config.

```bash
ryeos remote configure --descriptor ./prod.remote.yaml
ryeos remote configure --remote prod --url https://ryeos.example.com \
  --expect-fingerprint <64-hex node fingerprint>
```

The remote node key must be pinned. Pass either `--descriptor` (a descriptor
exported by the remote operator) or `--expect-fingerprint` (the remote node
fingerprint, the SHA-256 hex of its Ed25519 public key, as `ryeos identity public-key`
prints it on the remote). Get either one from the remote operator out of band.
There is no trust-on-first-use: without a pin, configure refuses with
`remote_key_unpinned` and names the fingerprint the live node reported, so you
can check it with the remote operator and rerun with `--expect-fingerprint`.

The command fetches the remote node public key, principal id, canonical site
ID, vault fingerprint, and ingest-ignore rules. Results are stored in
`<system_space_dir>/.ryeos/node/remotes/<name>.yaml`, one node-signed record per
remote that also stores how the key was pinned (`pin_source`) and when. Only
the configured local operator may run this command.

The URL is one canonical, credential-free base URL. User information, query,
fragment, control/whitespace characters, and a trailing slash are not part of
configured authority. Direct operator input is normalized before contact and
persistence; a signed descriptor must already contain the exact canonical
form. Non-loopback URLs require HTTPS. Public audience discovery and every
signed request refuse redirects, so the configured URL must address the target
directly rather than an origin-changing redirector.

When `--descriptor` is supplied, the descriptor is a trust/discovery pin,
not a credential. It is a version 2 document signed by the node key it pins,
binding the remote's name, URL, site ID, vault fingerprint and key.
`remote configure` verifies the signature, still fetches the live
`/public-key` document, refuses to write config if the descriptor's pins
differ, and records the live principal, key/fingerprint, site ID, and vault
fingerprint as the complete configured identity used by later contact.

Failure modes:

- fails if the URL contains credentials or non-base components, is not
  canonical in a signed descriptor, uses non-loopback HTTP, or redirects
- fails if the remote cannot be reached
- fails if `/public-key` returns invalid data
- refuses with `remote_key_unpinned` (nothing written) when neither
  `--descriptor` nor `--expect-fingerprint` is given; the refusal names the
  fingerprint seen
- refuses with `remote_expected_fingerprint_invalid` when
  `--expect-fingerprint` is not 64 lowercase hex characters
- refuses with `remote_key_pin_mismatch` when `--expect-fingerprint` differs
  from the live node fingerprint
- fails if a descriptor pins a different node key, fingerprint, site ID or
  vault fingerprint than the live remote reports
- refuses a descriptor with `remote_descriptor_unsigned` (version 1 or no
  signature), `remote_descriptor_wrong_signer` (signed by a key other than the
  one it pins) or `remote_descriptor_tampered` (edited after signing); the cure
  is to ask the remote operator to re-export it
- fails unless the caller is the configured local operator
- later signed requests fail if the remote's node key changes and the
  remote config is not refreshed

## `ryeos remote-descriptor`

Export this node's signed descriptor trust pin.

```bash
ryeos remote-descriptor \
  --name prod \
  --url https://ryeos.example.com \
  --capabilities "remote-execute,bundle-install"
```

This is a daemon service. The running daemon builds a version 3
descriptor from its own identity and vault public key (node public key,
fingerprint, site ID and vault fingerprint), the distributed-substrate
protocol versions it speaks, the keyless lanes it serves (`--serves
publication`) and the time it was issued, signs it with the node key it
holds, and returns it: the signed document is the `yaml` field of the reply,
and `descriptor_id` is its content hash (`sha256:<hex>` of the signed text). The descriptor's `vault_fingerprint` is written tagged (`sha256:<hex>`), and the live `/public-key` answer writes the same tagged form: there is one form on the wire, and a peer that answers a bare fingerprint does not match a pin.
With `--issue` the daemon also keeps the document as the one `GET
/published/node` serves to anyone without a key. The route serves only where
the node's no-key role holds `ryeos.read.published.node` (the shipped no-key
role does not; without it the route answers `missing_required_capability`, naming it),
and answers `node_descriptor_not_issued` until a descriptor is issued. That route only reads the stored document; it never
signs. A descriptor grants nothing: a reader still verifies every signature
itself, and `serves` and `protocol_versions` are advice.

To read another node's issued descriptor, give the service its origin and the
node key fingerprint you checked with its operator:

```bash
ryeos remote-descriptor \
  --fetch-url https://ryeos.example.com \
  --expect-fingerprint <fingerprint>
```

The daemon fetches `GET /published/node` without a key, verifies the signature
under the node key the document pins, and requires that key's fingerprint to be
the one you gave, and that the document's `site_id` is that node's site. A valid descriptor of another node is refused with
`remote_descriptor_fingerprint_unpinned`; a missing fingerprint with
`remote_descriptor_fingerprint_required`. The fetch keeps nothing and pins
nothing: the reply carries the verified descriptor, its `yaml` and its
`descriptor_id`, and `remote pin` is still the only act that pins.
The node key never reaches a tool process. The hosted-node policy decides which
URLs and admission modes may be advertised. The descriptor can be hosted, emailed, checked into infra, or served by any
provider-specific layer. It is still only a trust/discovery pin: callers
must import it with `remote configure --descriptor`, which verifies the
signature and the pin against the live `/public-key` response.

## `ryeos admission-token`

Mint a one-time, node-local bootstrap token file on the target node.

```bash
ryeos admission-token \
  --class remote_node \
  --role guest \
  --label "dev-machine" \
  --scopes "ryeos.execute.service.objects/has,ryeos.execute.service.objects/put,ryeos.execute.service.objects/get,ryeos.execute.service.system/push-head" \
  --ttl-secs 600
```

This is an offline/local operator tool. It writes a token hash file under
the target system space at `.ryeos/node/admission/tokens/<sha256>.toml` and
prints the cleartext token once. The token is not a bearer credential for
runtime requests; it can only be consumed by `/admission/claim`, where
the claimant must also sign the claim with the key being admitted.

`--class` is required and names the grant the token admits:

| `--class` | Admits | Claim must carry |
|---|---|---|
| `local_client` | a key local to this node | the claimant signature only; no origin site |
| `remote_node` | another RyeOS node's key | the claimant signature and its own `origin_site_id` |
| `remote_principal` | a principal key forwarded by its home site | the principal signature and a co-signature by an admitted node of the token's origin site |

`--role` is required and names a role installed on the node (`guest` above,
one the operator installed under `node/roles/`). The node signs the token
record, the role included. The grant the claim writes gives that role beside
the token's scopes, and the role is read live at each request, so a change to
the role reaches the key's next request. A role the node does not install is
refused at mint with `admission_role_unknown`, and a role giving a
capability the minter does not hold, with leave to pass it on, with
`issuer_not_holding`. A `--class remote_node` token admits a peer node with
the scopes the token grants (including
`ryeos.attest.request.forwarded-operator` for a forwarding node); only the
local operator may mint one. Another key of the operator's principal is not
the operator: it acts only on its own grant. To give a key on
another node operator authority here, register it with
`ryeos trust pin --role operator <key>`.

A `remote_principal` token also needs `--origin-site-id "site:<home>"`; no
other class accepts one. `--grant-lifetime-secs` optionally shortens the
admitted grant; the node's authorization policy still bounds it by the class
maximum when the token is claimed. The `remote_principal` co-signer must be
admitted on this node as a `remote_node` of that site holding the
`ryeos.attest.request.forwarded-operator` scope.

```bash
ryeos admission-token \
  --class remote_principal \
  --role guest \
  --origin-site-id "site:home" \
  --scopes "ryeos.execute.service.remote/run"
```

Claims are refused with a typed code that names the cure:
`admission_class_mismatch`, `admission_origin_site_mismatch`,
`admission_cosignature_missing`, `admission_cosignature_invalid`, and
`admission_token_invalid`. A token minted by an earlier release is refused
at claim with the same single refusal as an unknown, spent, expired or forged
token (403, `invalid or already-used admission token`); tokens are not converted, so mint a new
one with `--role`.

## `ryeos remote admit`

Consume a one-time admission token to authorize this caller node on a
configured remote.

```bash
ryeos remote admit \
  --remote prod \
  --token "<one-time-token>" \
  --label "dev-machine" \
  --scopes ryeos.execute.service.objects/has \
  --scopes ryeos.execute.service.objects/put \
  --scopes ryeos.execute.service.objects/get \
  --scopes ryeos.execute.service.system/push-head
```

With `--as-principal` the command admits the calling principal rather than
this node. The CLI signs a v3 `remote_principal` claim with the caller's own
key and sends it to the caller's node, which checks the signature is the
caller's, co-signs it as the origin site and forwards it to the remote. The
token must be a `remote_principal` token minted for this node's site. See
"Getting admitted as a principal" in Remote Operations.

`remote admit` binds `scopes` as a typed array, so pass one repeatable
`--scopes` flag per exact scope. The target-side `admission-token` authoring
tool instead accepts its documented comma-separated scope string.

Before sending the token, the command fetches the live remote identity and
requires the principal, signing key, key fingerprint, canonical site ID, and
vault fingerprint to match the locally configured coordinate exactly. Any
mismatch refuses the operation before the one-time token is released. The
target then consumes the token and writes a normal node-signed authorized-key
grant for the caller node key. `remote admit` claims `remote_node` tokens;
a `remote_principal` claim is signed by the principal and co-signed by its
home node, so it is built by the principal's own tooling.

Because the token is a credential delivered by the target operator, admission
resolves the named remote only from operator-owned config. Project remote
entries cannot select or shadow the token destination.

## `ryeos remote list`

List locally configured remotes.

```bash
ryeos remote list
```

This is local-only and does not contact remote daemons. Each entry includes the
configured canonical site ID so callers can select an exact placement target
without treating the list as live identity testimony.

## `ryeos remote status`

Check a remote's public identity and health.

```bash
ryeos remote status --remote prod
```

Uses unauthenticated discovery routes first. It compares the live principal,
signing key/fingerprint, canonical site ID, and vault fingerprint with the
complete configured coordinate. Only an exact match permits the non-fatal
signed authorization probe; any mismatch is reported and all authenticated
contact is skipped. The report is useful for confirming URL reachability,
identity coordinates, local node identity, current authorization status,
project bindings, and the bootstrap `authorize-client` command to run on the
remote host.

## `ryeos remote revoke`

Ask a remote node to revoke a grant.

```bash
ryeos remote revoke \
  --remote prod \
  --fingerprint "<grant fingerprint>" \
  --reason "key compromised" \
  [--leave-running] [--keep-delegates]
```

The remote leaves a node-signed tombstone for the grant, so a restored copy
stays refused, and by default also revokes the grants that key granted, pauses
its schedules and cancels the live threads running under the revoked grants.
Only the principal that granted the key, or the remote's operator, may revoke
it; the remote's operator grant is revoked offline only. The remote's receipt
is printed as sent. See [Identity model](../identity-model.md#revocation).

## `ryeos remote authorize`

Ask a remote node to authorize a public key.

```bash
ryeos remote authorize \
  --remote prod \
  --public-key "ed25519:<base64_pubkey>" \
  --label "ci-runner" \
  --scopes "ryeos.execute.service.objects/get"
```

This is a remote administrative operation. The call goes out as you, under
your stored delegation for the remote (`ryeos remote delegate`), so your grant
on the target and the delegation must both carry
`ryeos.execute.service.identity/authorize-key`, and the delegation must carry
every scope you hand out (a granter can only grant scopes it holds).
For initial bootstrap, the remote operator can run `ryeos authorize-key`
locally on the remote node instead.

Remote authorization rejects wildcard scope delegation. Enumerate every
scope explicitly. It is create-only: `/authorize-key` cannot replace or
reclassify any existing local-client, remote-node, remote-principal, bootstrap,
or configured-operator grant. Admission claims are likewise create-only.

A principal's delegated runs are provisioned only by the target's configured
local operator, not by remote delegation. Its node-owned authorization service
installs the principal's public key in an origin-bound, exact-scope grant:

```bash
RYEOS_APP_ROOT=/path/to/target-app-root ryeos authorize-client \
  --public-key "<principal_raw_ed25519_base64>" \
  --label "principal forwarded from source" \
  --origin-site-id "site:<source>" \
  --scopes "<comma-separated exact scopes>"
```

The command uses retained node signing authority through the same service
online or standalone; it does not launch a Tool with access to node keys.
On a freshly initialized node, start the node normally before provisioning
peers. Standalone dispatch opens established state only; it does not create
an execution-history projection as a side effect of changing a grant.
Pass `--merge-scopes` to add exact capabilities while retaining existing ones.
Keep the same `--origin-site-id` when updating a remote operator. Changing an
incumbent principal's class or origin requires explicit
`--allow-semantic-conversion` and stopped-node authority held through grant
publication. Same-class scope updates need neither conversion nor a copied key.

The admitted source-node key remains a distinct `remote_node` principal. Add
the exact object, project, scheduler, or observation scopes required by the
configured remote workflow without reclassifying that key:

```bash
RYEOS_APP_ROOT=/path/to/target-app-root ryeos authorize-client \
  --public-key "<source_node_raw_ed25519_base64>" \
  --label "admitted source node" \
  --remote-node-origin-site-id "site:<source>" \
  --merge-scopes \
  --scopes "<comma-separated exact peer scopes>"
```

This is maintenance of the existing node-to-node authority, not a principal's
delegated authority. The remote-node site must remain the same; changing its
class or origin is an explicit stopped-node semantic conversion.

Before installing that grant, admit the source node key with the exact
`ryeos.attest.request.forwarded-operator` scope. The source site ID is the
canonical `site_id` reported by its running RyeOS identity. Confirm it after
starting the source through its normal supervisor: the daemon forms this ID
from the node's stable host identity, and a later process started under a
different `HOSTNAME` is a different site for origin-bound authorization. The
target-signed operator
grant constrains the permitted forwarding site; callers cannot create origin
authority in request data. The separately admitted source node co-signs the
method, path, body hash, timestamp, nonce, target audience, primary operator
key/signature, forwarding key, and site. Forwarded HEAD and execute requests
also carry a primary-signed `required_origin_site_id` assertion, which must
match the verified proof. Missing, partial, wrong-class, wrong-site, or invalid
proof fails authentication.

Authorized-key files are keyed by fingerprint, so the source operator is
remote-only at the target. Its private key remains at the source. The target's
independent local operator performs local maintenance under its own
`local_client` grant without reclassifying the source grant. If an incumbent
grant for the source fingerprint is deliberately changed between class or
origin, scope merging is forbidden and `--allow-semantic-conversion` is
required. The offline tool reports previous and new class/origin values and
retains the node's exclusive daemon state lock through publication; a live
daemon therefore causes a mechanical refusal.

Remote request authorization does not itself make project content trusted. If
a pushed project contains executable project-authored items, the target
operator must have pinned the author's key on the target node with
`ryeos trust pin --from <PUBLISHER_TRUST.toml> --role project_author --project fp:<pusher>/<name>`
(a node-signed signer record scoped to that project). On the target the owner
is the principal that pushed the head, the origin operator for a delegated
push, so the scope names that pusher explicitly; `own:` and operator defaults
do not cover another node's key. A trust document carried
inside the pushed snapshot grants nothing. Never copy the source private key,
and never infer content trust from a `remote_principal` grant.

## `ryeos remote push`

Push the current project snapshot to a remote node.

```bash
ryeos remote push --remote prod --project /absolute/path/to/project
```

The push pipeline ingests local project content, uploads missing CAS
objects, and writes a principal-scoped remote pushed HEAD via
`/push-head`. The head is keyed by the pushing principal and the project name
the checkout's `.ryeos/manifest.yaml` names in its `name:` (a binding records that
name and every push re-reads the manifest, refusing `project_name_mismatch`); the
target refuses a snapshot that does not declare the name it is pushed under.
A checkout with no `.ryeos/manifest.yaml` cannot be pushed (`project_manifest_missing`). Before local CAS ingestion, it unions the source node's current
signed exclusions with the target's cached ingest-ignore rules. If the target
cache is missing, the handler fetches `/ingest-ignore` inline and aborts if
that fetch fails. The receiving node independently rechecks every transferred
path against its then-current signed policy before advancing a HEAD.

The command acts as the caller under its delegation, so the remote HEAD is the
caller's own and a later delegated workflow by the same principal continues
it. To push as the source node instead, select it explicitly:

```bash
ryeos remote push prod \
  --project /absolute/path/to/project \
  --outbound-principal node
```

That creates/advances the distinct node principal-scoped HEAD.

Failure modes:

- project path must be absolute and canonicalizable
- the checkout must declare its project name, equal to the binding's
- a full-project binding's destination must already be an accessible,
  canonicalizable project root on the target node
- missing remote ignore rules fail closed if they cannot be fetched
- object upload or pushed-head write errors abort the push

## `ryeos remote reconcile-project-head`

Converge two existing configured-operator full-project HEADs without erasing
either history:

```bash
ryeos remote reconcile-project-head prod \
  --project /absolute/path/to/project \
  --expected-local-head '<sha256>' \
  --expected-remote-head '<sha256>' \
  --winner remote
```

Both expected hashes and the `local` or `remote` content winner are mandatory.
Use the exact divergent HEADs retained by the failed handoff/publication or
reported by its push conflict; this command is an explicit recovery action,
not a mutable-HEAD discovery endpoint. Its operation identity commits both
hashes, the route, endpoint, sites, configured-operator grant, and winner.
The service verifies and imports the exact remote closure, creates a canonical
two-parent generation using the selected tree and policy, publishes it on the
remote first, then advances the local operator HEAD. Its durable sync job
recovers the remote-published/local-pending crash gap. Repeating the identical
operation returns its verified completed result, including after daemon
restart; a later local HEAD is accepted only when it still descends from that
result. A mismatched HEAD,
changed remote identity/endpoint/binding, replaced operator grant, malformed
closure, or non-`full_project` generation fails closed. The operation never
deploys either generation into a live filesystem and never runs during
handoff.

## `ryeos remote pull`

Fetch explicitly typed CAS artifacts from a remote into one new directory.

```bash
ryeos remote pull --remote prod --root '{"kind":"thread_result","thread_id":"T-..."}' --object-hashes abc123 --output-dir /tmp/objects
ryeos remote pull --remote prod --blob-hashes def456 --output-dir /tmp/blobs
```

Blobs are written as `<hash>` and JSON objects as `<hash>.json`. The output
directory is required, must be absolute, and must not already exist. Nothing is
inserted into local CAS by this operator export command.

Failure mode: fail-closed if any requested hash is missing on the
remote; the error reports all missing hashes.

## `ryeos remote execute`

Synchronously push local/user state, execute an item on the remote, pull
resulting snapshots, and apply changes back locally.

```bash
ryeos remote execute \
  --remote prod \
  --item-ref tool:my/heavy-compute \
  --project /absolute/path/to/project

ryeos remote execute \
  --remote prod \
  --item-ref tool:my/user-tool \
  --no-project
```

`--project` and `--no-project` are mutually exclusive. The daemon does
not discover a project from its own working directory; the CLI must send
an absolute project path or the explicit no-project sentinel.

Execution phases:

1. Push a typed project snapshot, or an empty project snapshot in `--no-project`
   mode.
2. Call remote `/execute` using the pushed project source, asking the
   remote to sign its result (`attest_result: true`).
3. Verify the remote's `result_attestation`: signed by the pinned remote key,
   bound to this exact request digest and the requested item ref, over the
   returned result. An unsigned result is refused with
   `remote_result_unsigned`; a mismatched or invalid one with
   `remote_result_attestation_invalid`. Nothing is pulled after a refusal.
   See [Result Verification](remote-operations.md#result-verification).
4. Pull result objects and apply changed project files locally.

Clean-base guard: if local tracked files changed since the push, the
pull-back apply aborts without partial writes.

On success, the response includes the exact durable source-local sync-job
coordinate alongside the push, remote result, and pull summaries:

```json
{
  "job_id": "remote-execute:<uuid>",
  "push": { "snapshot_hash": "<source-snapshot>" },
  "remote": {
    "snapshot_hash": "<result-snapshot>",
    "result": { "thread": {}, "result": {}, "result_attestation": {} }
  },
  "pull": { "snapshot_hash": "<result-snapshot>" }
}
```

Use that `job_id` with `service:sync/jobs/inspect` when exact source-side
operation and attempt evidence is required. The inspected canonical operation
retains the item ref, exact `ref_bindings`, target site, and remote project
path. `service:sync/jobs/list` is only a bounded discovery view and deliberately
omits the canonical operation.

## `ryeos remote run`

Execute an item against a configured remote project without pushing or
pulling project state.

```bash
ryeos -p /absolute/path/to/project remote run \
  --remote prod \
  --item-ref directive:my/deployed-chat
```

Use this after `remote bind-project` and, for AI-managed deployments,
`remote sync-project-ai`. The command resolves the local project binding
and executes against the bound remote project path using the remote
daemon's live filesystem project. It is the preferred path for
`ai_only` bindings where the operator wants to run the deployed project,
not perform a full push/execute/pull cycle.

Project-aware remote commands accept `--project` either globally before
the verb or as the command's service field after the verb:

```bash
ryeos -p /absolute/path remote run prod tool:my/task
ryeos remote run prod tool:my/task --project /absolute/path
```

The signed `service:remote/run` contract is broader than the project-bound
terminal presentation. It accepts `project: {kind: projectless}` with no
`project` field for remote control-plane service execution, and accepts
`outbound_principal: delegated` (the default for a non-node caller) or `node`.
The delegated path signs with the source node key, co-signs with it, and
carries the caller's own signed delegation; the target `/execute` boundary
retains the closed authorized-key class, the verified origin and the
delegation digest into any in-process service handler. Wait mode is used for
unary service calls. Accepted mode additionally requires a caller-retained
`launch_id` and is used for durable projectless or project-backed workers.
Project-backed live/current-HEAD modes still require a configured project
binding.

Optional `product_selections` use the ordinary typed root/content-dependency
selection contract, but name witnesses and qualifications on the destination.
The destination independently admits their exact owner, relationships and
bindings against the selected pinned generation (or an explicitly projectless
consumer). This does not make the command's default live project mode eligible
for products, forward a source-admitted selection, or transfer product bytes.
Use an explicit destination-local execution policy and a delegation by the
workflow's owner for a retained product workflow. Accepted launch IDs remain
create-only: query the exact launch after uncertain delivery, rather than
resubmitting it and expecting a successful response replay.

## `ryeos remote doctor`

Diagnose the remote operator setup path in one command.

```bash
ryeos remote doctor --remote prod
ryeos remote doctor prod --project /absolute/path/to/project
```

The report includes local node identity, remote configuration, remote
health/identity discovery, a signed authorization probe, project binding
status when `--project` is supplied, and next-step commands for bootstrap
authorization, binding, `sync-project-ai`, and `remote run`. The live principal,
signing key/fingerprint, canonical site ID, and vault fingerprint must all
match the configured coordinate before doctor makes either the signed thread
probe or the signed project-status probe. On mismatch it reports both probes as
skipped and makes no authenticated contact.

## `ryeos remote threads`

List the threads on a remote node that the signing key may read.

```bash
ryeos remote threads --remote prod --limit 50
```

The answer is the `GET /threads` read envelope (`schema`
`ryeos.read.threads.list/v1`, `rows`, `page`, `coverage`, `signers`): a
project's threads list to the keys of its owner, a projectless thread to the
key that launched it.

Remote thread list/get services are authenticated, but v1 thread query
services do not require a dedicated service capability beyond signed
authorization. The local command still requires `remote.admin`.

## `ryeos remote thread-status`

Get one remote thread's detail.

```bash
ryeos remote thread-status --remote prod --thread-id T-abc123
```

Returns the same kind of thread detail as the remote's `/threads/{id}`
route: status, result, artifacts, and facets where available.

## `ryeos remote bundle-install`

Fetch a bundle from a remote node and stage it on this node.

```bash
ryeos remote bundle-install --remote prod --bundle-name knowledge
```

The call goes out as the caller under its stored delegation for the remote
(`ryeos remote delegate`); the delegation and the caller's grant on the target
must carry `ryeos.execute.service.bundle/export` and
`ryeos.execute.service.objects/get`. With no delegation it is refused with
`remote_delegation_missing`.

The remote exports bundle files as CAS object hashes. The caller fetches
every blob, verifies each against its export entry and the bundle's signed
manifest, and hands the tree to the node's staging area under a node-signed
staging record. Nothing is registered and the running node does not change.
The receipt says: `fetched and verified; staged; takes effect at the next
start by a signed operation`. `ryeos bundle list` shows the stage. The
operator applies it with `ryeos node bundle-staging apply --name <bundle>
--digest <tree digest>`, which queues a signed request that the node applies
at its next start. `ryeos bundle stage-clear` removes a stage nobody will
apply.

Failure modes (nothing is staged, and the temporary directory is removed):

- remote bundle export is empty or unauthorized
- a bundle of that name is already installed (`bundle_already_installed`,
  409)
- any required blob is missing or does not verify
- the bundle's signed manifest does not verify
- a staging cap would be passed

`ryeos pull` stages a published bundle the same way. Local `bundle
install/remove` require stopped-node authority.

## `ryeos remote vault-set`

Set a secret in the remote node vault.

```bash
ryeos remote vault-set --remote prod --name API_KEY --value "sk-..."
```

The value is sent in the signed HTTP request body. Production deployments
must use TLS; request signing authenticates and protects integrity but is
not transport encryption.

## `ryeos remote vault-list`

List secret names in the remote node vault.

```bash
ryeos remote vault-list --remote prod
```

## `ryeos remote vault-delete`

Delete a secret from the remote node vault.

```bash
ryeos remote vault-delete --remote prod --name API_KEY
```

## Troubleshooting

- **401/403 from target daemon**: the caller node key is not authorized
  on the remote, or the authorized-key scopes do not include the route's
  required capability.
- **signature/audience errors**: re-run `ryeos remote configure` with a
  verified `--expect-fingerprint` or `--descriptor`; the
  target node key or principal id may have changed.
- **push uses unexpected ignore rules**: re-run `ryeos remote configure`
  to refresh the cached remote ingest-ignore config.
- **remote execute applies no files**: check the JSON response's
  `project_applied` and `user_applied` sections and inspect clean-base
  guard errors.
