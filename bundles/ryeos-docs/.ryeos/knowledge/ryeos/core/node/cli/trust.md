<!-- ryeos:signed:2026-12-07T20:24:27Z:35f5526175fffa46c5fe532566bc6b264084130aa078c55c9bcac4e23b488ca9:Vem0PnZrpgFc7WMXYs4/I7UqgTOlNlFZqWzGMo7g+dL6oBGzx6Xnju2LZG0iFGct1rnZUoQ4e1qwf+xzMbEECA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
---
category: ryeos/core/node/cli
tags: [reference, cli, trust]
version: "1.0.0"
description: >
  CLI reference: pinning, scoping, retiring and revoking signers; principal records; project registrations; key rotation.
---

# Trust verbs

Part of the [CLI reference](../cli-reference.md).

## Trust verbs

The signer registry lives in `<app_root>/.ryeos/node/trust/`. See
[Signing and Trust](../signing.md) for roles, scopes and statuses.

| Verb | Effect |
|---|---|
| `ryeos trust pin --from <PUBLISHER_TRUST.toml> --role publisher\|operator\|project_author\|authoring [--project pid:v1:<owner>/<name>\|own:<name>]... [--space <space>] [--kind <kind>]` | Pin a signer with the given role and scope; project entries are owner+name identities, never paths |
| `ryeos trust scope <fp> [--space <space>] [--kind <kind>] [--project pid:v1:<owner>/<name>\|own:<name>]... [--any-project]` | Replace a signer's scope. Adding the project space needs `--project` or `--any-project`; leaving it drops the projects. For an authoring key it takes no flags and restores the authoring scope; endorsements, not scope, trust what it signs |
| `ryeos trust retire <fp>` | Retire a signer; it still verifies existing items |
| `ryeos trust revoke <fp>` | Revoke a signer; it verifies nothing and cannot be pinned again |
| `ryeos trust succeed --from <succession.toml> --old <fp>` | Apply a signed succession statement; the new key takes over the old record's role and scope and the old record is retired |
| `ryeos trust succession-statement --old-key <private key file> --old-fingerprint <hex> --new-key <PUBLISHER_TRUST.toml\|ed25519:<base64>> --out <file>` | Write the succession statement a publisher signs with the old key it holds; refuses when the key file's fingerprint is not the one named or `--out` exists; reads no node or operator key, needs no node; apply the file with `trust succeed`. A key is succeeded at most once: `succeed` refuses an old key that is not active with `trust_succession_old_key_not_active` |
| `ryeos bundle resign --source <dir> --signing-key <path> --fingerprint <hex> --registry-root <dir> [--registry-root <dir>]... --registry-publisher fp:<hex> [--registry-publisher fp:<hex>]... [--consent-count <n>]` | Re-sign every item of a bundle source tree and rebuild its manifest under a replacement publisher key. The key comes only from the explicit absolute `--signing-key` path (mode 0600, not inside any node's `.ryeos/node` or `.ryeos/bundles`); a key whose fingerprint is not the one named is refused with nothing written. The key file is opened after one consent that names the exact items to be signed: its password at the terminal, or with no terminal `--consent-count <n>` equal to the number of items. It reads no node: each `--registry-root` supplies kind schemas and parsers, and its `PUBLISHER_TRUST.toml` at the root, as publish writes it, is the trust for them: naming a registry root trusts the publisher in its own PUBLISHER_TRUST.toml for this signing only, and runs the named roots' signed parsers as you. `--registry-publisher fp:<hex>` (repeatable) names each root's publisher and is required for every root other than the official publisher's, which needs none; a root whose publisher is not named is refused `bundle_resign_registry_publisher_unbound`, a named publisher that is the publisher of no root `bundle_resign_registry_publisher_matches_no_root`, and a PUBLISHER_TRUST.toml whose public_key does not hash to its fingerprint `bundle_resign_registry_publisher_key_mismatch`, all before the signing key is loaded or any parser starts. It writes the source tree and, in the source's parent directory, a `.<name>.publish-staging` directory and `.publisher-locks/`. A source inside, holding or beside a node's state or installed bundles is refused `bundle_resign_source_in_node_state` |
| `ryeos trust list` | List signer records (read-only) |
| `ryeos trust show --fingerprint <hex>` | Show one signer record and its key events (read-only) |

`list` and `show` work on a running or stopped node. The five mutating
verbs are signed offline operations (`node.trust.pin`, `node.trust.scope`,
`node.trust.retire`, `node.trust.revoke`, `node.trust.succeed`; local signer
only). On a running node they refuse with `node_running_trust_change`; cure
by stopping the node, or by `ryeos node offline-operation submit --stop`
(a stop is its own scope, `ryeos.execute.service.offline-operations/stop`,
separate from queueing; the node's local operator needs no grant for it).
Each change appends a node-signed, hash-chained key event under
`<app_root>/.ryeos/node/trust/events/`.

### The development key on a node that holds official bundles

The repository's development publisher key (`741a8bc6…`) has a published private half, so anyone can sign with it. A node whose profile or an installed bundle verifies under an official publisher key (current or retired) is mixed if it also trusts a known-public key: anything signed with the public key would load beside the official set. That is refused with `known_public_trust_in_mixed_node` at `ryeos init` (a `--trust-file` naming the key beside an official-signed profile or bundle), at every start, by a `ryeos trust pin` of the key on such a node, and by `ryeos node doctor`, whose `known_public_trust` row fails and names the key. A development node, signed under the development key, with bundles of your own or of a third party beside it, is not refused; doctor's `known_public_trust` row warns, with the key's label, that anything signed with the public key loads beside those bundles. A retired known-public key is refused the same way until a build refuses every new registration under a retired signer; doctor then warns instead, until the key is revoked. Initialise an official-signed set without the development trust file; on a node that keeps state, replace its dev-signed bundles with official-signed ones, then retire and revoke the key.

### Principal records

A principal record names the keys that act for one principal: a root key plus a
hash-chained list of signed events that add, retire and revoke keys. A node
pins a record with `ryeos trust principal pin` and withdraws it with
`ryeos trust principal unpin`; both are signed offline operations that refuse on
a running node.

| Verb | Effect |
|---|---|
| `ryeos trust principal add-key --record <file> --key <new key file> --signer-key <active key file> --out <file>` | Write the record with one more key. The new key and an active key of the principal both sign the same event, the new key first |
| `ryeos trust principal add-key request --record <file> --key <new key file> --signer fp:<hex> --out <file>` | Where the new key is: sign, as the new key, a request to join, and write the half-signed request |
| `ryeos trust principal add-key complete --record <file> --request <file> --signer-key <active key file> --out <file>` | Where an active key is: check the request, sign as the signer and write the extended record |
| `ryeos trust principal retire-key --record <file> --subject fp:<hex> --signer-key <active key file> --out <file>` | Write the record with one key retired: it stops signing; its past statements this node held at the retire stand (and any the record vouches) |
| `ryeos trust principal revoke-key --record <file> --subject fp:<hex> --signer-key <active key file> --out <file>` | Write the record with one key revoked: its statements stand only if vouched |

These verbs read the record you name, write the extended record to `--out`
(atomic, mode 0644, never over `--record`) and touch no node. Apply the result
with `ryeos trust principal pin --record <out> --expect-head <digest>`; the verb
prints that command with the new head digest.

When `ryeos trust principal pin` applies a record that retires a key, the node
writes a node-signed holdings record for that key under
`.ryeos/node/trust/principal-key-holdings/`: the digests of the content it then
holds signed by the key (its registered bundles' files, the publication
attestations behind its active bundle selection, and the endorsements it stores
by the key). From then on a statement by the retired key stands on this node
only when its digest is in that record or the principal record vouches it;
anything else, such as content signed with the key after the retire, is refused
with `principal_key_retired_unheld`. A holdings record already present is kept
when the record is pinned again. A retired key with no holdings record (one
retired before this release) stands only where vouched: with the node stopped,
pin its record again to record what the node holds now, or vouch the exact
digests that should stand. Doctor's `principal_keys_retired_holdings` row lists
each retired key and whether its holdings record is present and verifies.

Every signature goes through the wallet under the principal-event signing
domain, which is step-up: the password is asked again for each signature, even
while the agent is unlocked. The prompt names the principal, the event kind and
number, the key the event is about and the key that signs. For `retire-key` and
`revoke-key` it also says when the subject is the root key and when the signer
would be left as the only active key. No verb reads a key file itself, and the
agent's journal records the digest of each event it signed.

**Adding a key from a second device.** An `add_key` carries two signatures over
one event digest: the new key proves its holder chose to join, and an active key
admits it after seeing which key that is. When the keys are on different
devices, nothing private travels:

1. On the new device: `ryeos trust principal add-key request --record <record>
   --key <new key file> --signer fp:<active key> --out request.json`. It signs as
   the new key and writes the half-signed request.
2. Carry `request.json` and the current record to a device that holds an active
   key: `ryeos trust principal add-key complete --record <record> --request
   request.json --signer-key <active key file> --out extended.json`.
3. Pin `extended.json` on each node with `ryeos trust principal pin`.

When both key files are on one device, `add-key` with `--key` and `--signer-key`
does both signatures in one command.

Each verb refuses before any signature, with a typed code: the record does not
verify (`principal_record_*`); the request is not the record's next event
(`principal_event_stale`, build the request again); the request is for another
principal (`principal_event_principal_mismatch`); the request was changed after
the new key signed it (`principal_event_request_tampered`); the new key's public
key does not hash to the subject (`principal_event_subject_key_mismatch`); the
signer is unknown, not active, or the subject itself
(`principal_event_signer_unknown`, `principal_event_signer_not_active`,
`principal_event_signer_is_subject`); the key given does not match the signer
the request names (`principal_event_signer_key_mismatch`); the key is already in
the record (`principal_event_key_already_present`); a retire names a key that is
not active (`principal_event_subject_not_active`); a revoke names a key that is
already revoked (`principal_event_subject_already_revoked`); the subject is not
in the record (`principal_event_subject_unknown`); and `--out` is the `--record`
file, a link, or inside an app root's `.ryeos/node`
(`principal_event_out_refused`). The extended record is verified again before
`--out` is written, so a record that does not verify is never written.
`vouch` events are not authored by these verbs.

A key added this way is owned by the principal, which a grant does not give: a
grant gives scopes, not ownership. Until a node pins the extended record
(`ryeos trust principal pin`), the added key does not act for the same owner
there: pinning the record is the only way a second key joins its owner.

### Project registrations

| Verb | Effect |
|---|---|
| `ryeos project register <path> [--name <name>] [--owner pid:v1:<hex>]` | Register a live checkout under `pid:v1:<owner>/<name>`. The checkout's `.ryeos/manifest.yaml` must carry the name (its top-level `name:`), and `--name` defaults to it and must equal it. The owner defaults to the node's operator and is never the node key or the authoring key |
| `ryeos project unregister <path> [--name <name>] [--owner pid:v1:<hex>]` | Remove the checkout from the registration; the record is deleted when no checkout remains. A checkout that no longer exists is unregistered by naming `--name` |

Both are signed offline operations (`node.project.register`,
`node.project.unregister`; local signer only) and refuse on a running node with
`node_running_trust_change`. A path that is `/`, the node app root, an ancestor
of it or inside it is refused. Each registration is a node-signed record at
`<app_root>/.ryeos/node/projects/pid-v1-<hex>/<name>.yaml` listing the canonical
checkout paths. Refusal codes: `project_manifest_missing`, `project_manifest_name_missing`,
`project_manifest_name_invalid`, `project_name_mismatch`,
`project_name_required`, `project_owner_is_node_key`,
`project_owner_is_authoring_key`.

### Applying a published result to your checkout

`ryeos project apply <project-name> <base-snapshot-hash> <result-snapshot-hash> [--checkout <path>]`
writes a published result into a registered checkout of yours. The base is the
snapshot the result was authored against and the result is the snapshot it
produced. On a running node, service `project/apply-published`; it needs the
live-project-write capability and its own execute capability.

- The checkout is taken from your own registration of the project (name it with
  `--checkout` when you registered several); a path is never accepted from the
  request. A project registered by anyone else, or not at all, is refused the
  same way. The registered checkout must still declare the project's name.
- The result must be the project's published head or an ancestor of it, and the
  base an ancestor of the result.
- **Only the paths the result changes are checked.** A file you edited that the
  result does not touch stays as it is and never blocks the apply. A path the
  result changes must still equal the base (or already equal the result); a
  path the result adds must not exist (or already equal the result); a path
  inside a secret or node-owned control root is refused.
- **Nothing is merged.** If any path conflicts, nothing is written and the
  answer lists every conflicting path with a reason: `drifted` (you changed it),
  `missing` (you removed it), `blocks_new_file` (a different file is already
  there), `not_regular` (not a plain file, or a parent is a link),
  `protected_path`. The list names at most 256 paths and carries the total and
  a `truncated` flag. Move or commit those changes and apply again.
- It is crash-safe and repeatable: the apply stages, backs up and swaps under
  the same lock, journal and rollback as `ryeos remote pull`, an interrupted
  apply must be recovered before another starts (`project_apply_recovery_required`),
  and applying the same result again changes nothing.
- A second result that touches paths the first already changed conflicts on
  those paths until you commit the first.

`ryeos remote pull` uses the same apply and now also checks only the paths the
result changes.

A registration is what lets a live checkout state its project identity: a run
launched from a registered checkout, by the registering owner holding
`ryeos.write.project.live`, whose tree still declares the name, states
`pid:v1:<owner>/<name>`. Registration matters only for signers scoped to specific
projects; an unscoped signer is trusted in every checkout. See
[Signing and Trust](../signing.md).

#### Owner+name trust cut (epoch 143 operator note)

The epoch 143 build keyed project trust and pushed heads by `fp:<owner>/<name>`;
epoch 144 replaces the key owner with a principal (see the epoch 144 note above).

Before installing it, on the old build, run `ryeos trust list` on every node
and re-scope any signer record that lists project paths, for example
`ryeos trust scope <fp> --space bundle --any-project` for a key that should
sign bundles only. Such a record is otherwise refused by name after the
install (only that signer; the node still starts).

After installing, on a stopped node:

1. `ryeos node reset execution-history --include-project-heads --confirm
   --schema-cut-from <N-1> --schema-cut-to <N>`, then `ryeos node
   allow-restart` and `ryeos start`. Heads keyed by path are retired; pushed
   heads are keyed `projects/<owner>/<sha256(name)>/head`.
2. Make sure each project that uses scoped signers, pushed heads or remote bindings
   has a `.ryeos/manifest.yaml` whose `name:` is its project name.
3. `ryeos project register <checkout>` for each checkout a scoped signer must
   be trusted in.
4. Re-bind remote projects (`ryeos remote bind-project ...`): a binding now
   records the declared name, and every push, execute and sync re-reads the
   checkout's declaration and refuses a mismatch (`project_name_mismatch`).
5. Re-push heads, and re-make standing endorsements with `ryeos endorse
   --standing ...` (endorsements made before the cut are refused by name).
6. `ryeos node doctor`: `signer_records_refused` should list nothing; review
   `unscoped_project_signers` and `endorsements_covering_nothing`.

A stable project identity string (`{site}:{path}`) still appears in execution
records; it is a locator, not authority.

### Key files and `ryeos key import`

Every private key ryeos writes is a `ryeos/key-file/v1` file: a clear header
(format, algorithm, public key, an opaque role label), the seed encrypted once
under a random data key with the header as associated data, and one or more
unlock slots that each wrap that data key. A `password` slot derives its key
from a password with Argon2id (version 0x13; 64 MiB, 3 passes, 4 lanes by
default, a 16-byte salt; the slot carries the full parameter set. Memory, passes
or lanes below that is refused `key_file_kdf_below_floor`, and above 4 GiB, 64
passes or 64 lanes `key_file_kdf_above_ceiling`, before any memory is
allocated). A `supplied_secret` slot wraps the data key under
a key derived from a random 256-bit secret the node is given. An unknown format
is refused `key_file_format_unknown`, an unknown kdf id `key_file_kdf_unknown`,
and a file whose header, slot list or slot parameters were changed fails to
open. A slot kind this build cannot use is skipped; the file is refused only
when no slot opens it.

Every reader opens a key through one loader. A plain PEM, or a plain vault key
line, at a key path is refused `key_file_plain_refused` and never read. The one
exception is the public development key: the signing tools admit a plain PEM
only when its fingerprint is in the compiled known-public list.

| Verb | Effect |
|---|---|
| `ryeos key import <path> --slot password\|supplied_secret [--slot ...] [--password-file <file>] [--secret-file <file>] [--role <label>] [--out <path>] [--app-root <dir>]` | Turn a plain private key (a PEM, or a vault key line) into a key file, in place unless `--out` is named. The fingerprint and principal id are unchanged. A `password` slot reads the first line of `--password-file`; a `supplied_secret` slot uses the 64 hex digits in `--secret-file` when given, otherwise makes a random secret and prints it once. Run with the node stopped; a node that holds its state lock is refused `node_running_key_import`. |

A key file opens only with an explicit unlock (a password, a supplied secret, or
none, which leaves it locked and refused `key_file_locked`). A key that lay as
plain text may survive in backups and snapshots: rotate it where that matters.

### Key rotation

| Verb | Effect |
|---|---|
| `ryeos node operator rotate [--json]` | Stage a new operator key, record the succession from the old key, re-issue the operator grant, install the genesis signed by the new key and reseal the init completion; the command then installs the new private key and the old key is retired |
| `ryeos node authoring rotate [--json]` | Stage a new authoring key and record the succession; the new key keeps the old key's scope |

Both are signed offline operations (`node.operator.rotate`,
`node.authoring.rotate`; local signer only; the operator one is applied alone).
They refuse on a running node with `node_running_trust_change`. See
[Identity Model](../identity-model.md#key-lifecycle) for what each does and the
refusal codes.

