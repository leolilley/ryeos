<!-- ryeos:signed:2026-12-07T19:03:16Z:3f501b3f9f646b208dba3e1525381679d22686eb4b64a273dbe8e436d11898ee:kvPM2oxyq7/bp7cmOrIxZlvfgSBa7YDNuLi/0v7MaPa/EP6dQE4uCN54JQkufPHXx1UW1+Cy79kb9Y7y4KwkAg==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
---
category: ryeos/core/node/cli
tags: [reference, cli, trust]
version: "1.0.0"
description: >
  CLI reference: pinning, scoping, retiring and revoking signers; project registrations; key rotation.
---

# Trust verbs

Part of the [CLI reference](../cli-reference.md).

## Trust verbs

The signer registry lives in `<app_root>/.ryeos/node/trust/`. See
[Signing and Trust](../signing.md) for roles, scopes and statuses.

| Verb | Effect |
|---|---|
| `ryeos trust pin (--from <PUBLISHER_TRUST.toml> \| --key <base64>) --publisher fp:<hex> --role publisher\|operator\|project_author\|authoring [--project pid:v1:<owner>/<name>\|own:<name>]... [--space <space>] [--kind <kind>] [--namespace <segment>]... [--runtime-authority <namespace>:<kind>]... [--restart]` | Pin a signer with the given role and scope. A publisher pin needs at least one `--namespace`: the bundle-id first segments you decide this publisher may supply (no wildcard); `--runtime-authority` grants it runtime authority per namespace, and none is granted unless named. A bundle outside that is refused at install. `--publisher` is the fingerprint you expect the key to have, obtained from the signer out of band; the pin is refused (`trust_pin_fingerprint_mismatch`) and nothing is signed unless the key hashes to it. On a stopped node it applies now; on a running node it is signed with the operator key and queued for the next restart (publisher role, bundle space only), and `--restart` also queues `node.allow-restart`. Project entries are owner+name identities, never paths |
| `ryeos trust scope <fp> [--space <space>] [--kind <kind>] [--project pid:v1:<owner>/<name>\|own:<name>]... [--any-project] [--namespace <segment>]... [--runtime-authority <namespace>:<kind>]...` | Replace a signer's scope. `--namespace` and `--runtime-authority` replace a publisher's claims and grants, so give every one it should keep; left out, the current ones stay. This is how a publisher is widened to a new namespace. Adding the project space needs `--project` or `--any-project`; leaving it drops the projects. For an authoring key it takes no flags and restores the authoring scope; endorsements, not scope, trust what it signs |
| `ryeos trust release-namespace <fp> --segment <segment>` | Release one bundle namespace from a publisher record, whatever its state. A retired or revoked publisher keeps its claims, and a fresh pin of another key is refused those segments (`bundle_namespace_claimed_by_other`); this recorded, explicit act is the only way a claim ends. Refused with `trust_namespace_not_held` when the record does not claim the segment. The record's state does not change |
| `ryeos trust retire <fp>` | Retire a signer; it still verifies existing items |
| `ryeos trust revoke <fp>` | Revoke a signer; it verifies nothing and cannot be pinned again |
| `ryeos trust succeed --from <succession.toml> --old <fp>` | Apply a signed succession statement; the new key takes over the old record's role and scope and the old record is retired |
| `ryeos trust succession-statement --old-key <private key file> --old-fingerprint <hex> --new-key <PUBLISHER_TRUST.toml\|ed25519:<base64>> --out <file>` | Write the succession statement a publisher signs with the old key it holds; refuses when the key file's fingerprint is not the one named or `--out` exists; reads no node or operator key, needs no node; apply the file with `trust succeed`. A key is succeeded at most once: `succeed` refuses an old key that is not active with `trust_succession_old_key_not_active` |
| `ryeos bundle resign --source <dir> --signing-key <path> --fingerprint <hex> --registry-root <dir> [--registry-root <dir>]... --registry-publisher fp:<hex> [--registry-publisher fp:<hex>]...` | Re-sign every item of a bundle source tree and rebuild its manifest under a replacement publisher key. The key comes only from the explicit absolute `--signing-key` path (mode 0600, not inside any node's `.ryeos/node` or `.ryeos/bundles`); a key whose fingerprint is not the one named is refused with nothing written. It reads no node: each `--registry-root` supplies kind schemas and parsers, and its `PUBLISHER_TRUST.toml` at the root, as publish writes it, is the trust for them: naming a registry root trusts the publisher in its own PUBLISHER_TRUST.toml for this signing only, and runs the named roots' signed parsers as you. `--registry-publisher fp:<hex>` (repeatable) names each root's publisher and is required for every root other than the official publisher's, which needs none; a root whose publisher is not named is refused `bundle_resign_registry_publisher_unbound`, a named publisher that is the publisher of no root `bundle_resign_registry_publisher_matches_no_root`, and a PUBLISHER_TRUST.toml whose public_key does not hash to its fingerprint `bundle_resign_registry_publisher_key_mismatch`, all before the signing key is loaded or any parser starts. It writes the source tree and, in the source's parent directory, a `.<name>.publish-staging` directory and `.publisher-locks/`. A source inside, holding or beside a node's state or installed bundles is refused `bundle_resign_source_in_node_state` |
| `ryeos trust list` | List signer records (read-only) |
| `ryeos trust show --fingerprint <hex>` | Show one signer record and its key events (read-only) |

Refusals of these verbs, with what each means and the cure:

- `trust_scope_invalid`: the scope asks for something inconsistent, such as adding the project space without `--project` or `--any-project`, or `--project` without the project space. Correct the flags.
- `bundle_namespace_claimed_by_other`: the segment is already claimed by another publisher's record, whatever its state; a segment has one publisher on a node. Choose another segment, or release it from the holder with `ryeos trust release-namespace`.
- `trust_namespace_not_held`: the record does not claim the segment you asked to release, so there is nothing to do. Check `ryeos trust show`.
- `trust_signer_superseded`: the signer was succeeded and its retired record keeps its namespaces only as history. Change the successor's pin with `ryeos trust scope <successor> ...` instead.
- `trust_pin_narrows_installed`: the change would remove a namespace or runtime authority that installed bundles use. Remove those bundles first, or keep every namespace and grant they use.

`list` and `show` work on a running or stopped node. The six mutating
verbs are signed offline operations (`node.trust.pin`, `node.trust.scope`,
`node.trust.release-namespace`,
`node.trust.retire`, `node.trust.revoke`, `node.trust.succeed`; local signer
only). On a running node every verb but `pin` refuses with `node_running_trust_change`; `pin` queues instead. Cure
by stopping the node, or by `ryeos node offline-operation submit --stop`
(a stop is its own scope, `ryeos.execute.service.offline-operations/stop`,
separate from queueing; the node's local operator needs no grant for it).
Each change appends a node-signed, hash-chained key event under
`<app_root>/.ryeos/node/trust/events/`.

### The development key on a node that holds official bundles

The repository's development publisher key (`741a8bc6…`) has a published private half, so anyone can sign with it. A node whose profile or an installed bundle verifies under an official publisher key (current or retired) is mixed if it also trusts a known-public key: anything signed with the public key would load beside the official set. That is refused with `known_public_trust_in_mixed_node` at `ryeos init` (a `--trust-file` naming the key beside an official-signed profile or bundle), at every start, by a `ryeos trust pin` of the key on such a node, and by `ryeos node doctor`, whose `known_public_trust` row fails and names the key. A development node, signed under the development key, with bundles of your own or of a third party beside it, is not refused; doctor's `known_public_trust` row warns, with the key's label, that anything signed with the public key loads beside those bundles. A retired known-public key is refused the same way until a build refuses every new registration under a retired signer; doctor then warns instead, until the key is revoked. Initialise an official-signed set without the development trust file; on a node that keeps state, replace its dev-signed bundles with official-signed ones, then retire and revoke the key.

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

