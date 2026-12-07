<!-- ryeos:signed:2026-12-06T22:49:35Z:a690265383f8d67db5cb963223e1f632be0e8eae63ea1de8367a35e204302b53:r0bd8rVcICpAxFGfa14gg76fz9NHl3t26CF7EUTtrWjgppdwOijnaNGtwO+XhgqE1cJSVupj+42fmoRpGjFSAQ==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
---
category: ryeos/core/node
tags: [node, init, setup, bundles, trust, publisher, ryeos-node]
version: "1.4.3"
description: >
  Operator initialization contract implemented by ryeos-node: keys,
  trust, bundle discovery, bundle planning, install, and post-init checks.
---

# Operator Init (`ryeos init`)

`ryeos init` is implemented by `ryeos-node` (`init::run_init`) and is
the authoritative path for operator-owned artifacts and installed bundle
registrations. The daemon must not substitute for it.

## Inputs

```bash
ryeos init [--source <dir>] [--app-root <dir>] [--trust-file <file>...] [--node-profile <name> --host-class <class>] [--operator-key <file>] [--node-key-password-file <path>]
```

Defaults are the bundle tree beside the running binary
(`<prefix>/share/ryeos`; `/usr/share/ryeos` for the package) for source and the XDG data dir
(`~/.local/share/ryeos`) for the app root, overridable via `--app-root`
or `RYEOS_APP_ROOT`. Every fresh initialization requires
`--node-profile <name>` to select a complete publisher-signed init profile from
`<source>/.ryeos/node/init/profiles/<name>.yaml`. Packaged installs use
`--node-profile standard --host-class local`; each lean distribution uses its exact
same-named profile. `--host-class <class>` names which of the profile's
declared host classes the node runs under (`local` on a host the operator
runs, with enforced isolation; `local_unconfined` on that host with no
sandbox, an explicit opt-out init never selects for you; `hosted` in a hosting
provider's container); the node holds that class's
signed capability floor and isolation lane, and keeps the class for life.
Neither selection is inferred from the bundles present in the source or from
what the host proves, and absence fails rather than manufacturing an implicit
default.

## Init sequence

1. Validate the bundle source directory exists.
2. Create the app-root layout (`<app_root>/.ryeos/{node,state,bundles,config}`).
3. Load-or-create the operator Ed25519 signing key, or take the key given
   with `--operator-key` (below).
4. Load-or-create the node Ed25519 signing key.
5. Initialize the signer registry under `<app_root>/.ryeos/node/trust/` and
   write the node-signed signer record for the operator key (the node key is
   the implicit root and needs no record).
6. Pin the official publisher key from hardcoded public key bytes.
7. Pin any additional `--trust-file` publisher docs (role publisher, space
   bundle).
8. Discover bundles in the source directory.
9. Build the bundle plan and verify manifest dependency policy.
10. If a node init profile was selected, verify its publisher signature, use
    its sorted `exact_bundles` as the prospective complete installed inventory,
    require every selected bundle to exist in the discovered source, validate
    every typed policy section, and refuse a conflict with an existing
    nonempty policy generation unless the explicit schema-cut flags were
    supplied.
11. Compose and admit the exact prospective source generation. An existing
    enforced policy must resolve and inspect its selected backend here even
    when ordinary test preflight is skipped.
12. Preflight-verify source bundles unless explicitly skipped by tests.
13. Install/replace selected bundles and remove registrations outside the
    prospective exact inventory under the same locked init. Installed bundle
    roots live beneath `<system>/.ryeos/bundles/<name>/`; signed registrations
    live beneath `<system>/.ryeos/node/bundles/`.
    Before selected-backend activation, resolve and inspect its exact completed
    staging tree.
14. Create/load the vault X25519 keypair.
15. When no generation exists, require the selected node init profile and
    publish all of its policies beneath
    `<system>/.ryeos/node/policies/`, signed by the node key. With an existing
    generation, an omitted selection preserves it and an explicit selection
    must be identical unless explicit replacement is selected. Init authors no
    implicit isolation, ingest-ignore, or other policy fallback. The
    `ingest_ignore` member carries its complete canonical pattern set; RyeOS
    adds only its separately documented structural snapshot floor. Materialize
    only the read-only sync view derived from the admitted generation.
16. Write the signed init-completion fence only after the intended bundle
    registration inventory and policy generation have completed. The prior
    fence is durably absent throughout every bundle/policy mutation. Daemon
    startup re-verifies it after the state lock and any interrupted per-bundle
    reconciliation, refusing partial crash results.
17. Reload trust and verify official publisher, user key, and node key
    are trusted.

The init report includes the app root, operator/node key fingerprints,
official publisher fingerprint, vault public-key fingerprint, and
installed bundle names. It also names the explicitly selected node init profile,
when present.

## An operator key you already hold

`--operator-key <file>` makes a key the operator already holds the node's
operator, instead of a key init creates. One key can drive several nodes this
way, each initialised with the same file.

- The file is an absolute path to an owner-only (mode 0600) PKCS#8 Ed25519
  key outside the app root. A path inside the app root is refused
  (`operator_key_inside_app_root`), as is a key equal to the node key
  (`operator_key_is_node_key`) or a node that already keeps a different
  operator key on its volume (`operator_key_conflicts_volume_key`).
- Init reads the PEM once (bounded, no symlink followed) and holds it in
  memory only. It signs the operator's signer record, the operator genesis,
  the init completion and the node's first capacity issuance, and seals a
  copy at the node's operator key path like a generated key. An interactive
  init seals it in a password slot, under the operator password it asks for.
  A non-interactive init seals it under the platform unlock source (a
  supplied-secret slot), and is refused where a non-interactive init is
  refused today (no unlock source, or the official-publisher profile). The
  plain PEM is never written under the app root; the init report says
  `operator_key: supplied`.
- Your file is left untouched. The report says it still exists as a plain
  file outside the node: move it to sealed storage or remove it, and know that
  a key that lay as plain text may survive in backups and snapshots.
- Later operator commands find the key the way every operator-side command
  does: the key named by `RYEOS_CLIENT_KEY` (or a command's `--signing-key`)
  first, then the sealed key on the node's volume. A named key that cannot be
  used is refused, never replaced by another, and it must be an active
  operator signer of the node. With nothing named, a node initialised with
  `--operator-key` signs with its sealed copy (under the operator password
  when it was sealed that way).
- `ryeos node doctor`'s `operator_key` row says where the key lives.
- A node's first capacity issuance is minted only by the init that creates
  the node's identity: the node key created then, no earlier completion
  record, and no state of an earlier identity. An existing node whose issuance
  is lost is refused with the retained-recovery code, whoever its operator is.
  Each node's issuance is bound to its own node key.
- **Limit:** one key on several nodes makes a compromise of that key a
  compromise of every one of them. Rotating it on one node would split it, so
  `ryeos node operator rotate` refuses a key that is not on the node's
  volume (`operator_rotation_off_volume_key`). Rotating a shared key across its nodes
  is not built yet; until it is, answer a compromised key by re-initialising
  each node under a new key.

## A password on the node's keys

`--node-key-password-file <path>` (or the interactive init's explicit offer,
which has no default and asks for the password twice at the terminal) adds a
person's unlock to the node's daemon keys. Opt-in only:

- The identity, authoring and vault keys are each sealed with a password slot
  beside their platform (`supplied_secret`) slot, both written in the same
  sealing when init creates the key. The platform slot stays, so unattended
  starts keep working. The same password goes on all three keys. The
  operator key is unchanged.
- The file is read exactly as a platform unlock file: an absolute path to a
  regular file the caller owns, mode exactly 0600, one link, not a link
  itself, outside the app root and so outside what a credential backup copies;
  it is read once, never put in the environment and never copied under the app
  root. A file that breaks a rule is refused `node_key_password_file_refused`
  with the source refusal's reason word.
- The password slot uses the same calibrated Argon2id parameters as the
  operator key's password slot. Init refuses a password under 12 characters
  (`node_key_password_too_short`) and one identical to the operator key's
  password given to the same init (`node_key_password_reuses_operator`), both
  before any key is written. A node that already holds a daemon key is
  refused (`node_key_password_existing_key`): an existing key cannot gain the
  slot.
- The class is unchanged: a key with a platform slot still reports
  `platform_held`, because the weaker slot decides. `ryeos node doctor`'s
  `key_classes` row and the capability report add `person_unlock: available`
  for each role whose key file has a password slot (`absent` otherwise).
- A node started without its platform source starts locked, and
  `ryeos node unlock` opens it with this password. A node without the slot
  refuses `node.unlock` with `node_unlock_no_password_slot` and is told to
  restart with its platform source.
- A key's protection is as strong as the weaker of the password and the
  platform source. The init output says so plainly: a node that loses both its
  platform source and this password cannot be recovered.

## Who the operator is

The node's operator is its configured operator key or an Active Operator-role
signer in the node's signer registry. A key linked to your operator identity
(a key link or a pinned principal record) is not the operator: a linked device
acts on its own grant. To give a key on another of your nodes operator
authority here, re-pin or re-issue the work under your operator key
(preferred), or register the key with `ryeos trust pin --role operator <key>`,
which gives that key full operator authority on this node.
A signer registered so that it can endorse is no exception: an Active
Operator-role signer is a full operator everywhere, and there is no narrower
endorsing key.
Only a signed act of the configured operator key, run on this node, makes a
key an Operator-role signer: `ryeos init`, `ryeos node operator rotate`, or
`ryeos trust pin --role operator <key>` (local-signer only). An Operator
signer never adds another one.

`ryeos node doctor` lists every Active Operator-role signer in its
`operator_signers` row, and its `retained_operator_owners` row lists the
retained sessions, requests, allocations and bindings whose pinning key is no
longer the operator, each with its cure; other retained owners fail closed
when used.
Two kinds of retained authority are not re-judged at use: a running
thread's callback capabilities last until the thread ends, and a guest
scratch area keeps the authority judged when it was issued.

## Official publisher trust

`ryeos init` pins the official publisher key without trusting any bundle
file. The compiled `OFFICIAL_PUBLISHER_PUBKEY` bytes must hash to the
compiled `OFFICIAL_PUBLISHER_FP`:

```text
c9d7301fba468b669d91a6000e9b6a4158c0e615dea4fe1f99906b8c9214bc28
```

Rotation requires a coordinated `ryeos` binary release. Development
bundles are signed with `.dev-keys/PUBLISHER_DEV.pem` and trusted with
`--trust-file .dev-keys/PUBLISHER_DEV_TRUST.toml`.

A packaged `PUBLISHER_TRUST.toml` is only a trust pointer. Its location beside
a bundle, package, or container never grants authority by itself. Additional
publishers enter the node trust store only through an explicit trust
choice:

- `ryeos init --trust-file <PUBLISHER_TRUST.toml>` pins a named publisher;
- on an existing node, `ryeos trust pin --from <PUBLISHER_TRUST.toml> --role
  publisher` pins one while the node is stopped;
- development/custom containers may opt in to their baked publisher set with
  `RYEOS_TRUST_BAKED_PUBLISHERS=1`; and
- the local source installer may opt in with `--trust-source-publishers`.

Persisted container nodes preserve their complete signed policy generation.
When a release intentionally cuts that policy schema or changes the image's
exact init-profile bundle inventory, the operator signs the offline operation
`node.reset.policy-generation`. It is applied from the image seed at the top of
the next startup, in one locked init transaction that aligns the prospective
exact bundle inventory and publishes the completion fence. The request names
the seed's measured digest, the node profile, the host class and the substrate
image digest, so it applies only on the image it was signed for. All other node
state is preserved. The retired variables `RYEOS_RESET_NODE_POLICY_GENERATION`
and `RYEOS_EXECUTION_HISTORY_SCHEMA_CUT` refuse the start when set: the
environment no longer changes node state.

An execution-history schema cut is the offline operation
`node.reset.execution-history` with the exact `from` and `to` runtime epochs
the startup refusal reports. It runs only when the retained database is
exactly `from` and the installed binary owns exactly `to`; every other pairing
refuses. Project HEADs, node identity, trust, vault and stable credential
profiles remain preserved. Rerunning it once the database is already `to`
reports `already_current`, changes nothing and inspects no history. A cut that
would retire history refuses with `execution_history_scopes_unretired` while a
process-scope obligation is unretired; start the node once so its recovery
retires it, stop it, then rerun the cut.

A startup does not re-seed a volume that is not fresh: when the installed
bundle generation is absent but the app root holds a node identity or a
completed init, the entrypoint refuses instead of initializing it again under
the image's profile. Signed offline operations on a hosted container are
described in `deploy/composition-images.md`.

A remote operator may sign only the offline operations the node's signed
profile delegates (`maintenance.remote_offline_operations`); every other
authority-bearing operation is refused `not_delegable`. Only the
`hosted-controller` profile delegates any: `node.external-execution.compose`,
`node.authorize-client`, `node.remote.pin` and `node.bundle.replace`. See
"Wiring a hosted node without a shell" in `remote/remote-operations.md`.

Release containers pass no packaged trust documents to `ryeos init`.
Development opt-ins trust every publisher document in the selected source
boundary, so use them only after independently verifying that source. The
loader validates each document's decoded key and fingerprint before pinning it,
and bundle preflight still fails closed when content is not signed by a pinned
publisher.

## Bundle discovery and planning

The source directory is scanned only for immediate child directories that
contain `.ryeos/`. Hidden directories and invalid bundle names are skipped;
there are no hardcoded bundle names. Planning checks provider/consumer
relationships, duplicate providers, cycles, and install order. Existing
installed bundles are atomically replaced with staging → swap and a
one-generation backup.

## Host setup: a standard node on a bare machine

The `standard` profile's capability floor names per-scope guarantees (limits,
quiescence, recovery and termination for each job's cgroup) that only a host
service can give, by delegating a writable cgroup subtree to the node. A daemon
started directly on a bare machine has no such subtree, so the profile refuses
to start it. Container deployments get the subtree from their runtime instead.

Once, after `ryeos init`, the account that will run the node associates it with
a native host service:

```bash
ryeos node host setup --confirm --node-memory-bytes <size> --node-processes <count> \
  --controller-reserve-bytes <size> --controller-oom-score-adj -500
```

The two values are the finite memory and task ceilings that enclose the node
and its jobs; the memory ceiling takes bytes or a unit (`8GiB`). Host setup runs its own administrator step (do not prefix it with
`sudo`). It never uses an administrator credential cached by an earlier command. At a terminal it may ask for the administrator password once, for this command; without a terminal (a script, a service, a worker) it never asks, and runs only if the host's rules allow the exact command without a password, otherwise failing at once with "a password is required". It elevates only an exact root-owned `ryeosd` that sits beside the
`ryeos` you ran, in a directory tree root owns and no one else can write: a
binary under a home prefix is refused. Install under a root-owned prefix (the
release installer's default `/usr/local`, or the distribution package) for a
node that runs this way. Afterwards `ryeos start`, `stop` and `status` go
through the service. `ryeos node host retire --confirm` removes the association
again; the node must be stopped first.

## What init does not do

`ryeos init` does not start the daemon and does not depend on it. Runtime
startup may repair daemon-local public identity, daemon config, vault
public key output, and local authorized-key entry, but only after
init-state verification succeeds. Init never authors an implicit policy
fallback or overwrites a different existing node-signed generation. Stopped
node policy changes use the typed `ryeos node policy-apply` boundary. See
[Execution Isolation](execution-isolation.md) for the isolation section's
complete accepted body.

When the current registry adds or removes a mandatory section, the predecessor
generation is intentionally undecodable and `policy-apply` cannot treat it as
current authority. Use the explicit stopped-node
`ryeos node reset policy-generation --node-profile <name> --host-class <class> --confirm` cutover
against the trusted packaged source. There is no implicit migration or
fallback. The cutover takes every section from the profile except those an
operator applied, which carry forward after they are checked under the new
schema; one that no longer validates refuses the cut by name until it is fixed
or named with `--reset-section`. On a node whose generation predates the
operator record, the cutover lists every section that differs from the
profile and needs each named with `--keep-section` or `--reset-section`.

A cutover whose `native_capacity` differs from the capacity issuance in force
amends the issuance in the same step. It refuses, before changing anything,
while an incarnation debit is outstanding or the account's image does not fit
the new policy; `ryeos node capacity reissue --reason "..."` settles the
account, then the cutover is rerun.

A node whose generation lacks a mandatory section does not start, and
`ryeos node doctor` reports `node_policy_section_missing` with the section's
name. The `event_storage` section is one such addition. Its replacement needs
no other choice on a node with the operator record, because a section the
installed generation lacks always comes from the profile:

```bash
ryeos node reset policy-generation --node-profile <name> --host-class <class> \
  --source <source> --reset-section event_storage --confirm
```

`--reset-section event_storage` states that choice explicitly; the cut takes
the profile's body without it too. `--keep-section event_storage` is refused,
because there is no installed section to keep. On a node without the record,
any other section that differs from the profile still needs its own choice.

The `ingest_ignore` schema-1 to schema-2 change is another such clean cut. Schema 1
only carried `additional_patterns`; schema 2 carries the complete canonical
`patterns` policy. During a package-source installation of this cut, use:

```bash
sudo scripts/pkg/install-local-direct.sh \
  --populate --all \
  --trust-source-publishers \
  --reset-node-policy-generation
```

The installer maps the installed bundle set to its exact signed node profile
and invokes the same explicit replacement boundary, passing through any
`--keep-section`/`--reset-section` choices. It preserves node, operator, and
vault identities, operator-applied policy sections, and all non-policy state. Do not use the reset
flag on a fresh node or a node whose generation is already current.

The `member` profile is the `standard` bundle set on a durable hosted node that
hosts members: its only host class is `hosted`, whose floor requires
`storage:durable_root`, so an ephemeral root is refused before any key is
created (`ryeos init --node-profile member --host-class hosted`). Sign-up is
enabled, and no member class ships yet. A profile whose `membership` section
declares a class is refused at policy compile unless every host class it
declares requires durable storage (`membership_requires_durable_storage`).

The `hosted-node`, `hosted-workflow` and `hosted-controller` profiles are
single-operator nodes, and their `ui_browser_sessions.session_scopes` give a
browser seat no `projects/add`, `projects/open` or `ryeos.read.project.live`:
a seat on a hosted node cannot register or open a host path, so its file reads
have no project root. Scopes naming bundles a profile does not install are
left out too. A node initialized from an earlier profile keeps its old scopes
until the same stopped-node cutover takes the profile's section; if an
operator applied `ui_browser_sessions`, name it with `--reset-section
ui_browser_sessions` to take the profile's body.
Browser sessions are held in daemon memory only, and the cutover runs on a
stopped node, so every session minted under the old scopes ends with that
stop; a session minted after the restart gets the trimmed scopes, and nothing
needs revoking. The cutover's restart counts against the node's capacity
incarnations like any start, so on a hosted node fold it into the next image
change rather than restarting for it alone.
