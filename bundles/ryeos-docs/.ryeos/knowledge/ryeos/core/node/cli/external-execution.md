<!-- ryeos:signed:2026-12-18T16:24:59Z:d7f47a8d8d684ba5ac4f0e13888f1deb99f4a396e1ef1c21198669b3708bae8f:ed25519.n62n9ZBv0fJIB3zmHiwpugGt6Sg1PBxgrD71IPbMJ0VTQroZe+HQGDd4hFDWj2TLfK8UsyvAaKJFaiX+98yQAA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea -->
---
category: ryeos/core/node/cli
tags: [reference, cli, external-execution]
version: "1.0.0"
description: >
  CLI reference: `node external-execution` and `external-content` verbs.
---

# External execution verbs

Part of the [CLI reference](../cli-reference.md).

### `ryeos node external-execution compose`

```bash
ryeos node external-execution compose --id <binding-id> --backend <backend> \
  --transport https --origin <https://host[:port]> --roots <roots.pem> \
  --account <label> --settings <file> --program <program.json> \
  --guest-runtime-manifest-hash <hash> \
  [--capacity-group <group>] [--runtime-qualification <file|none>] \
  [--limits <limits.json>] [--app-root <dir>] [--json]
ryeos node external-execution compose --id <binding-id> --backend <backend> \
  --transport file-relay --owner-workspace-id <id> --private-mailbox-parent <dir> \
  --account <label> --settings <file> --program <program.json> \
  --guest-runtime-manifest-hash <hash> [...same optional flags]
```

Composes, signs with the node identity and installs one external placement
binding under `.ryeos/node/external_execution/<id>.yaml` on a stopped node. It
holds the node state lock, so it refuses while the daemon runs. Artifact
identities (backend, supervisor, launcher, configuration adapter, connector)
and the settings schema digest come from the installed, verified bundles; an
unknown provider or backend, or an ambiguous installed generation, is refused.
The https origin must be a
canonical bare origin (lowercase ASCII host, no default port, no path, query,
fragment or userinfo, non-zero port) and `--roots` must hold only X.509
CERTIFICATE blocks. Every run names a fresh credential generation; provision
the provider secret next and then restart the node.

### `ryeos node external-execution snapshot-compose`

```bash
ryeos node external-execution snapshot-compose --id <binding-id> \
  (--binding <external-execution-id> | --backend <backend> --account <label> \
   --owner-id <owner> --roots <roots.pem>) \
  --provider-spec <snapshot-spec.json> --sandbox-group-id <sbg-...> \
  --region <region> --source-plan <starter|standard|pro> \
  [--contact-timeout-seconds <s>] [--maximum-bootstrap-lifetime-seconds <s>] \
  [--maximum-upload-bytes <n>] [--app-root <dir>] [--json]
```

Composes one node-signed `runtime_snapshot_production` binding on a stopped
node. Backend, account, owner and provider API trust roots come either from an
installed external-execution binding (`--binding`) or are stated together; the
adapter artifact comes from the installed bundles, and `--provider-spec` must
be the snapshot production spec the installed adapter declares. Every run names
a fresh credential generation: provision it with `provision-credential
--section runtime_snapshot_production`, then restart the node.

### `ryeos node external-execution snapshot-qualification-compose`

```bash
ryeos node external-execution snapshot-qualification-compose --id <binding-id> \
  --snapshot-binding <production-id> --provider-spec <provider-spec.json> \
  --verifier <restoration-verifier-hash> --launch-shape <file> \
  [--consumer-verifiers <file>] [--contact-timeout-seconds <s>] \
  [--delivery-timeout-seconds <s>] [--maximum-lifetime-seconds <s>] [--app-root <dir>] [--json]
```

Composes one `runtime_snapshot_qualification` binding anchored to an installed
production binding: it pins that binding's id and digest and reuses its
provider settings. `--launch-shape` is required: a JSON object stating the
shape every occurrence under the binding is created with, for example
`{"controller_transport": "https", "sandbox_network_policy": {"kind":
"allow_list", "hosts": ["controller.example"]}, "network_inputs": {"resolver":
{"source": "/etc/resolv.conf", "max_bytes": 65536, "required": true}, "hosts":
{"source": "/etc/hosts", "max_bytes": 65536, "required": true}}}` (an https shape
declares the resolver and hosts sources its launches capture, each with
`required`: a required source that is missing refuses the launch, an optional
one that is missing is recorded as absent and the resolver gets no bytes from
it; a relay shape declares none) or `{"controller_transport":
"relay", "sandbox_network_policy": {"kind": "deny_all"}}`. There is no default
shape; a composition without the file is refused naming the input. The
provider sandbox is created under that network policy, and a launch whose
shape differs is refused. `--consumer-verifiers` is a JSON object mapping
scenario id to a consumer verifier selection (`scenario_source_digest`,
`verifier_artifact_hash`, `archive_budget`), the output of the running node's
consumer qualification context derive. It uses the producer's credential.

### `ryeos node external-execution qualification-session-compose`

```bash
ryeos node external-execution qualification-session-compose --id <binding-id> \
  (--binding <external-execution-id> | --backend <backend> --account <label> \
   --owner-id <owner> --roots <roots.pem>) \
  --policy-ref <ref> --provider-declaration-id <id> \
  --runtime-manifest-hash <hash> [--guest-runtime-manifest-hash <hash>] \
  --runtime-member-sha256 <sha> --snapshot-id <snp-...> --plan <plan> \
  --region <region> --private-mailbox-parent <dir> [--capacity-group <group>] \
  [--limits <limits.json>] [--app-root <dir>] [--json]
```

Composes the qualification-only structured-session placement binding a
consumer qualification's Worker session is placed under, restored from the
provider snapshot `--snapshot-id`. Artifact identities come from the installed
bundles; every run names a fresh credential generation to provision.

### `ryeos node external-execution recompose`

```bash
ryeos node external-execution recompose [--binding <section>/<id>]... \
  [--consumer-verifiers <file>] [--dry-run] [--app-root <dir>] [--json]
```

Re-pins installed bindings to the installed bundles after a payload change, on
a stopped node. Without `--binding` it recomposes every binding whose pins the
`external_bindings` doctor row fails; a named binding is recomposed even when
coherent (to take new consumer selections, for example). The order is fixed:
`runtime_snapshot_production` bindings, then every
`runtime_snapshot_qualification` binding that names a recomposed producer (it
follows the producer's new digest), then `external_execution` bindings. Only
artifact identities change: adapter, supervisor and launcher generations,
restoration verifier, provider and snapshot specs, connector and configuration
adapter, and the producer digest a qualification pins. Every fact the operator
stated is carried, and so is the credential generation: the vault keys a
credential by signer, backend, account and generation, none of which a re-pin
changes, so no secret is provisioned again. An explicit compose still names a
fresh generation.

A qualification that selects consumer verifiers needs `--consumer-verifiers`
(the derive output); its scenario set is carried and each selection is taken
from the file. Refusals are typed and publish nothing:

| Code | Meaning |
|---|---|
| `recompose_artifact_not_installed` | nothing installed fills a pinned role (adapter, restoration verifier, consumer verifier, provider executables) |
| `recompose_settings_schema_changed` | the installed adapter declares another settings schema; restate the settings with `compose` |
| `recompose_consumer_verifiers_required` | a qualification to recompose selects consumer verifiers and no file was given |
| `recompose_consumer_selection_missing` | the file has no selection for a scenario the qualification selects |
| `recompose_binding_not_installed` | a named binding, or the producer a qualification names, is not installed |

A rerun converges: a re-pin that changes nothing publishes nothing. A
`binding_credential_absent` finding is listed, not recomposed. `--dry-run`
prints what would be recomposed. Hosted controllers accept
`node.external-execution.recompose` from their origin operator as a signed
offline operation, as they do `compose`. Recompose never waits on open work:
a qualification occurrence or bootstrap source keeps the generation it was
made under and is terminated through it; see
[Runtime Snapshots](runtime-snapshots.md).

A binding signed under a retired schema cannot be decoded, so recompose does
not re-pin it. It is skipped, never silently: the report lists every skipped id
under `stale_skipped` with the schema seen and the `retire` verb that clears
it (the banner marks each `SKIPPED`), and naming one with `--binding` or
recomposing a qualification whose producer is stale is refused with
`recompose_binding_stale`. Every other decode failure stays fatal.

### `ryeos node external-execution retire`

```bash
ryeos node external-execution retire <section>/<id> [--dry-run] \
  [--app-root <dir>] [--json]
```

Removes one installed binding that is signed under a retired schema, on a
stopped node, where `<section>` is `external_execution`,
`runtime_snapshot_production` or `runtime_snapshot_qualification`. It reads
the file, not a loaded snapshot, so it works when other commands cannot. It
verifies the file's signature (the current node must have signed it), refuses
a file whose signed schema is still admitted with `binding_not_retired_schema`
(retiring a live binding is a different, more dangerous operation that this
verb never performs), and removes the file atomically through the pinned
section directory. A missing id is refused with `retire_binding_not_installed`;
the id cannot name a path outside the section.

The report names the file, the retired schema, the signer and the secret
handle the binding carried, read from the signed body without decoding it
under the current shape. For `external_execution` schemas 17 to 19 and
`runtime_snapshot_production` schema 1 that is `backend`, `account` and the
`credential_generation` (status `credential`); for
`runtime_snapshot_qualification` schema 5 it is `none_carried`, because a
qualification uses its producer's credential. A document that lacks the
fields its schema promises reports `not_extractable`; nothing is guessed. The
credential is not carried to a replacement: compose the binding again, which
names a fresh generation, and provision it with `provision-credential`. The old
vault entry stays in place. `--dry-run` checks everything and removes nothing.
It is an authority-bearing offline operation, `node.external-execution.retire`;
no shipped profile delegates it to a remote signer.

### `ryeos node external-execution provision-credential`

```bash
ryeos node external-execution provision-credential --binding <binding-id> \
  [--secret-fd <fd>] [--app-root <dir>] [--json]
```

Stores the provider secret for an installed binding in the node vault. The
binding names the owner, generation, backend and account, so the operator
supplies only the secret, from stdin or an inherited sealed memfd
(`--secret-fd`). Provisioning is insert-only: the same secret again is a
no-op and a different secret for an existing generation is refused; a new
secret needs a newly composed binding. Reports never carry the secret or the
physical vault key.

### `ryeos external-content runtime-snapshot-run`

```bash
ryeos external-content runtime-snapshot-run '{"production_binding":"render-snapshot","qualification_binding":"render-snapshot-qualification","source":{"kind":"captured_product","witness_hash":"<witness>","witness_source":{"kind":"local_capture"}},"maximum_lifetime_seconds":600}'
```

Produces and qualifies one runtime snapshot on a running node through the
node's own services, in order: `bootstrap-runtime-source` (the node creates the
source sandbox, for a captured product or a bundle materialization),
`observe-bootstrap-runtime-source` until it runs, `produce-runtime-snapshot`
joined to that bootstrap operation, `observe-runtime-snapshot-readiness`,
`terminate-bootstrap-runtime-source`, `create-runtime-snapshot-qualification`,
`observe-runtime-snapshot-qualification` until the restored occurrence runs,
`verify-runtime-snapshot-qualification`, and
`terminate-runtime-snapshot-qualification` unless `keep_occurrence` is true
(the report then gives the occurrence's deadline from the qualification
binding's `maximum_lifetime_seconds` and the terminate verb).

Before any provider contact it refuses if `ryeos node doctor`'s binding check
fails either named binding. It keeps no state file: every step's operation id
derives from its coordinates, so rerunning the same input reads the node's
journals and continues. A step the node has not settled (an attempt pending,
quarantined, late or rejected) stops the run with `stopped` naming the step,
its phase and the read verb for its record; the run never repeats provider
contact. The provider credential is only the production binding's, in the node
vault.

`verify-runtime-snapshot-qualification` observes the restored occurrence first
and refuses with HTTP 409 `occurrence_not_running` (status `creating`,
`terminated`, `absent`, ...) before claiming its one verifier attempt, so a
verify against a sandbox the provider is still creating no longer spends it.
`produce-runtime-snapshot` still accepts a captured product with an
operator-named `source_occurrence_id` instead of a `bootstrap_operation_id`
until the external snapshot driver is retired.

