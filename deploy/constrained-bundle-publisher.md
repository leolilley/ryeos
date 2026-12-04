# Constrained bundle publisher

The release-authority node calls a separately composed publisher over eight
purpose-owned HTTP operations. The publisher owns the private publisher key;
the release-authority daemon never does.

The server router is `ryeos_api::publisher_server::router`. Compose it with a
`LocalConstrainedPublisherAuthority`, an explicit publisher signer loaded from
a secret path outside the application and project roots, the shared/imported
publication CAS, and the current closed-mutation and release-evidence proof
authorities. There is deliberately no generic signing route.

## Required process configuration

- Read the publisher signing key from an explicit secret-mounted path. Do not
  generate a key at startup and do not fall back to the node or operator key.
  The key file is owned by the node's account with mode exactly 0600.
- Read a high-entropy bearer from an explicit secret-mounted file and pass its
  contents to `PublisherServerState::new`. Do not put it in a URL. The bearer
  file is owned by the node's account with mode exactly 0600.
- Bind plain HTTP only to a loopback address. For a remote release-authority,
  terminate HTTPS with authenticated infrastructure in front of the loopback
  listener and expose no other route from this process.
- Install the publisher executable in an administrator-owned directory
  hierarchy: the file and every directory above it owned by root and not
  writable by group or others, so the node's account cannot replace the
  measured bytes.
- The publisher's `--cas-root` is always the node's own
  `<app_root>/.ryeos/state/objects`. The publisher and the daemon share that one
  CAS; it is never a separately chosen directory.

### Declaring the publisher to host setup

On a supervised node the publisher runs as a second host service beside the
node. Declare it to `ryeos node host setup --confirm` with all five publisher
flags, or with none of them. The publisher program itself is never declared:
it is always the `ryeos-bundle-publisher` installed beside the node's own
binaries, in their administrator-owned directory, and each binary that checks
or launches it looks beside itself.

```sh
ryeos node host setup --confirm \
  --node-memory-bytes <BYTES> --node-processes <COUNT> \
  --controller-reserve-bytes <BYTES> --controller-oom-score-adj -500 \
  --publisher-key /secure/publisher/key.pem \
  --publisher-bearer-file /secure/publisher/bearer \
  --publisher-policy /secure/publisher/policy.json \
  --publisher-bundle-release-root /secure/publisher/bundle-release \
  --publisher-bind 127.0.0.1:7411
```

Before it elevates, host setup checks, as the node's account, that every
declared path lies outside every registered project checkout; that the key and
bearer are node-owned 0600 files; that the publisher beside its binaries sits
in an administrator-owned hierarchy; that the applied `bundle_publication` section's
`official` catalog names the key's fingerprint and the executable's measured
bytes; and that the prepared policy file is exactly the one derived from that
catalog. The administrator half re-checks the paths (absolute, normalized, no
control characters or quotes), the loopback bind and the publisher beside its
own daemon image, records the declaration in the administrator-owned host
association, and installs the node service and the publisher service both or
neither. `ryeos node host retire` removes both.

The publisher service starts and stops with the node: `ryeos start` brings it
up before the daemon, `ryeos stop` brings it down after the daemon, and a
supervisor relaunch of the daemon leaves it running. It runs the declared
executable from its administrator-owned hierarchy under the node's account
with an empty environment.

The daemon receives exactly two publisher launch arguments from host setup,
`--bundle-publisher-bind` and `--bundle-publisher-bearer-file`, and derives
the publisher's base URL from the loopback bind. Nothing about the publisher
is read from the daemon's environment or its app root. Its node policy pins
the expected publisher fingerprint independently, and at each start the
daemon repeats the catalog and prepared-policy checks against its loaded node
policy and refuses to start on a mismatch.

The publisher runs under the node's account only while it holds the
development key. The daemon shares that account and can read the key file, so
the publisher is then a process boundary, not a key boundary. Before any other
key is placed in a publisher, it must run under a separate account whose key
file the daemon cannot read.

The only accepted paths are:

- `POST /v1/bundle-recipe/authorize-build`
- `POST /v1/bundle-recipe/authorize-capture`
- `POST /v1/bundle-tree/sign`
- `POST /v1/bundle-generation/authorize`
- `POST /v1/substrate-release/authorize`
- `POST /v1/substrate-core/authorize-recipe`
- `POST /v1/substrate-build/authorize-recipe`
- `POST /v1/bundle-catalog/authorize-successor`

Every request must use `Authorization: Bearer …`, is limited to 256 KiB, is
decoded through a current strict request schema, and is validated before the
authority runs. Unknown paths are not routed. Publisher errors do not create a
second signing surface: callers receive an unsuccessful response and must not
infer or manufacture an attestation.

The recipe operation accepts only `catalog_namespace`,
`bundle_publication_policy_section_digest`, `trust_epoch`, and the closed
`release_input` plan. It rejects Core, unsupported inputs and mismatched policy
coordinates. The publisher constructs a fixed Config template with exact build
parameters and bounded product allowances; callers cannot supply Config bytes,
graph refs, output paths, capabilities or arbitrary signing payloads. The returned
signed Config and its exact blob/body hashes are not execution admission or proof
that a source snapshot exists. Normal signature/trust, retained-source, payload
ownership and product admission checks remain mandatory.

The publisher HTTP API is a closed authorization/signing boundary; it does not
execute release work. The authenticated
`service:bundle-release/submit` call (or, for a catalog's first release,
`service:bundle-release/bootstrap`) asynchronously starts the outer canonical
publish (or bootstrap) Graph under normal RyeOS project admission and returns an operation
coordinate. Downstream build and capture stages resolve the caller's exact
pushed source snapshot, materialize that immutable generation into a private
temporary workspace, and overlay only the publisher-authorized signed recipe
for the pinned Graph being dispatched through normal project-context
admission. These are stage-level source and recipe checks, not a property of
the initial submit call; the workspace lives for dispatch and is not a durable
workspace or mutable checkout.

Capture is a second, separately authorized execution. The daemon re-resolves
the same pushed snapshot, validates the publisher materialization result and
signed manifest, requests a capture recipe for those exact coordinates, runs
the pinned capture Graph against a private recipe-overlaid materialization,
and checks that the captured witness names the publisher-authorized tree.
Neither the authorization endpoint nor this wiring proves that deployment
configuration is present or that a release has passed acceptance. Calibration,
measured policy, publisher process/key custody, complete catalog bootstrap,
and end-to-end publication and consumer activation remain separate gates.

The `ryeos-bundle-publisher` binary is a standalone deployment artifact, not a
signed bundle payload and not part of the general node or substrate image. A
`release-authority` local package install places an identity-equivalent copy at
`/usr/bin/ryeos-bundle-publisher` for `authority-measure`; it does not start the
key-bearing service. The separately operated service must run the exact bytes
measured into policy. Its startup measures `/proc/self/exe` and refuses to
serve unless both the closed-operation definition and executable digest match
that policy. It may be a sidecar on the release-authority host or a separately
deployed service; consumers and the bundle-source node do not receive its
executable or key merely because they install publication policy. The
publisher copy is a host-scoped deployment artifact: installing a different
node bundle set on the same host neither installs nor removes it. Removing or
upgrading the standalone service requires its own process/service-manager
lifecycle and must not be inferred from one app root's selected bundle set.

The binary accepts `--publisher-key`, `--bearer-file`, `--cas-root`,
`--policy`, and `--bundle-release-root`, and defaults to `127.0.0.1:7411`.
`--bundle-release-root` names an installed `bundle-release` bundle tree whose
signed payload ownership Config, signed by the catalog publisher key, bounds the
payloads and Cargo features of every Core seed recipe the publisher signs. The strict JSON policy pins the catalog namespace,
catalog publisher fingerprint, bundle-publication policy digest and trust epoch; qualification signer public
key, policy, verifier definition and artifact identities, and required claims;
and publisher-tool definition and artifact identities. Unknown fields are
rejected. Before measuring its executable, opening its CAS, or binding a listener,
the process requires the loaded publisher signing key to match the policy's exact
catalog publisher fingerprint. It then constructs `LocalConstrainedPublisherAuthority`
and binds only after every input validates.

The standalone measurement mode is available for an operator to preview the
identity of an installed publisher executable. It loads no signing key or
bearer, opens no CAS, and starts no listener:

```sh
ryeos-bundle-publisher \
  --measure-tool /usr/bin/ryeos-bundle-publisher
```

The authority-measure service performs the policy-authoring measurement itself
from the final installed path; it does not accept these hashes from its caller.
At normal startup the publisher measures its own resolved executable and refuses
to bind unless both identities match the resulting policy. The measured identity
is over exact executable bytes, not its pathname: copies on the authority and
publisher hosts must therefore be byte-identical. Measuring a workspace candidate
and later installing a different build is invalid; install the selected candidate
first and measure the resulting durable path.

The policy schema is `ryeos.standalone_bundle_publisher_policy.v2`. Its portable,
native, Core-seed, and substrate qualification verifier refs must be pairwise
distinct; sharing any verifier across those authority domains is rejected. Public keys
are JSON arrays of exactly 32 Ed25519 bytes. The qualification policy source
and verifier artifact identity use their existing strict current wire forms;
operators should export those admitted objects rather than reconstructing
them. The CAS directory is descriptor-pinned before the key-bearing listener
starts.

## Provision measured authority before publishing

All shipped initialization profiles start with `bundle_publication.catalogs: []`.
This explicitly authorizes no catalogs. There is no default development key,
placeholder digest, automatic trust-on-first-use, or inferred verifier identity.
Installing the release-authority profile alone does not enable publication.

Before initialization, obtain the publisher's public trust document through an
authenticated operator channel and verify its fingerprint out of band. Pin it
on every release, bundle-source and consumer node using the existing
`ryeos init --trust-file /secure/PUBLISHER_TRUST.toml` option alongside that
node's source, profile and substrate arguments. A fingerprint in the publication
policy does not install or authorize a public key; the key must independently
exist in the node TrustStore. Do not use the repository development key for a
production publisher or copy its private key into any node.

Prepare an operator-owned YAML section containing `schema: 2` and the exact
catalog entries defined by `BundleCatalogPolicy` in
`crates/engine/ryeos-node-runtime/src/node_policy/sections/bundle_publication.rs`.
Obtain qualification policy source, verifier definition and launch-artifact
identities from the admitted release environment, not from source-file hashes.
Pin the actual qualification signer public key/fingerprint, publisher fingerprint,
publisher-tool definition/artifact identity, required claims and nonzero trust
epoch. These values are deployment-specific and cannot be supplied by the source
repository. A managed-runtime inference artifact is not a native verifier.

The release-authority node can compose those qualification pins from exact
retained testimony while directly observing the installed publisher tool:

```sh
ryeos execute service:bundle-release/authority-measure --no-stream '{
  "calibration_run_attestation_hash":"<NODE_SIGNED_CALIBRATION_RUN>",
  "project_path":"/absolute/path/to/clean/ryeos/source",
  "catalog_namespace":"official",
  "publisher_fingerprint":"<PINNED_PUBLISHER_FINGERPRINT>",
  "authorized_uploaders":["<RELEASE_NODE_FINGERPRINT>"],
  "trust_epoch":1,
  "portable_qualification_owner_principal":"<PORTABLE_CAPTURE_OWNER_FINGERPRINT>",
  "portable_qualification_attestation_hash":"<RETAINED_PORTABLE_QUALIFICATION>",
  "native_qualification_owner_principal":"<NATIVE_CAPTURE_OWNER_FINGERPRINT>",
  "native_qualification_attestation_hash":"<RETAINED_NATIVE_QUALIFICATION>",
  "substrate_qualification_owner_principal":"<SUBSTRATE_CAPTURE_OWNER_FINGERPRINT>",
  "substrate_qualification_attestation_hash":"<RETAINED_SUBSTRATE_QUALIFICATION_ATTESTATION>",
  "core_seed_qualification_owner_principal":"<CORE_SEED_CAPTURE_OWNER_FINGERPRINT>",
  "core_seed_qualification_attestation_hash":"<RETAINED_CORE_SEED_QUALIFICATION_ATTESTATION>",
  "substrate_build_witness_hash":"<RETAINED_SUBSTRATE_PRODUCT_WITNESS>",
  "substrate_build_signer_fingerprint":"<PINNED_SUBSTRATE_BUILD_NODE_FINGERPRINT>",
  "publisher_executable_path":"/usr/bin/ryeos-bundle-publisher"
}'
```

The service descriptor-pins and measures the exact publisher executable path;
caller-provided hashes are never accepted as publisher identity. It also
re-admits the retained, node-signed qualifications against the
currently installed signed policy, verifier definition, launch artifact and
claims. It independently re-admits portable, native-binary and substrate
qualification testimony, and requires the portable, native-bundle, Core-seed,
and substrate verifiers to be pairwise distinct. Their exact closed claims are
`portable_bundle_release_checks_v1`, `native_bundle_release_checks_v1`,
`substrate_core_seed_checks_v1`, and `substrate_release_checks_v1`; native-bundle qualification never
authorizes a substrate release. The exact substrate build witness is also
verified under its separately pinned build-node key; transport, product
capture, qualification, and publisher authority are not conflated. It returns a complete reviewable
`bundle_publication_policy` candidate
and its canonical section digest. It does not install the candidate, alter CAS
state, or grant authority. Review the namespace, publisher, uploader and epoch,
then apply those exact bytes through the stopped-node policy boundary.

Each catalog must also specify `authorized_uploaders`: a sorted, unique list of
the release **node** public-key fingerprints permitted to upload and publish
already-signed catalog content. An empty list permits no writes. The publisher
fingerprint is not implicitly an uploader. Keep the publisher's private key
exclusively in the constrained publisher; do not install it as a release-node
identity. Authorize each uploader separately for the bundle-source service
capabilities it needs. Both service-capability admission and catalog-specific
uploader policy are required. A release submission's caller needs its own
release-service capabilities, not the publisher key or the release node key.

Upload sessions remain owned by the actual authenticated uploader. A different
uploader cannot resume that session, even when both are allowed by catalog policy.
Catalog/set/generation signatures are always checked against the independent
publisher identity; transport permission never grants signing authority.

Use the same complete section on the release, bundle-source and consumer nodes:
the section digest binds the evidence, so independently different catalog lists
are not interchangeable. With each node stopped, install it using the existing
operator-authorized policy boundary:

```sh
ryeos node policy-apply bundle_publication /secure/bundle-publication.yaml --app-root /data/app
```

Derive the standalone publisher's policy from those same bytes using its
read-only preparation mode (no signing key, CAS access or listener required):

```sh
ryeos-bundle-publisher --prepare-policy /secure/bundle-publication.yaml --catalog-namespace official
```

Capture that JSON as the publisher's `--policy` input. Preparation validates
the typed section and derives its canonical digest; it does not establish that
the operator's measurements are trustworthy. Normal publication still verifies
the actual evidence against every pin. Test a complete release in the admitted
environment before enabling production consumers. Rotate measured authority
through explicit stopped-node policy changes and an updated publisher policy.

For development, declare the publisher to host setup as above: it runs on a
loopback port under the node's account and shares the node's CAS. Production
deployment should put key custody in a dedicated service account
or hardware-backed signer while keeping this exact typed API.
