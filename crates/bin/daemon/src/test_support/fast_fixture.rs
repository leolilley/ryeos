//! Fast, deterministic fixture for ryeosd integration tests.
//!
//! Drop-in replacement for the daemon's real `` path
//! using fixed keys + a fixed signing timestamp so the produced state
//! is **byte-stable across runs of the fixture**.
//!
//! ## What is byte-stable
//!
//! After [`populate_initialized_state_with_profile`] returns, the following files
//! have identical bytes across every run of the fixture:
//!
//!   * `<state>/.ryeos/node/identity/private_key.pem`   (deterministic Ed25519)
//!   * `<state>/.ryeos/node/identity/public-identity.json`
//!   * `<state>/.ryeos/node/substrate-identity.json`
//!   * `<state>/.ryeos/node/vault/private_key.pem`      (deterministic X25519)
//!   * `<state>/.ryeos/node/vault/public_key.pem`
//!   * `<user>/.ryeos/node/operator/signing/private_key.pem`
//!   * `<state>/.ryeos/node/trust/signers/<fp>.yaml` node-signed registry records
//!     for the publisher and operator keys (the node key is the implicit root)
//!
//! Determinism is achieved by signing all fixture-authored content with
//! [`FAST_FIXTURE_TIME`] via `lillux::signature::sign_content_at` and
//! `NodeIdentity::write_public_identity_at`.
//!
//! ## Differences from `ryeosd::bootstrap::init`
//!
//! The fast fixture is structurally a **superset** of `init`:
//!
//!   * **Adds** publisher self-trust: tests sign their own bundle /
//!     directive / route content with `FastFixture::publisher`, and the
//!     daemon's trust store needs that key pinned. Real `init` doesn't
//!     pin publisher keys — the operator does that via `ryeos trust pin`.
//!   * **Adds** system-bundle signer trust (via
//!     `super::populate_trusted_keys`): without this the daemon refuses
//!     to load `node:engine/kinds/...` items in the core bundle and
//!     bootstrap aborts. Real `init` doesn't seed this either; the
//!     operator pins the platform author key manually or via the
//!     standard install flow.
//!   * The harness writes `<state>/.ryeos/node/config.yaml` after selecting
//!     the exact temporary UDS path and bind. Those paths vary across
//!     runs and are outside the fixture's byte-stability assertions.
//!
//! ## Three-key role split
//!
//! Mirrors the locked publisher / user / node split:
//!
//!   * [`FastFixture::publisher`] — signs test bundle / directive /
//!     route content. Most tests use this.
//!   * [`FastFixture::node`]      — daemon's persistent identity.
//!     Signs daemon-state artifacts (e.g. authorized-key files).
//!   * [`FastFixture::user`]      — operator's persistent identity.
//!     Signs HTTP requests when the test exercises authenticated routes.
//!
//! Plus an X25519 vault keypair distinct from all Ed25519 keys (so node
//! key rotation doesn't brick the vault) — see [`vault_secret_key`].

use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use base64::Engine as _;
use lillux::crypto::Ed25519SigningKey;

use ryeos_engine::AI_DIR;

/// Fixed signing timestamp used by all fixture-authored content.
/// Every call to `sign_content_at` / `write_public_identity_at` in this
/// module passes this value so the output is byte-identical across runs.
pub const FAST_FIXTURE_TIME: &str = "2026-01-01T00:00:00Z";

/// Deterministic publisher signing key. Used for signing test bundle
/// content (directives, routes, providers, …). Bytes pattern: `[42; 32]`.
pub fn publisher_signing_key() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[42u8; 32])
}

/// Deterministic node signing key — separate domain from publisher per
/// the locked three-key role split. Bytes pattern: `[43; 32]`.
pub fn node_signing_key() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[43u8; 32])
}

/// Deterministic user signing key. Bytes pattern: `[44; 32]`.
pub fn user_signing_key() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[44u8; 32])
}

/// Deterministic authoring signing key. Bytes pattern: `[46; 32]`.
pub fn authoring_signing_key() -> Ed25519SigningKey {
    Ed25519SigningKey::from_seed(&[46u8; 32])
}

/// Deterministic X25519 vault secret. Distinct from the Ed25519 keys
/// above so node-key rotation doesn't brick the vault. Bytes
/// pattern: `[45; 32]`.
pub fn vault_secret_key() -> lillux::vault::VaultSecretKey {
    lillux::vault::VaultSecretKey::from_bytes([45u8; 32])
}

/// Bundle of deterministic test keys returned by
/// [`populate_initialized_state_with_profile`]. Tests use `fixture.publisher` to
/// sign their own bundle/directive content.
pub struct FastFixture {
    pub publisher: Ed25519SigningKey,
    pub node: Ed25519SigningKey,
    pub user: Ed25519SigningKey,
    /// The key the daemon signs runtime-authored items with. Pinned with the
    /// authoring role and the default scope, which admits no kind.
    pub authoring: Ed25519SigningKey,
    pub vault: lillux::vault::VaultSecretKey,
}

/// The workflow bundles layered over Core by the Standard composition.
const WORKFLOW_BUNDLES: &[&str] = &["knowledge", "directive", "graph", "ryeos-docs"];

/// The node init profiles, under a bundle source's or a node's AI directory.
/// Named as one literal path so a search for it finds every reader.
const INIT_PROFILES: &str = "node/init/profiles";

/// The bundles an authored node init profile selects: its `exact_bundles`
/// list, read from the shipped profile. The profile is the one source of which
/// bundles a composition carries, so no bundle id is typed here.
fn authored_exact_bundles(profile: &str) -> Result<Vec<String>> {
    let source = super::workspace_root()
        .join("bundles")
        .join(AI_DIR)
        .join(INIT_PROFILES)
        .join(format!("{profile}.yaml"));
    let raw = fs::read_to_string(&source)
        .with_context(|| format!("read node init profile {}", source.display()))?;
    let document: serde_json::Value =
        serde_yaml::from_str(&lillux::signature::strip_signature_lines(&raw))
            .with_context(|| format!("parse node init profile {}", source.display()))?;
    document
        .get("exact_bundles")
        .and_then(serde_json::Value::as_array)
        .with_context(|| format!("node init profile {profile} has no exact_bundles list"))?
        .iter()
        .map(|name| {
            name.as_str()
                .map(str::to_owned)
                .context("exact_bundles entry is not a name")
        })
        .collect()
}

#[derive(Clone, Copy)]
pub enum FastFixtureProfile {
    Core,
    CoreScheduling,
    CoreKnowledge,
    Standard,
    StandardCentralAuth,
    Development,
    /// The Development composition initialized under its `hosted` host
    /// class, the trusted process-group lane a hosting provider runs. The
    /// default Development fixture runs `local`, whose enforced isolation
    /// refuses `sessions:trusted_process_group`.
    DevelopmentHosted,
    /// The Standard composition initialized under its `local` host class, the
    /// namespace sandbox with enforced filesystem isolation. The default
    /// fixtures run `local_unconfined`, whose isolation is disabled and which
    /// refuses a realization-member command. A test opts in to this one.
    StandardLocal,
    /// The shipped `release-authority` composition: Core, the bundle-release
    /// bundle and the bundles its release graphs run.
    ReleaseAuthority,
    /// The shipped `bundle-source` composition: Core and the bundle-source
    /// bundle.
    BundleSource,
    /// Any shipped profile, named by its file stem, initialized under the
    /// named host class it declares. Its bundles are its own `exact_bundles`.
    Authored {
        name: &'static str,
        host_class: &'static str,
    },
}

impl FastFixtureProfile {
    pub(super) fn name(self) -> &'static str {
        match self {
            Self::Core => "core",
            Self::CoreScheduling => "core-scheduling",
            Self::CoreKnowledge => "core-knowledge",
            Self::Standard | Self::StandardLocal => "standard",
            Self::StandardCentralAuth => "standard-central-auth",
            Self::Development | Self::DevelopmentHosted => "development",
            Self::ReleaseAuthority => "release-authority",
            Self::BundleSource => "bundle-source",
            Self::Authored { name, .. } => name,
        }
    }

    pub(super) fn exact_bundles(self) -> Result<Vec<String>> {
        let owned = |names: &[&str]| names.iter().map(|name| (*name).to_owned()).collect();
        match self {
            Self::Core => Ok(owned(&["core", "node-profiles"])),
            Self::CoreScheduling => Ok(owned(&["core", "node-profiles", "scheduling"])),
            Self::CoreKnowledge => Ok(owned(&["core", "knowledge", "node-profiles"])),
            Self::Standard
            | Self::StandardLocal
            | Self::StandardCentralAuth
            | Self::Development
            | Self::DevelopmentHosted
            | Self::ReleaseAuthority
            | Self::BundleSource
            | Self::Authored { .. } => authored_exact_bundles(self.name()),
        }
    }

    /// The host class this fixture initializes the profile under, from the
    /// classes the profile declares.
    fn host_class<'a>(self, declared: impl IntoIterator<Item = &'a str>) -> Result<&'static str> {
        let declared: Vec<&str> = declared.into_iter().collect();
        match self {
            Self::DevelopmentHosted => {
                anyhow::ensure!(
                    declared.contains(&"hosted"),
                    "profile {} declares no hosted host class; it declares {}",
                    self.name(),
                    declared.join(", ")
                );
                Ok("hosted")
            }
            Self::StandardLocal => {
                anyhow::ensure!(
                    declared.contains(&"local"),
                    "profile {} declares no local host class; it declares {}",
                    self.name(),
                    declared.join(", ")
                );
                Ok("local")
            }
            Self::Authored { name, host_class } => {
                anyhow::ensure!(
                    declared.contains(&host_class),
                    "profile {name} declares no {host_class} host class; it declares {}",
                    declared.join(", ")
                );
                Ok(host_class)
            }
            _ => fixture_host_class(declared),
        }
    }
}

/// Verify every authored profile member is registered to its exact prepared
/// bundle root after caller fixtures have been installed.
///
/// A registration outside the authored inventory is admitted only when it
/// names a synthetic test bundle (one with no published bundle of that name
/// in the workspace), as written by [`register_fixture_bundle`],
/// [`register_presigned_fixture_bundle`] or [`register_config_fixture_bundle`].
/// A published bundle the selected profile does not include is refused, so a
/// test cannot silently run a composition no authored profile selects.
///
/// `root_override` names one bundle whose registration is bound to the given
/// root instead of the workspace's published copy: its record is validated
/// against that root's own signed record body, not skipped.
pub fn validate_profile_bundle_records(
    state_path: &Path,
    fixture: &FastFixture,
    profile: FastFixtureProfile,
    root_override: Option<(&str, &Path)>,
) -> Result<()> {
    let expected = profile.exact_bundles()?;
    let records = state_path.join(AI_DIR).join("node/bundles");
    let expected_names = expected
        .iter()
        .map(|name| format!("{name}.yaml"))
        .collect::<std::collections::BTreeSet<_>>();
    let mut observed_names = std::collections::BTreeSet::new();
    for entry in fs::read_dir(&records).with_context(|| {
        format!(
            "enumerate selected profile bundle registrations at {}",
            records.display()
        )
    })? {
        anyhow::ensure!(
            observed_names.len() < 4096,
            "selected profile registration directory exceeds its bounded entry count"
        );
        let entry = entry?;
        let name = entry.file_name();
        let name = name
            .as_os_str()
            .to_str()
            .context("selected profile bundle registration name is not UTF-8")?
            .to_owned();
        let metadata = fs::symlink_metadata(entry.path())?;
        anyhow::ensure!(
            metadata.file_type().is_file(),
            "selected profile registration entry {name} is not a regular non-symlink file"
        );
        anyhow::ensure!(
            observed_names.insert(name.clone()),
            "selected profile registration directory contains duplicate entry {name}"
        );
    }
    let missing = expected_names
        .difference(&observed_names)
        .cloned()
        .collect::<Vec<_>>();
    anyhow::ensure!(
        missing.is_empty(),
        "selected profile registration inventory lacks authored members {missing:?}"
    );
    for extra in observed_names.difference(&expected_names) {
        let bundle_name = extra
            .strip_suffix(".yaml")
            .with_context(|| format!("bundle registration entry {extra} is not a YAML record"))?;
        let published = super::workspace_root().join("bundles").join(bundle_name);
        anyhow::ensure!(
            !published.exists(),
            "published bundle {bundle_name} is registered but the selected profile does not include it"
        );
    }
    for bundle_name in &expected {
        let root = if bundle_name == "core" {
            state_path.join(AI_DIR).join("bundles/core")
        } else if bundle_name == "node-profiles" {
            // The fixture installs its own copy beside core, like a real node.
            state_path.join(AI_DIR).join("bundles/node-profiles")
        } else if let Some((_, root)) = root_override.filter(|(name, _)| name == bundle_name) {
            root.to_path_buf()
        } else {
            super::workspace_root().join("bundles").join(bundle_name)
        };
        let root = root
            .canonicalize()
            .with_context(|| format!("resolve selected profile bundle {bundle_name}"))?;
        let body = node_bundle_record_body(bundle_name, &root)?;
        let expected_signed =
            lillux::signature::sign_content_at(&body, &fixture.node, "#", None, FAST_FIXTURE_TIME);
        let record = records.join(format!("{bundle_name}.yaml"));
        let metadata = fs::symlink_metadata(&record)
            .with_context(|| format!("read selected profile registration {bundle_name}"))?;
        anyhow::ensure!(
            metadata.file_type().is_file(),
            "selected profile registration {bundle_name} is not a regular non-symlink file"
        );
        anyhow::ensure!(
            fs::read(&record)? == expected_signed.as_bytes(),
            "selected profile registration {bundle_name} does not bind its expected bundle root"
        );
    }
    Ok(())
}

impl FastFixture {
    pub fn publisher_fp(&self) -> String {
        lillux::signature::compute_fingerprint(&self.publisher.public_key())
    }
    pub fn node_fp(&self) -> String {
        lillux::signature::compute_fingerprint(&self.node.public_key())
    }
    pub fn user_fp(&self) -> String {
        lillux::signature::compute_fingerprint(&self.user.public_key())
    }
    pub fn authoring_fp(&self) -> String {
        lillux::signature::compute_fingerprint(&self.authoring.public_key())
    }
    pub fn site_id(&self) -> String {
        format!("site:{}", self.node_fp())
    }
}

/// Install one executable into a synthetic test bundle with the same complete
/// provenance chain required from published bundles: installed bytes, CAS
/// blob, canonical ItemSource object and signed sidecar, source-manifest
/// object, and signed manifest ref. Repeated calls extend the existing
/// manifest only when it is signed by the same fixture authority.
///
/// Returns the canonical path-style binary ref for use in runtime or handler
/// descriptors.
pub fn install_signed_bundle_binary(
    bundle_root: &Path,
    binary_name: &str,
    bytes: &[u8],
    signer: &Ed25519SigningKey,
) -> Result<String> {
    anyhow::ensure!(
        !binary_name.is_empty()
            && Path::new(binary_name)
                .file_name()
                .and_then(|name| name.to_str())
                == Some(binary_name),
        "synthetic bundle binary name must be one safe path segment"
    );

    let triple = env!("RYEOSD_HOST_TRIPLE");
    let ai_dir = bundle_root.join(AI_DIR);
    let binary_path = ai_dir.join("bin").join(triple).join(binary_name);
    fs::create_dir_all(
        binary_path
            .parent()
            .context("synthetic binary path has no parent")?,
    )?;
    fs::write(&binary_path, bytes)
        .with_context(|| format!("write synthetic binary {}", binary_path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&binary_path, fs::Permissions::from_mode(0o755))?;
    }

    let cas = lillux::cas::CasStore::new(ai_dir.join("objects"));
    let expected_content_hash = lillux::sha256_hex(bytes);
    let content_blob_hash = cas.store_blob(bytes)?;
    anyhow::ensure!(
        content_blob_hash == expected_content_hash,
        "fixture CAS returned {content_blob_hash} for bytes hashing to {expected_content_hash}"
    );

    let item_ref = format!("bin/{triple}/{binary_name}");
    let item_source = serde_json::json!({
        "kind": "item_source",
        "item_ref": item_ref,
        "content_blob_hash": content_blob_hash,
        "integrity": format!("sha256:{content_blob_hash}"),
        "signature_info": null,
        "mode": 0o755,
    });
    let item_source_hash = cas.store_object(&item_source)?;
    let sidecar_body = lillux::cas::canonical_json(&item_source)?;
    let signed_sidecar =
        lillux::signature::sign_content_at(&sidecar_body, signer, "#", None, FAST_FIXTURE_TIME);
    fs::write(
        binary_path.with_file_name(format!("{binary_name}.item_source.json")),
        signed_sidecar,
    )?;

    let manifest_ref_path = ai_dir.join("refs").join("bundles").join("manifest");
    let signer_key = signer.public_key();
    let signer_fingerprint = lillux::signature::compute_fingerprint(&signer_key);
    let mut item_source_hashes = match fs::read_to_string(&manifest_ref_path) {
        Ok(signed_ref) => {
            let verified = ryeos_engine::executor_resolution::verify_signed_executor_manifest_ref(
                &signed_ref,
                |candidate| {
                    (candidate == signer_fingerprint.as_str()).then_some(signer_key.clone())
                },
                ryeos_engine::resolution::TrustClass::TrustedBundle,
            )?;
            anyhow::ensure!(
                verified.signer_fingerprint == signer_fingerprint,
                "existing synthetic executor manifest has the wrong signer"
            );
            let manifest = cas.get_object(&verified.manifest_hash)?.with_context(|| {
                format!(
                    "synthetic source manifest {} is missing from CAS",
                    verified.manifest_hash
                )
            })?;
            ryeos_engine::executor_resolution::verify_executor_manifest_object(
                &manifest,
                &verified.manifest_hash,
            )?
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            std::collections::HashMap::new()
        }
        Err(error) => return Err(error.into()),
    };
    item_source_hashes.insert(item_ref.clone(), item_source_hash);

    let manifest = serde_json::json!({
        "kind": "source_manifest",
        "item_source_hashes": item_source_hashes,
    });
    let manifest_hash = cas.store_object(&manifest)?;
    let ref_body = format!(
        "{}\n{manifest_hash}\n",
        ryeos_engine::executor_resolution::EXECUTOR_MANIFEST_REF_DOMAIN
    );
    let signed_ref =
        lillux::signature::sign_content_at(&ref_body, signer, "#", None, FAST_FIXTURE_TIME);
    fs::create_dir_all(
        manifest_ref_path
            .parent()
            .context("synthetic manifest ref has no parent")?,
    )?;
    fs::write(&manifest_ref_path, signed_ref)?;

    Ok(item_ref)
}

/// Pre-populate `state_path` with everything
/// `bootstrap::init` would produce, using deterministic keys.
///
/// After this returns the daemon can boot without running node initialization:
/// node identity, vault keypair, layout dirs, user signing key, and
/// signer registry records are all in place.
///
/// What it writes:
///
/// ```text
/// <state>/.ryeos/node/identity/private_key.pem            (deterministic node Ed25519)
/// <state>/.ryeos/node/policies/*.yaml                    (complete node-signed generation)
/// <state>/.ryeos/node/vault/private_key.pem               (deterministic vault X25519)
/// <state>/.ryeos/node/vault/public_key.pem
/// <state>/.ryeos/node/auth/authorized_keys/               (empty dir)
/// <state>/.ryeos/state/objects/                           (empty dir)
/// <state>/.ryeos/state/locators/                          (empty dir)
/// <state>/.ryeos/state/refs/                              (empty dir)
/// <state>/.ryeos/state/recovery/thread-projection/        (empty dir)
/// <state>/.ryeos/node/operator/signing/private_key.pem      (deterministic operator Ed25519)
/// <state>/.ryeos/node/trust/signers/<publisher_fp>.yaml   (node-signed signer record)
/// <state>/.ryeos/node/trust/signers/<user_fp>.yaml        (node-signed signer record)
/// ```
///
/// Populate fast-fixture state and node policies from an explicit authored
/// profile. Bundle registration remains a separate caller-owned step.
pub fn populate_initialized_state_with_profile(
    state_path: &Path,
    _home_dir: &Path,
    profile: FastFixtureProfile,
) -> Result<FastFixture> {
    populate_initialized_state_with_profile_and_identities(
        state_path,
        _home_dir,
        node_signing_key(),
        user_signing_key(),
        profile,
    )
}

pub fn populate_initialized_state_with_profile_and_identities(
    state_path: &Path,
    _home_dir: &Path,
    node: Ed25519SigningKey,
    user: Ed25519SigningKey,
    profile: FastFixtureProfile,
) -> Result<FastFixture> {
    let publisher = publisher_signing_key();
    let authoring = authoring_signing_key();
    let vault = vault_secret_key();

    // ── Layout dirs (mirrors bootstrap::create_directory_layout) ──
    for d in [
        state_path
            .join(AI_DIR)
            .join("node")
            .join("auth")
            .join("authorized_keys"),
        state_path.join(AI_DIR).join("node").join("vault"),
        state_path.join(AI_DIR).join("node").join("identity"),
        state_path.join(AI_DIR).join("state").join("objects"),
        state_path.join(AI_DIR).join("state").join("locators"),
        state_path.join(AI_DIR).join("state").join("refs"),
        state_path
            .join(AI_DIR)
            .join("node")
            .join("operator")
            .join("signing"),
    ] {
        fs::create_dir_all(&d).with_context(|| format!("create {}", d.display()))?;
    }
    let runtime_state_path = state_path.join(AI_DIR).join("state");
    let runtime_state = lillux::PinnedDirectory::open_or_create(&runtime_state_path)
        .context("pin fast-fixture runtime-state directory")?;
    let recovery = runtime_state
        .open_or_create_child(std::ffi::OsStr::new("recovery"), 0o700)
        .context("create fast-fixture recovery authority")?;
    recovery
        .open_or_create_child(std::ffi::OsStr::new("thread-projection"), 0o700)
        .context("create fast-fixture thread-projection recovery authority")?;

    // Init completion binds the immutable substrate coordinate and selected
    // composition profile, matching the authored policy generation below.
    let substrate = ryeos_node::SubstrateIdentity::new(
        fixture_substrate_digest()?,
        1,
        Some(profile.name().to_owned()),
        Some(fixture_host_class_of_profile(profile)?.to_owned()),
    )
    .context("construct fast-fixture substrate identity")?;
    let substrate_path = state_path.join(AI_DIR).join("node/substrate-identity.json");
    lillux::atomic_write(&substrate_path, &serde_json::to_vec_pretty(&substrate)?)
        .with_context(|| format!("write {}", substrate_path.display()))?;

    // ── Node Ed25519 identity ──
    let node_identity_dir = state_path.join(AI_DIR).join("node").join("identity");
    write_pem_signing_key(&node_identity_dir.join("private_key.pem"), &node)
        .context("write node signing key")?;

    // Public identity doc — read by the `tool:ryeos/core/identity/public_key`
    // tool. Daemon startup itself doesn't need this file (it loads the
    // private key directly), but tests that exercise the public_key tool
    // would otherwise see a null result. Mirrors what
    // `bootstrap::init` writes after generating the node key.
    let public_identity_path = node_identity_dir.join("public-identity.json");
    ryeos_node_runtime::identity::NodeIdentity::load(&node_identity_dir.join("private_key.pem"))
        .context("re-load node identity to write public doc")?
        .write_public_identity_at(&public_identity_path, FAST_FIXTURE_TIME)
        .context("write node public identity")?;

    // Mirror first publication from the explicitly selected init profile.
    materialize_seed_node_policy_generation(state_path, &node, profile)
        .context("materialize complete node policy generation")?;

    // ── Operator Ed25519 identity ──
    write_pem_signing_key(
        &state_path
            .join(AI_DIR)
            .join("node")
            .join("operator")
            .join("signing")
            .join("private_key.pem"),
        &user,
    )
    .with_context(|| format!("write operator signing key under {}", state_path.display()))?;

    // The operator's public genesis, which the daemon reads in place of the key.
    ryeos_node_runtime::operator_identity::test_support::write_genesis(
        state_path,
        &ryeos_engine::trust::compute_fingerprint(&user.public_key()),
        &user,
    );

    // ── Authoring Ed25519 identity ──
    let authoring_key_path = ryeos_engine::roots::RuntimeRoot::new(state_path.to_path_buf())
        .authoring_signing_key_path();
    if let Some(parent) = authoring_key_path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("create authoring key home {}", parent.display()))?;
    }
    write_pem_signing_key(&authoring_key_path, &authoring)
        .with_context(|| format!("write authoring signing key under {}", state_path.display()))?;

    // ── Vault X25519 keypair ──
    let vault_dir = state_path.join(AI_DIR).join("node").join("vault");
    lillux::vault::write_secret_key(&vault_dir.join("private_key.pem"), &vault)
        .context("write vault secret key")?;
    lillux::vault::write_public_key(&vault_dir.join("public_key.pem"), &vault.public_key())
        .context("write vault public key")?;

    // ── Signer registry records (publisher + operator) ──
    //
    // The node key is the implicit root of the registry and needs no record.
    super::pin_signer(
        state_path,
        &publisher.public_key(),
        ryeos_engine::trust::SignerRole::Publisher,
        ryeos_engine::trust::SignerScope::everywhere(),
    );
    super::pin_signer(
        state_path,
        &user.public_key(),
        ryeos_engine::trust::SignerRole::Operator,
        ryeos_engine::trust::SignerScope::operator_default(),
    );
    super::pin_signer(
        state_path,
        &authoring.public_key(),
        ryeos_engine::trust::SignerRole::Authoring,
        ryeos_engine::trust::SignerScope::authoring_default(),
    );

    // ── Trust the system-bundle signer (signs `bundles/core` items) ──
    //
    // Without this the daemon refuses to load the kind schemas inside
    // the core bundle and bootstrap aborts with `untrusted signer` for
    // every `node:engine/kinds/...` item. Mirrors what the existing
    // `populate_trusted_keys()` helper does on the slow path.
    super::populate_trusted_keys(state_path);

    Ok(FastFixture {
        publisher,
        node,
        user,
        authoring,
        vault,
    })
}

/// Seal the fixture's final policy and bundle-registration set using the same
/// signed init-completion contract as the real node initializer. The test-only
/// node helper also invokes the real capacity issuer under the stopped-node
/// lock; a parsed native-capacity policy alone cannot make this fixture live.
/// Capacity files bind real inode identities and are not byte-stability inputs.
pub fn seal_initialized_state(state_path: &Path) -> Result<()> {
    // The fixture plays the operator's command-line tool, which is the one
    // process that holds the operator key.
    let operator = lillux::crypto::load_signing_key(
        &ryeos_engine::roots::RuntimeRoot::new(state_path.to_path_buf())
            .operator_signing_key_path(),
    )
    .context("load the fixture operator key")?;
    // Daemon start writes no grant. The fixture plays a first
    // initialization, which seals under the operator's first-holder grant
    // (every capability, and the offline operations as the direct entries a
    // stopped node reads): the completion is signed by a key judged against
    // its grant. A test that narrowed the operator key's grant narrowed it
    // after that initialization, so its grant is set aside for the seal and
    // put back once the completion is written.
    let operator_grant = state_path
        .join(AI_DIR)
        .join("node/auth/authorized_keys")
        .join(format!(
            "{}.toml",
            lillux::signature::compute_fingerprint(&operator.public_key())
        ));
    let narrowed = match fs::read(&operator_grant) {
        Ok(bytes) => Some(bytes),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => return Err(error).context("read the fixture operator's grant"),
    };
    let node = lillux::crypto::load_signing_key(
        &state_path
            .join(AI_DIR)
            .join("node/identity/private_key.pem"),
    )
    .context("load the fixture node key")?;
    write_authorized_key_with_capabilities(
        state_path,
        &operator,
        &node,
        &operator_first_holder_capabilities(),
    )
    .context("write the fixture operator's grant")?;
    // The completion names the grant it is signed under, and boot looks it
    // up in the authority log, as a real first run leaves it.
    log_grant_as_it_stands(state_path, &operator, &node)?;
    let sealed = ryeos_node::init::seal_test_fixture_init_completion(state_path, &operator)
        .context("seal fast-fixture initialization transaction");
    if let Some(bytes) = narrowed {
        fs::write(&operator_grant, bytes).context("put back the test's operator grant")?;
        // The file in force is logged too: boot asks about both.
        log_grant_as_it_stands(state_path, &operator, &node)?;
    }
    sealed
}

/// Log `key`'s grant file as it stands, unless the log already holds it: what
/// an offline grant operation does when it issues a grant to a stopped node.
pub fn log_grant_as_it_stands(
    state_path: &Path,
    key: &Ed25519SigningKey,
    node: &Ed25519SigningKey,
) -> Result<()> {
    let fingerprint = lillux::signature::compute_fingerprint(&key.public_key());
    let actor = solo_identity(&fingerprint)?;
    let lock = ryeos_node_runtime::state_lock::StateLock::acquire(
        &ryeos_node_runtime::state_lock::default_lock_path(state_path),
    )?;
    let retention = ryeos_node_runtime::authority_log::trim::Retention {
        body_retention_secs: 90 * 86_400,
        envelope_retention_secs: 400 * 86_400,
        max_bytes: 1 << 30,
    };
    ryeos_node_runtime::act_applier::Applier {
        authorized_keys_dir: None,
        app_root: state_path,
        held: &lock,
        node_key: node,
        retention: Some(&retention),
        now: lillux::time::unix_secs_now(),
    }
    .record_grant_as_it_stands(
        &state_path.join(AI_DIR).join("node/auth/authorized_keys"),
        &fingerprint,
        &actor,
    )
    .map_err(|refusal| anyhow::anyhow!("{refusal}"))
    .context("log the fixture operator's grant")?;
    Ok(())
}

/// Give a node that has not sealed its completion the authority-log entries a
/// real first run leaves: the node's own grant and the operator's, each logged
/// by the function `ryeos init` logs its genesis grants with. Call it before
/// [`seal_initialized_state`]; that step then finds the operator's grant
/// already written and leaves it alone.
pub fn log_genesis_for_operator(state_path: &Path) -> Result<()> {
    log_genesis_for_holders(state_path, &[])
}

/// [`log_genesis_for_operator`] with more genesis holders: each key in
/// `others` is granted every capability the operator holds and logged beside
/// the operator, as a second `--holder` named at first init is.
pub fn log_genesis_for_holders(state_path: &Path, others: &[&Ed25519SigningKey]) -> Result<()> {
    let operator = lillux::crypto::load_signing_key(
        &ryeos_engine::roots::RuntimeRoot::new(state_path.to_path_buf())
            .operator_signing_key_path(),
    )
    .context("load the fixture operator key")?;
    let node = lillux::crypto::load_signing_key(
        &state_path
            .join(AI_DIR)
            .join("node/identity/private_key.pem"),
    )
    .context("load the fixture node key")?;
    write_authorized_key_with_capabilities(
        state_path,
        &operator,
        &node,
        &operator_first_holder_capabilities(),
    )
    .context("write the fixture operator's grant")?;
    write_authorized_key_with_capabilities(state_path, &node, &node, &[])
        .context("write the fixture node's own grant")?;
    for other in others {
        write_authorized_key_with_capabilities(
            state_path,
            other,
            &node,
            &operator_first_holder_capabilities(),
        )
        .context("write a second holder's grant")?;
    }
    let fingerprint =
        |key: &Ed25519SigningKey| lillux::signature::compute_fingerprint(&key.public_key());
    let node_fp = fingerprint(&node);
    let node_id = solo_identity(&node_fp)?;
    let holder_fps: Vec<String> = std::iter::once(&operator)
        .chain(others.iter().copied())
        .map(fingerprint)
        .collect();
    let holder_ids = holder_fps
        .iter()
        .map(|fp| solo_identity(fp))
        .collect::<Result<Vec<_>>>()?;
    let holders: Vec<_> = holder_ids
        .iter()
        .zip(&holder_fps)
        .map(|(id, fp)| (id, fp.as_str()))
        .collect();
    ryeos_node::init::genesis::log_fixture_genesis(
        state_path,
        &node,
        (&node_id, &node_fp),
        &holders,
        &ryeos_node_runtime::authority_log::trim::Retention {
            body_retention_secs: 90 * 86_400,
            envelope_retention_secs: 400 * 86_400,
            max_bytes: 1 << 30,
        },
    )
}

/// Write a `kind: node` bundle record registering the core
/// bundle that lives at `state_path` itself (the daemon harness copies
/// `bundles/core` into the test tempdir and uses that as
/// `app_root`). `bootstrap::verify_initialized` requires at
/// least one registered bundle, so the harness calls this before
/// spawning the daemon.
pub fn register_core_bundle_at_state(state_path: &Path, fixture: &FastFixture) -> Result<()> {
    let abs = state_path
        .join(AI_DIR)
        .join("bundles")
        .join("core")
        .canonicalize()
        .with_context(|| format!("canonicalize installed Core under {}", state_path.display()))?;
    let dir = state_path.join(AI_DIR).join("node").join("bundles");
    fs::create_dir_all(&dir)?;
    let body = node_bundle_record_body("core", &abs)?;
    let signed =
        lillux::signature::sign_content_at(&body, &fixture.node, "#", None, FAST_FIXTURE_TIME);
    fs::write(dir.join("core.yaml"), signed)?;
    admit_fixture_bundle(state_path, "core", &abs, &fixture.node)?;
    // Every shipped profile selects the data-only `node-profiles` member
    // right after Core, so its record is registered with Core's.
    // The installed copy lives in the app root beside Core's, as `init`
    // installs it; an app root a real `init` already populated keeps its own.
    let installed = state_path
        .join(AI_DIR)
        .join("bundles")
        .join("node-profiles");
    if !installed.exists() {
        super::copy_dir_recursive(
            &super::workspace_root()
                .join("bundles")
                .join("node-profiles"),
            &installed,
        )
        .context("copy the node-profiles bundle into the app root")?;
    }
    let record = state_path
        .join(AI_DIR)
        .join("node")
        .join("bundles")
        .join("node-profiles.yaml");
    if !record.exists() {
        register_bundle_record_at(state_path, fixture, "node-profiles", &installed)?;
    }
    Ok(())
}

/// Render the exact current bundle-registration shape. Command-registration
/// authority belongs only to the node policy generation.
fn node_bundle_record_body(_bundle_name: &str, path: &Path) -> Result<String> {
    Ok(format!("kind: node\npath: {}\n", path.display()))
}

/// Register a synthetic bundle root using the exact current signed node-bundle
/// record. Tests that author runtime or handler descriptors must register the
/// bundle containing those descriptors rather than adding them to the copied
/// core bundle (whose executor manifest belongs to a different authority).
pub fn register_fixture_bundle(
    state_path: &Path,
    bundle_name: &str,
    bundle_root: &Path,
    fixture: &FastFixture,
) -> Result<()> {
    anyhow::ensure!(
        !bundle_name.is_empty()
            && Path::new(bundle_name)
                .file_name()
                .and_then(|name| name.to_str())
                == Some(bundle_name),
        "synthetic bundle name must be one safe path segment"
    );
    let abs = bundle_root
        .canonicalize()
        .with_context(|| format!("canonicalize synthetic bundle {}", bundle_root.display()))?;

    // Registered bundles are current bundle roots, not loose descriptor
    // directories. Give synthetic fixtures the same signed manifest boundary
    // as a published bundle. Custom kind schemas in the fixture are the kinds
    // it provides; its runtime descriptors and schema references consume the
    // core-owned handler/parser/runtime kinds.
    let kinds_root = abs.join(AI_DIR).join("node/engine/kinds");
    let mut provides_kinds = Vec::new();
    match fs::read_dir(&kinds_root) {
        Ok(entries) => {
            for entry in entries {
                let entry = entry?;
                if entry.file_type()?.is_dir() {
                    provides_kinds.push(entry.file_name().to_string_lossy().into_owned());
                }
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    provides_kinds.sort();
    provides_kinds.dedup();

    let provides_kinds_yaml = if provides_kinds.is_empty() {
        "provides_kinds: []\n".to_string()
    } else {
        format!(
            "provides_kinds:\n{}",
            provides_kinds
                .iter()
                .map(|kind| format!("  - {kind}\n"))
                .collect::<String>()
        )
    };
    let manifest_body = format!(
        "name: {bundle_name}\nversion: 1.0.0\ndescription: synthetic daemon integration fixture\n{provides_kinds_yaml}requires_kinds:\n  - handler\n  - parser\n  - runtime\nuses_kinds: []\n"
    );
    let manifest = lillux::signature::sign_content_at(
        &manifest_body,
        &fixture.publisher,
        "#",
        None,
        FAST_FIXTURE_TIME,
    );
    fs::create_dir_all(abs.join(AI_DIR))?;
    fs::write(abs.join(AI_DIR).join("manifest.yaml"), manifest)?;

    register_presigned_fixture_bundle(state_path, bundle_name, &abs, fixture)
}

/// Give a fixture bundle explicit modes where the runner's umask left group or
/// other write: such a directory becomes 0o755, such a file 0o755 when it
/// carries an execute bit and 0o644 otherwise. A bundle that is exported and
/// staged is refused when a file is group- or other-writable, so fixtures must
/// not inherit whatever umask the runner has. Links are not followed.
pub fn set_fixture_bundle_modes(root: &Path) -> Result<()> {
    let observed = lillux::observe_tree_entry_no_follow(root)?;
    match observed.kind {
        lillux::TreeEntryKind::Directory => {
            if observed.group_or_other_writable() {
                lillux::tree_entry::test_support::set_mode(root, 0o755)?;
            }
            for entry in fs::read_dir(root).with_context(|| format!("read {}", root.display()))? {
                set_fixture_bundle_modes(&entry?.path())?;
            }
        }
        lillux::TreeEntryKind::RegularFile => {
            let mode = if observed.mode & 0o111 != 0 {
                0o755
            } else {
                0o644
            };
            if observed.group_or_other_writable() {
                lillux::tree_entry::test_support::set_mode(root, mode)?;
            }
        }
        lillux::TreeEntryKind::Other => {}
    }
    Ok(())
}

/// Register an already signed test bundle without replacing its manifest.
/// External lifecycle fixtures declare capabilities in that manifest, so the
/// generic fixture writer above must not erase them during daemon setup.
pub fn register_presigned_fixture_bundle(
    state_path: &Path,
    bundle_name: &str,
    bundle_root: &Path,
    fixture: &FastFixture,
) -> Result<()> {
    anyhow::ensure!(
        !bundle_name.is_empty()
            && Path::new(bundle_name)
                .file_name()
                .and_then(|name| name.to_str())
                == Some(bundle_name),
        "synthetic bundle name must be one safe path segment"
    );
    let abs = bundle_root
        .canonicalize()
        .with_context(|| format!("canonicalize synthetic bundle {}", bundle_root.display()))?;
    anyhow::ensure!(
        abs.join(AI_DIR).join("manifest.yaml").is_file(),
        "presigned fixture bundle has no manifest"
    );
    set_fixture_bundle_modes(&abs)?;
    let dir = state_path.join(AI_DIR).join("node").join("bundles");
    fs::create_dir_all(&dir)?;
    let body = node_bundle_record_body(bundle_name, &abs)?;
    let signed =
        lillux::signature::sign_content_at(&body, &fixture.node, "#", None, FAST_FIXTURE_TIME);
    fs::write(dir.join(format!("{bundle_name}.yaml")), signed)?;
    admit_fixture_bundle(state_path, bundle_name, &abs, &fixture.node)?;
    Ok(())
}

/// Write the init-owned bootstrap config after the harness has selected its
/// exact endpoints. A fabricated UDS path would conflict with the startup
/// command and would test `--force` instead of ordinary admission.
pub fn write_harness_bootstrap_config(
    state_path: &Path,
    bind: std::net::SocketAddr,
    uds_path: &Path,
) -> Result<()> {
    let config = crate::config::Config {
        bind,
        db_path: state_path.join(AI_DIR).join("state/runtime.sqlite3"),
        uds_path: uds_path.to_path_buf(),
        app_root: state_path.to_path_buf(),
        node_signing_key_path: state_path
            .join(AI_DIR)
            .join("node/identity/private_key.pem"),
        authorized_keys_dir: state_path.join(AI_DIR).join("node/auth/authorized_keys"),
    };
    fs::write(
        state_path.join(AI_DIR).join("node/config.yaml"),
        serde_yaml::to_string(&config)?,
    )
    .context("write exact fast-fixture daemon bootstrap config")
}

/// Create and register a synthetic bundle that owns runtime configuration.
///
/// Launch contracts deliberately accept model-provider catalogs only from
/// bundle space. Integration fixtures therefore install dynamic provider
/// endpoints in a real signed bundle instead of weakening that authority
/// boundary or pretending project configuration is bundle-owned.
pub fn register_config_fixture_bundle(
    state_path: &Path,
    bundle_name: &str,
    fixture: &FastFixture,
    populate: impl FnOnce(&Path) -> Result<()>,
) -> Result<()> {
    register_fixture_bundle_with_sync_roots(state_path, bundle_name, fixture, &[], populate)
}

/// [`register_config_fixture_bundle`] whose manifest also declares each of
/// `sync_roots` (a directory root below `.ryeos`) in its `sync_include`, so
/// the node's composed sync table holds them.
pub fn register_fixture_bundle_with_sync_roots(
    state_path: &Path,
    bundle_name: &str,
    fixture: &FastFixture,
    sync_roots: &[&str],
    populate: impl FnOnce(&Path) -> Result<()>,
) -> Result<()> {
    anyhow::ensure!(
        !bundle_name.is_empty()
            && Path::new(bundle_name)
                .file_name()
                .and_then(|name| name.to_str())
                == Some(bundle_name),
        "synthetic config bundle name must be one safe path segment"
    );

    let bundle_root = state_path.join(AI_DIR).join("bundles").join(bundle_name);
    fs::create_dir_all(bundle_root.join(AI_DIR))?;
    populate(&bundle_root)?;

    let mut manifest_body = format!(
        "name: {bundle_name}\nversion: 1.0.0\ndescription: synthetic runtime config fixture\nprovides_kinds: []\nrequires_kinds:\n  - config\nuses_kinds: []\n"
    );
    if !sync_roots.is_empty() {
        manifest_body.push_str("sync_include:\n");
        for root in sync_roots {
            manifest_body.push_str(&format!("  - root: {root}\n    shape: directory\n"));
        }
    }
    let manifest = lillux::signature::sign_content_at(
        &manifest_body,
        &fixture.publisher,
        "#",
        None,
        FAST_FIXTURE_TIME,
    );
    fs::write(bundle_root.join(AI_DIR).join("manifest.yaml"), manifest)?;
    set_fixture_bundle_modes(&bundle_root)?;

    let absolute_root = bundle_root
        .canonicalize()
        .with_context(|| format!("canonicalize config fixture {}", bundle_root.display()))?;
    let registration_dir = state_path.join(AI_DIR).join("node").join("bundles");
    fs::create_dir_all(&registration_dir)?;
    let body = node_bundle_record_body(bundle_name, &absolute_root)?;
    let signed =
        lillux::signature::sign_content_at(&body, &fixture.node, "#", None, FAST_FIXTURE_TIME);
    fs::write(registration_dir.join(format!("{bundle_name}.yaml")), signed)?;
    admit_fixture_bundle(state_path, bundle_name, &absolute_root, &fixture.node)?;
    Ok(())
}

/// Register the central-auth component from the already prepared bundle set.
pub fn register_central_auth_bundle(state_path: &Path, fixture: &FastFixture) -> Result<()> {
    super::require_bundles_prepared(&["central-auth"])?;
    register_bundle_record(state_path, fixture, "central-auth")
}

/// Write `kind: node` bundle records for the knowledge, directive, graph and
/// ryeos-docs bundles.
pub fn register_workflow_bundles(state_path: &Path, fixture: &FastFixture) -> Result<()> {
    super::require_bundles_prepared(&["core", "knowledge", "directive", "graph", "ryeos-docs"])?;
    for bundle_name in WORKFLOW_BUNDLES {
        register_bundle_record(state_path, fixture, bundle_name)?;
    }
    Ok(())
}

/// Register every bundle selected by the authored Standard profile. The
/// caller's prepared-artifact gate and the profile inventory share the same
/// source list.
pub fn register_standard_composition(state_path: &Path, fixture: &FastFixture) -> Result<()> {
    register_composition(state_path, fixture, &authored_exact_bundles("standard")?)
}

/// Register the bundles the authored Core-knowledge profile selects.
pub fn register_core_knowledge_composition(state_path: &Path, fixture: &FastFixture) -> Result<()> {
    register_composition(
        state_path,
        fixture,
        &["core".to_owned(), "knowledge".to_owned()],
    )
}

/// Register every bundle selected by the authored Standard-central-auth
/// profile: Core, Scheduling, the workflow bundles and central-auth.
pub fn register_standard_central_auth_composition(
    state_path: &Path,
    fixture: &FastFixture,
) -> Result<()> {
    register_composition(
        state_path,
        fixture,
        &authored_exact_bundles("standard-central-auth")?,
    )
}

/// Register every bundle selected by the authored Development profile.
pub fn register_development_composition(state_path: &Path, fixture: &FastFixture) -> Result<()> {
    register_composition(state_path, fixture, &authored_exact_bundles("development")?)
}

/// Register every bundle selected by the authored release-authority profile.
pub fn register_release_authority_composition(
    state_path: &Path,
    fixture: &FastFixture,
) -> Result<()> {
    register_composition(
        state_path,
        fixture,
        &authored_exact_bundles("release-authority")?,
    )
}

/// Register every bundle selected by the authored bundle-source profile.
pub fn register_bundle_source_composition(state_path: &Path, fixture: &FastFixture) -> Result<()> {
    register_composition(
        state_path,
        fixture,
        &authored_exact_bundles("bundle-source")?,
    )
}

/// Register every bundle selected by the named authored profile.
pub fn register_authored_composition(
    state_path: &Path,
    fixture: &FastFixture,
    profile: &str,
) -> Result<()> {
    register_composition(state_path, fixture, &authored_exact_bundles(profile)?)
}

fn register_composition(
    state_path: &Path,
    fixture: &FastFixture,
    inventory: &[String],
) -> Result<()> {
    let names: Vec<&str> = inventory.iter().map(String::as_str).collect();
    super::require_bundles_prepared(&names)?;
    for bundle_name in inventory {
        // Core was already registered against the copied state-root bundle
        // by the base fixture. Preserve that exact root rather than replacing
        // it with the workspace source tree.
        // `node-profiles` is registered with Core, against its own installed copy.
        if *bundle_name == "core" || *bundle_name == "node-profiles" {
            continue;
        }
        register_bundle_record(state_path, fixture, bundle_name)?;
    }
    Ok(())
}

/// Register the separately selected Scheduling bundle without refreshing,
/// building, or signing workspace artifacts. The caller must first prepare
/// the published Core+Scheduling bundle set.
pub fn register_scheduling_bundle(state_path: &Path, fixture: &FastFixture) -> Result<()> {
    super::require_bundles_prepared(&["core", "scheduling"])?;
    register_bundle_record(state_path, fixture, "scheduling")
}

fn register_bundle_record(
    state_path: &Path,
    fixture: &FastFixture,
    bundle_name: &str,
) -> Result<()> {
    let bundle = super::workspace_root().join("bundles").join(bundle_name);
    register_bundle_record_at(state_path, fixture, bundle_name, &bundle)
}

/// Register `bundle_name` bound to `bundle`, a bundle root that need not be
/// the workspace's published copy. Only the fast fixture's explicit bundle
/// root option calls this with another root.
pub(super) fn register_bundle_record_at(
    state_path: &Path,
    fixture: &FastFixture,
    bundle_name: &str,
    bundle: &Path,
) -> Result<()> {
    if !bundle.is_dir() {
        anyhow::bail!("prepared bundle does not exist at {}", bundle.display());
    }
    let abs = bundle.canonicalize()?;
    let dir = state_path.join(AI_DIR).join("node").join("bundles");
    fs::create_dir_all(&dir)?;
    let body = node_bundle_record_body(bundle_name, &abs)?;
    let signed =
        lillux::signature::sign_content_at(&body, &fixture.node, "#", None, FAST_FIXTURE_TIME);
    fs::write(dir.join(format!("{bundle_name}.yaml")), signed)?;
    admit_fixture_bundle(state_path, bundle_name, &abs, &fixture.node)?;
    Ok(())
}

/// Write a `kind: node` bundle record pointing at
/// `bundles/ryeos-ui`, signed with the node key. Use this when
/// a test needs the ryeos UI bundle's UI routes and services.
pub fn register_ryeos_ui_bundle(state_path: &Path, fixture: &FastFixture) -> Result<()> {
    let ryeos_ui = super::workspace_root().join("bundles/ryeos-ui");
    if !ryeos_ui.is_dir() {
        anyhow::bail!("bundles/ryeos-ui does not exist at {}", ryeos_ui.display());
    }
    let abs = ryeos_ui.canonicalize()?;
    let dir = state_path.join(AI_DIR).join("node").join("bundles");
    fs::create_dir_all(&dir)?;
    let body = node_bundle_record_body("ryeos-ui", &abs)?;
    let signed =
        lillux::signature::sign_content_at(&body, &fixture.node, "#", None, FAST_FIXTURE_TIME);
    fs::write(dir.join("ryeos-ui.yaml"), signed)?;
    admit_fixture_bundle(state_path, "ryeos-ui", &abs, &fixture.node)?;
    Ok(())
}

/// Write a signed authorized-key TOML for the daemon's HTTP auth path.
///
/// `subject_sk` is the public key the daemon will accept on
/// `x-ryeos-key-id`-signed HTTP requests (typically [`FastFixture::user`]).
///
/// `signer_sk` MUST be the node identity ([`FastFixture::node`]) — the
/// daemon's auth loader requires authorized-key files to be signed by
/// the node key. Passing a non-node signer is a test bug.
pub fn write_authorized_key_signed_by(
    state_path: &Path,
    subject_sk: &Ed25519SigningKey,
    signer_sk: &Ed25519SigningKey,
) -> Result<()> {
    write_authorized_key_with_scopes(state_path, subject_sk, signer_sk, &["*"])
}

/// The capabilities the fixture's operator grant gives: `*`, and each offline
/// operation as the exact direct entry a first holder's grant names.
pub fn operator_first_holder_capabilities() -> Vec<ryeos_node_runtime::grant_body::GrantCapability>
{
    // The full role's exact stop name, which its wildcard never carries.
    [
        ryeos_node_runtime::grant_body::GrantCapability::any("*"),
        ryeos_node_runtime::grant_body::GrantCapability::any(
            ryeos_node_runtime::identity::OFFLINE_STOP_SCOPE,
        ),
    ]
    .into_iter()
    .chain(
        ryeos_node::init::genesis::first_holder_offline_capabilities()
            .into_iter()
            // The fixture's requests are made over HTTP, not on the operator
            // socket: it holds each exact-grant service by its name alone.
            .filter(|capability| {
                !ryeos_node::init::genesis::EXACT_LOCAL_SERVICE_CAPABILITIES
                    .contains(&capability.name.as_str())
            }),
    )
    .chain(
        ryeos_node::init::genesis::EXACT_LOCAL_SERVICE_CAPABILITIES
            .iter()
            .map(|name| ryeos_node_runtime::grant_body::GrantCapability::any(*name)),
    )
    .collect()
}

/// Like [`write_authorized_key_with_scopes`], each capability held at scope
/// own: the key reaches only what its own identity owns, as a member's key
/// does. `signer_sk` MUST be the node identity.
pub fn write_authorized_key_with_own_scopes(
    state_path: &Path,
    subject_sk: &Ed25519SigningKey,
    signer_sk: &Ed25519SigningKey,
    scopes: &[&str],
) -> Result<()> {
    write_member_key(state_path, subject_sk, signer_sk, scopes, &[])
}

/// A member's key: `own` held at scope own, and `node_wide` (capabilities
/// that name no owner, such as using the operator vault) at scope any.
/// `signer_sk` MUST be the node identity.
pub fn write_member_key(
    state_path: &Path,
    subject_sk: &Ed25519SigningKey,
    signer_sk: &Ed25519SigningKey,
    own: &[&str],
    node_wide: &[&str],
) -> Result<()> {
    let capabilities = own
        .iter()
        .map(|scope| ryeos_node_runtime::grant_body::GrantCapability {
            scope: ryeos_node_runtime::grant_body::GrantScope::Own,
            ..ryeos_node_runtime::grant_body::GrantCapability::any(*scope)
        })
        .chain(
            node_wide
                .iter()
                .map(|scope| ryeos_node_runtime::grant_body::GrantCapability::any(*scope)),
        )
        .collect::<Vec<_>>();
    write_authorized_key_with_capabilities(state_path, subject_sk, signer_sk, &capabilities)
}

/// Like [`write_authorized_key_signed_by`] but with explicit `scopes`, for
/// tests that need a capability-restricted principal (e.g. asserting a
/// runtime-cap rejection). `signer_sk` MUST be the node identity.
pub fn write_authorized_key_with_scopes(
    state_path: &Path,
    subject_sk: &Ed25519SigningKey,
    signer_sk: &Ed25519SigningKey,
    scopes: &[&str],
) -> Result<()> {
    let mut capabilities = scopes
        .iter()
        .map(|scope| ryeos_node_runtime::grant_body::GrantCapability::any(*scope))
        .collect::<Vec<_>>();
    // A wildcard never meets an exact-grant service: a key holding `*` here
    // is the operator, who holds each by its exact name (no condition: the
    // fixture's requests are not made on the operator socket).
    if scopes.contains(&"*") {
        capabilities.extend(
            ryeos_node::init::genesis::EXACT_LOCAL_SERVICE_CAPABILITIES
                .iter()
                .map(|name| ryeos_node_runtime::grant_body::GrantCapability::any(*name)),
        );
    }
    write_authorized_key_with_capabilities(state_path, subject_sk, signer_sk, &capabilities)
}

/// Record `key` as an operator signer in the node's signer registry, through
/// the registry's own writer: the second act a key that signs node documents
/// needs beside its grant. `node_sk` MUST be the node identity.
pub fn record_operator_signer(
    state_path: &Path,
    key: &Ed25519SigningKey,
    node_sk: &Ed25519SigningKey,
) -> Result<()> {
    let lock = ryeos_node_runtime::state_lock::StateLock::acquire(
        &ryeos_node_runtime::state_lock::default_lock_path(state_path),
    )?;
    let operator = lillux::signature::compute_fingerprint(&key.public_key());
    ryeos_node::trust_registry::apply_change(
        state_path,
        &lock,
        &ryeos_node::trust_registry::Actor {
            node_key: node_sk,
            operator: &operator,
            request_digest: "fast-fixture-record-signer",
        },
        &ryeos_node::trust_registry::Change::Pin {
            key: key.public_key(),
            label: "fast-fixture-signer".to_owned(),
            role: ryeos_engine::trust::SignerRole::Operator,
            scope: ryeos_engine::trust::SignerScope::operator_default(),
        },
    )?;
    Ok(())
}

/// The entry a stopped-node `bundle install` needs beside the install
/// capability: the offline scope its init-completion reseal is judged under,
/// in a first holder's shape (kept, counted on the node's own machine).
pub fn stopped_node_install_seal_capability() -> ryeos_node_runtime::grant_body::GrantCapability {
    ryeos_node_runtime::grant_body::GrantCapability::any("ryeos.offline.node.bundle.apply-staged")
        .kept()
        .when(ryeos_node_runtime::condition::Condition::LocalSocket {})
}

/// Like [`write_authorized_key_with_scopes`] with each capability's scope
/// stated, for tests that judge scope own against another identity's record.
/// `signer_sk` MUST be the node identity.
pub fn write_authorized_key_with_capabilities(
    state_path: &Path,
    subject_sk: &Ed25519SigningKey,
    signer_sk: &Ed25519SigningKey,
    capabilities: &[ryeos_node_runtime::grant_body::GrantCapability],
) -> Result<()> {
    let vk = subject_sk.public_key();
    let fp = lillux::signature::compute_fingerprint(&vk);
    let auth_dir = state_path
        .join(AI_DIR)
        .join("node")
        .join("auth")
        .join("authorized_keys");
    let key_b64 = base64::engine::general_purpose::STANDARD.encode(vk.raw_bytes());
    ryeos_node_runtime::identity::write_authorized_key_toml(
        &auth_dir,
        &fp,
        &key_b64,
        &ryeos_node_runtime::identity::GrantContent {
            identity: solo_identity(&fp)?,
            label: "fast-fixture-authorized-key".to_owned(),
            // A key holding the wildcard is the operator's: it names the
            // shipped full role, which carries the delegation limit. A key
            // that holds only a delegation capability names a role a test
            // plants for it, so it keeps exactly the list it was given.
            roles: if capabilities.iter().any(|capability| capability.name == "*") {
                vec!["full".to_owned()]
            } else {
                Vec::new()
            },
            capabilities: capabilities.to_vec(),
            conditions: Vec::new(),
        },
        FAST_FIXTURE_TIME,
        // Fixture grants outlive any test run; they exercise nothing about
        // expiry.
        &ryeos_node_runtime::identity::GrantTerms {
            expires_at: ryeos_node_runtime::identity::GrantExpiry::At(4_102_444_800),
            authorized_by: ryeos_node_runtime::identity::AuthorizedBy::principal_request(
                &lillux::signature::compute_fingerprint(&signer_sk.public_key()),
                None,
            ),
            // An admission by the node: a fixture key's grant stands on its
            // own, so it holds what it names whoever else holds what.
            issued: ryeos_node_runtime::identity::Issuance::admission(
                solo_identity(&lillux::signature::compute_fingerprint(
                    &signer_sk.public_key(),
                ))?,
                "fast-fixture",
            ),
        },
        signer_sk,
        ryeos_node_runtime::identity::WildcardPolicy::AllowBootstrap,
    )?;
    Ok(())
}

/// The identity a key with no principal record acts for: the one its own
/// fingerprint names.
fn solo_identity(fingerprint: &str) -> Result<ryeos_node_runtime::identity::PrincipalId> {
    Ok(ryeos_engine::trust::SuccessionGraph::default()
        .ownership_of(fingerprint)
        .map_err(|error| anyhow::anyhow!("the identity of key {fingerprint}: {error}"))?
        .principal)
}

// ── Internals ───────────────────────────────────────────────────────

fn write_pem_signing_key(path: &Path, sk: &Ed25519SigningKey) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let pem = sk
        .to_pkcs8_pem()
        .context("encode signing key to PKCS8 PEM")?;
    fs::write(path, pem.as_bytes()).with_context(|| format!("write {}", path.display()))?;
    Ok(())
}

fn materialize_seed_node_policy_generation(
    state_path: &Path,
    node: &Ed25519SigningKey,
    selected_profile: FastFixtureProfile,
) -> Result<()> {
    let source = super::workspace_root()
        .join("bundles")
        .join(AI_DIR)
        .join(INIT_PROFILES)
        .join(format!("{}.yaml", selected_profile.name()));
    let raw = fs::read_to_string(&source)
        .with_context(|| format!("read node init profile {}", source.display()))?;
    let body = lillux::signature::strip_signature_lines(&raw);
    let profile: ryeos_node_runtime::node_policy::generation::NodeInitProfile =
        serde_yaml::from_str(&body)
            .with_context(|| format!("parse node init profile {}", source.display()))?;
    profile
        .validate(
            &ryeos_node_runtime::node_policy::NodePolicyTable::new(),
            &source,
        )
        .with_context(|| format!("validate selected node init profile {}", source.display()))?;
    let expected = selected_profile.exact_bundles()?;
    anyhow::ensure!(
        profile.exact_bundles() == expected,
        "selected profile {} exact bundle inventory differs from the fast-fixture selection",
        selected_profile.name()
    );
    // Every fast-fixture node runs under its profile's fixture host class.
    let host_class =
        selected_profile.host_class(profile.host_classes()?.iter().map(String::as_str))?;
    let mut profile = profile.for_host_class(host_class).with_context(|| {
        format!(
            "select the fixture host class of profile {}",
            selected_profile.name()
        )
    })?;
    // The product's own host check, as `ryeos init` runs it before it mints a
    // key: a host that cannot give the enforced class a user namespace fails
    // the harness start with `init_host_check_refused`, naming the cause and
    // the cure, not a readiness timeout. Classes that do not enforce pass.
    ryeos_node::init::require_profile_host_check(selected_profile.name(), &profile)?;
    let isolation = profile
        .policies
        .get_mut("isolation")
        .context("selected node init profile has no isolation policy")?;
    direct_host_isolation(isolation).with_context(|| {
        format!(
            "derive direct-host isolation fixture from profile {}",
            selected_profile.name()
        )
    })?;
    profile
        .validate(
            &ryeos_node_runtime::node_policy::NodePolicyTable::new(),
            &source,
        )
        .with_context(|| {
            format!(
                "validate direct-host fixture policy generation for profile {}",
                selected_profile.name()
            )
        })?;
    // Init records the profile with its import roots measured against the
    // app root, which also writes the external-content body in its recorded
    // form; the seed holds the same form, so a later init sees no difference.
    let profile = profile
        .admit_import_roots(state_path)
        .context("admit the profile's import roots against the node")?;
    let target_dir = state_path.join(AI_DIR).join("node").join("policies");
    fs::create_dir_all(&target_dir).with_context(|| format!("create {}", target_dir.display()))?;
    for (name, policy) in profile.policies() {
        let body = serde_yaml::to_string(policy)
            .with_context(|| format!("serialize `{name}` test node policy"))?;
        let signed = lillux::signature::sign_content_at(&body, node, "#", None, FAST_FIXTURE_TIME);
        fs::write(target_dir.join(format!("{name}.yaml")), signed)
            .with_context(|| format!("write `{name}` test node policy"))?;
    }
    // Init records which sections an operator chose; a fresh node has none.
    let record =
        lillux::signature::sign_content_at("sections: []\n", node, "#", None, FAST_FIXTURE_TIME);
    fs::write(target_dir.join("_operator-sections.yaml"), record)
        .context("write the test node policy operator record")?;
    Ok(())
}

/// The host class a fast-fixture node is initialized under, chosen from the
/// classes its profile declares. Fixture tests judge behaviour other than the
/// sandbox, so a profile's explicit unconfined class wins; a profile without
/// one runs on its `local` class, which the fixture narrows to what a direct
/// child can prove.
pub fn fixture_host_class<'a>(declared: impl IntoIterator<Item = &'a str>) -> Result<&'static str> {
    let declared: Vec<&str> = declared.into_iter().collect();
    if declared.contains(&"local_unconfined") {
        Ok("local_unconfined")
    } else if declared.contains(&"local") {
        Ok("local")
    } else if declared == ["hosted"] {
        // A policy already narrowed to the hosted class (see
        // `FastFixtureProfile::DevelopmentHosted`); an authored profile that
        // declares `hosted` beside a local class never reaches this arm.
        Ok("hosted")
    } else {
        anyhow::bail!(
            "node profile declares no local host class for the fixture; it declares {}",
            declared.join(", ")
        )
    }
}

/// [`fixture_host_class`] over an isolation policy document's
/// `policy.host_classes` table.
pub fn fixture_host_class_of_policy(isolation: &serde_json::Value) -> Result<&'static str> {
    let classes = isolation
        .pointer("/policy/host_classes")
        .and_then(serde_json::Value::as_object)
        .context("isolation policy has no host_classes table")?;
    fixture_host_class(classes.keys().map(String::as_str))
}

/// The fixture host class of a selected fast-fixture profile, read from the
/// authored profile source.
fn fixture_host_class_of_profile(selected_profile: FastFixtureProfile) -> Result<&'static str> {
    let profile = load_authored_profile(selected_profile)?;
    let declared = profile.host_classes()?;
    selected_profile.host_class(declared.iter().map(String::as_str))
}

fn load_authored_profile(
    selected_profile: FastFixtureProfile,
) -> Result<ryeos_node_runtime::node_policy::generation::NodeInitProfile> {
    let source = super::workspace_root()
        .join("bundles")
        .join(AI_DIR)
        .join(INIT_PROFILES)
        .join(format!("{}.yaml", selected_profile.name()));
    let raw = fs::read_to_string(&source)
        .with_context(|| format!("read node init profile {}", source.display()))?;
    serde_yaml::from_str(&lillux::signature::strip_signature_lines(&raw))
        .with_context(|| format!("parse node init profile {}", source.display()))
}

/// Author a profile source root for switching a fast-fixture node to
/// `profile` through the real `ryeos node reset policy-generation`.
///
/// The authored profile keeps a per-scope floor that a directly spawned
/// daemon cannot prove, so the root holds the profile narrowed exactly as
/// the fixture narrows its initial generation and signed by the fixture
/// publisher, whose key the node already trusts. The CLI then installs a
/// complete, consistently sealed generation. Every bundle the profile names
/// is copied from `authored_source`, along with its publisher trust document.
pub fn author_direct_host_profile_source(
    authored_source: &Path,
    profile: &str,
    destination: &Path,
) -> Result<()> {
    let profile_dir = destination.join(AI_DIR).join(INIT_PROFILES);
    fs::create_dir_all(&profile_dir)
        .with_context(|| format!("create {}", profile_dir.display()))?;
    let authored = authored_source
        .join(AI_DIR)
        .join(INIT_PROFILES)
        .join(format!("{profile}.yaml"));
    let raw = fs::read_to_string(&authored)
        .with_context(|| format!("read node init profile {}", authored.display()))?;
    let mut document: serde_json::Value =
        serde_yaml::from_str(&lillux::signature::strip_signature_lines(&raw))
            .with_context(|| format!("parse node init profile {}", authored.display()))?;
    let isolation = document
        .pointer_mut("/policies/isolation")
        .context("node init profile has no isolation policy")?;
    direct_host_isolation(isolation)
        .with_context(|| format!("derive direct-host isolation for profile {profile}"))?;
    let bundles: Vec<String> = document
        .get("exact_bundles")
        .and_then(serde_json::Value::as_array)
        .context("node init profile has no exact_bundles list")?
        .iter()
        .map(|name| {
            name.as_str()
                .map(str::to_owned)
                .context("exact_bundles entry is not a name")
        })
        .collect::<Result<_>>()?;
    let body = serde_yaml::to_string(&document).context("serialize narrowed node init profile")?;
    let signed = lillux::signature::sign_content_at(
        &body,
        &publisher_signing_key(),
        "#",
        None,
        FAST_FIXTURE_TIME,
    );
    fs::write(profile_dir.join(format!("{profile}.yaml")), signed)
        .with_context(|| format!("write narrowed node init profile {profile}"))?;
    fs::copy(
        authored_source.join(AI_DIR).join("PUBLISHER_TRUST.toml"),
        destination.join(AI_DIR).join("PUBLISHER_TRUST.toml"),
    )
    .context("copy publisher trust document")?;
    for bundle in bundles {
        copy_tree_preserving_mtimes(&authored_source.join(&bundle), &destination.join(&bundle))
            .with_context(|| format!("copy bundle {bundle} into the profile source"))?;
    }
    Ok(())
}

/// Copy a directory tree keeping every file's modification time. Bundle
/// preflight refuses a manifest older than its source, so a copy that
/// restamped files in arbitrary order would change what the bundle proves.
fn copy_tree_preserving_mtimes(source: &Path, destination: &Path) -> Result<()> {
    fs::create_dir_all(destination).with_context(|| format!("create {}", destination.display()))?;
    for entry in fs::read_dir(source).with_context(|| format!("read {}", source.display()))? {
        let entry = entry?;
        let from = entry.path();
        let to = destination.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_tree_preserving_mtimes(&from, &to)?;
            continue;
        }
        fs::copy(&from, &to).with_context(|| format!("copy {}", from.display()))?;
        let modified = fs::metadata(&from)?.modified()?;
        fs::File::options()
            .write(true)
            .open(&to)
            .with_context(|| format!("open {}", to.display()))?
            .set_modified(modified)
            .with_context(|| format!("restore modification time of {}", to.display()))?;
    }
    Ok(())
}

/// The isolation mode (`enforce` or `disabled`) of the host class a
/// fast-fixture node at `state_path` runs under, read from its signed node
/// policy. Under `enforce` a launched tool runs in the sandbox; under
/// `disabled` it runs directly on the host with the node account's file
/// access, so tests that judge a tool's file reach branch on this.
pub fn node_isolation_mode(state_path: &Path) -> Result<String> {
    let path = state_path
        .join(AI_DIR)
        .join("node")
        .join("policies")
        .join("isolation.yaml");
    let raw = fs::read_to_string(&path)
        .with_context(|| format!("read node isolation policy {}", path.display()))?;
    let document: serde_json::Value =
        serde_yaml::from_str(&lillux::signature::strip_signature_lines(&raw))
            .with_context(|| format!("parse node isolation policy {}", path.display()))?;
    let class = fixture_host_class_of_policy(&document)?;
    document
        .pointer(&format!("/policy/host_classes/{class}/mode"))
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned)
        .with_context(|| {
            format!(
                "node isolation policy {} names no mode for the {class} class",
                path.display()
            )
        })
}

/// Derive the fixture isolation member for a node started directly by this
/// harness.
///
/// Name this host's enclosure init, by the digest of its bytes, as the one
/// init the fixture policy trusts.
fn trust_host_enclosure_init(isolation: &mut serde_json::Value) -> Result<()> {
    let init = super::process_scopes::ENCLOSURE_INIT;
    let bytes = fs::read(init).with_context(|| format!("read the enclosure init {init}"))?;
    let trusted = isolation
        .pointer_mut("/policy/enclosure_inits")
        .context("isolation policy has no enclosure_inits list")?;
    *trusted = serde_json::json!([{ "name": "tini", "sha256": lillux::sha256_hex(&bytes) }]);
    Ok(())
}

/// A direct `ryeosd` child has no protected host-runtime association: no host
/// service or external controller delegates a writable cgroup subtree to it,
/// so no per-scope capability (`limits:scope`, `recovery:scope`,
/// `termination:scope`, ...) can ever qualify and an authored profile that
/// requires process scopes is refused at startup by its capability floor.
/// The fixture keeps every other authored isolation field and removes only
/// the per-scope contract:
///
///   * `process_scopes` becomes `unconfigured`;
///   * every per-scope name leaves `requires_capabilities`, whether it is a
///     bare string or the `name` of an object entry (an `any_of` entry that
///     names only per-scope alternatives is refused rather than dropped;
///     one that keeps other alternatives keeps its `accept`/`providers`);
///   * `isolation:namespaces` leaves with them and `pid_namespace_nested`
///     proc narrows to `pid_namespace`: together they are the scoped nested
///     sandbox, which has no scope here to belong to.
///
/// The result is signed by the fixture node key and is never shipped. The
/// authored profiles keep their floors; tests of per-scope containment need
/// an administrator-prepared host-backed node, not this harness.
fn direct_host_isolation(isolation: &mut serde_json::Value) -> Result<()> {
    // The real process-scope mode starts the node under a protected
    // host-runtime binding that can qualify the per-scope contract, so the
    // authored floor is kept as it is. Only the trusted init changes: the
    // authored digest is the shipped image's tini, and the enclosure here
    // runs this host's.
    if super::process_scopes::required() {
        return trust_host_enclosure_init(isolation);
    }
    let class = fixture_host_class_of_policy(isolation)?;
    let policy = isolation
        .pointer_mut(&format!("/policy/host_classes/{class}"))
        .and_then(serde_json::Value::as_object_mut)
        .context("isolation member has no fast-fixture host class")?;
    if class == "hosted" {
        return hosted_host_enclosure_floor(policy);
    }
    let scoped = matches!(
        policy
            .get("process_scopes")
            .and_then(|scopes| scopes.get("mode"))
            .and_then(serde_json::Value::as_str),
        Some("required")
    );
    if !scoped {
        return Ok(());
    }
    policy.insert(
        "process_scopes".to_owned(),
        serde_json::json!({ "mode": "unconfigured" }),
    );
    let floor = policy
        .get_mut("requires_capabilities")
        .and_then(serde_json::Value::as_array_mut)
        .context("isolation policy has no requires_capabilities list")?;
    let scoped_only = |name: &str| {
        lillux::process_control::is_scope_capability(name)
            || name == ryeos_engine::isolation::ISOLATION_NAMESPACES
    };
    let mut retained = Vec::with_capacity(floor.len());
    for entry in floor.drain(..) {
        match &entry {
            serde_json::Value::String(name) => {
                if !scoped_only(name) {
                    retained.push(entry);
                }
            }
            serde_json::Value::Object(spec) => {
                if let Some(name) = spec.get("name").and_then(serde_json::Value::as_str) {
                    if !scoped_only(name) {
                        retained.push(entry);
                    }
                    continue;
                }
                let names = spec
                    .get("any_of")
                    .and_then(serde_json::Value::as_array)
                    .context("isolation floor entry names neither a name nor an any_of set")?;
                let kept = names
                    .iter()
                    .filter(|name| name.as_str().is_none_or(|name| !scoped_only(name)))
                    .cloned()
                    .collect::<Vec<_>>();
                anyhow::ensure!(
                    !kept.is_empty(),
                    "isolation floor entry {entry} can be met only by per-scope capabilities"
                );
                let mut narrowed = spec.clone();
                narrowed.insert("any_of".to_owned(), serde_json::Value::Array(kept));
                retained.push(serde_json::Value::Object(narrowed));
            }
            other => anyhow::bail!("isolation floor entry {other} has an unknown shape"),
        }
    }
    *floor = retained;
    if policy
        .get("proc_filesystem")
        .and_then(serde_json::Value::as_str)
        == Some("pid_namespace_nested")
    {
        policy.insert(
            "proc_filesystem".to_owned(),
            serde_json::Value::String("pid_namespace".to_owned()),
        );
    }
    let typed: ryeos_engine::isolation::IsolationPolicyDocument = serde_json::from_value(
        isolation
            .get("policy")
            .cloned()
            .context("isolation member has no policy mapping")?,
    )
    .context("parse direct-host fixture isolation policy")?;
    ryeos_engine::isolation::IsolationRuntime::validate_policy_document(&typed)
        .map_err(|error| anyhow::anyhow!("{error}"))
        .context("validate direct-host fixture isolation policy")?;
    Ok(())
}

/// Write the node-signed admission record for the bundle installed at
/// `bundle_root`, as an install's act leaves it.
pub fn admit_fixture_bundle(
    state_path: &Path,
    bundle_name: &str,
    bundle_root: &Path,
    node: &Ed25519SigningKey,
) -> Result<()> {
    let installer = format!("pid:v1:{}", "ab".repeat(32)).parse()?;
    admit_fixture_bundle_installed_by(state_path, bundle_name, bundle_root, node, installer)
}

/// Like [`admit_fixture_bundle`], with the record naming the identity that
/// `installer_key` acts for as the installer.
pub fn admit_fixture_bundle_as_key(
    state_path: &Path,
    bundle_name: &str,
    bundle_root: &Path,
    node: &Ed25519SigningKey,
    installer_key: &Ed25519SigningKey,
) -> Result<()> {
    let installer = solo_identity(&lillux::signature::compute_fingerprint(
        &installer_key.public_key(),
    ))?;
    admit_fixture_bundle_installed_by(state_path, bundle_name, bundle_root, node, installer)
}

fn admit_fixture_bundle_installed_by(
    state_path: &Path,
    bundle_name: &str,
    bundle_root: &Path,
    node: &Ed25519SigningKey,
    installer: ryeos_node_runtime::identity::PrincipalId,
) -> Result<()> {
    let act = ryeos_node_runtime::bundle_admission::admission_act(
        state_path,
        node,
        bundle_name,
        bundle_root,
        installer,
        &[],
    )?;
    let write = &act.writes[0];
    let target = state_path.join(&write.target);
    if let Some(parent) = target.parent() {
        fs::create_dir_all(parent)?;
    }
    let ryeos_node_runtime::act_applier::Change::Put(bytes) = &write.change else {
        anyhow::bail!("an admission record is put");
    };
    fs::write(target, bytes).context("write the fixture admission record")
}

/// Narrow the `hosted` class floor to what a directly spawned test daemon can
/// prove.
///
/// The authored `hosted` floor requires `recovery:enclosure_trusted_init` and
/// `termination:enclosure_trusted_init`, graded `measured` or `trusted`. The
/// node proves those only when its parent is pid 1 of a private pid namespace
/// and is named in `enclosure_inits`
/// (`lillux::process_control::decide_enclosure_exit`), and the recovery name
/// also needs a private cgroup namespace. A fixture daemon is a child of the
/// test process in the host's pid namespace, so neither can ever hold on a
/// CI runner or a developer machine.
///
/// The fixture removes exactly those two named entries from
/// `requires_capabilities` and changes nothing else: mode, trusted
/// process-group acceptance, backend, proc filesystem and the rest of the floor
/// (`accounting` or swap-absence, `storage:durable_root`, `time`) stay as
/// authored. The `sessions:trusted_process_group` guarantee does not depend on
/// the enclosure proof, so trusted-lane launches are judged as shipped. What
/// this leaves untested is hosted orphan recovery across a node restart, which
/// rests on the enclosure proof. The result is signed by the fixture node key
/// and never shipped.
fn hosted_host_enclosure_floor(
    policy: &mut serde_json::Map<String, serde_json::Value>,
) -> Result<()> {
    let floor = policy
        .get_mut("requires_capabilities")
        .and_then(serde_json::Value::as_array_mut)
        .context("isolation policy has no requires_capabilities list")?;
    let enclosure_only = |name: &str| {
        name == lillux::process_control::RECOVERY_ENCLOSURE_TRUSTED_INIT
            || name == lillux::process_control::TERMINATION_ENCLOSURE_TRUSTED_INIT
    };
    floor.retain(|entry| {
        let name = match entry {
            serde_json::Value::String(name) => Some(name.as_str()),
            serde_json::Value::Object(spec) => spec.get("name").and_then(serde_json::Value::as_str),
            _ => None,
        };
        !name.is_some_and(enclosure_only)
    });
    Ok(())
}

/// The substrate identity a fixture node records: the native digest of the
/// `ryeosd` and `ryeos` built beside the test executables, so `ryeos start`
/// finds the node's binaries unchanged. Only a build without the CLI beside
/// the daemon (which never runs `ryeos start`) records a fixed placeholder;
/// any other failure to compute the digest fails the fixture.
fn fixture_substrate_digest() -> Result<String> {
    // A CLI built into its own target directory (`RYEOS_TEST_CLI_BINARY`) is
    // the one `ryeos start` runs, from an install layout that holds it beside
    // the daemon, so that layout is what the node's binaries are.
    if std::env::var_os("RYEOS_TEST_CLI_BINARY").is_some_and(|v| !v.is_empty()) {
        let cli = super::ryeos_binary();
        let bin_dir = cli.parent().context("the installed ryeos has a bin dir")?;
        return ryeos_node::native_substrate::native_substrate_image_digest(bin_dir)
            .context("compute the fixture's native substrate digest");
    }
    let daemon = super::ryeosd_binary();
    let bin_dir = daemon.parent().context("ryeosd binary has a parent dir")?;
    if !bin_dir
        .join(format!("ryeos{}", std::env::consts::EXE_SUFFIX))
        .exists()
    {
        return Ok(format!("sha256:{}", "1".repeat(64)));
    }
    ryeos_node::native_substrate::native_substrate_image_digest(bin_dir)
        .context("compute the fixture's native substrate digest")
}

#[cfg(test)]
mod host_class_tests {
    use super::FastFixtureProfile;

    #[test]
    fn selecting_local_from_a_profile_that_declares_it_gives_local() {
        let class = FastFixtureProfile::StandardLocal
            .host_class(["hosted", "local", "local_unconfined"])
            .unwrap();
        assert_eq!(class, "local");
        // The default selection of the same profile stays unconfined.
        let default = FastFixtureProfile::Standard
            .host_class(["hosted", "local", "local_unconfined"])
            .unwrap();
        assert_eq!(default, "local_unconfined");
    }

    #[test]
    fn a_profile_that_does_not_declare_local_is_refused_naming_the_class() {
        let error = FastFixtureProfile::StandardLocal
            .host_class(["hosted", "local_unconfined"])
            .unwrap_err()
            .to_string();
        assert!(error.contains("declares no local host class"), "{error}");
        assert!(error.contains("hosted, local_unconfined"), "{error}");
    }
}
