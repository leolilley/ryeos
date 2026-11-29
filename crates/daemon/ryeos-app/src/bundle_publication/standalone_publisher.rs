//! Standalone, policy-pinned authorities for the constrained publisher.

use std::sync::Arc;

use anyhow::{Context as _, bail};
use ryeos_state::{
    external_content::products::qualification::{
        ProductQualificationEvidence, ProductQualificationPolicySource,
    },
    objects::{AdmittedLaunchArtifactIdentity, Attestation, ExternalContentManifestObject},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use super::{
    BundleReleaseEvidenceProof, PublisherMaterializationProof, ReleasePolicyBinding,
    publisher::{ConstrainedBundleTreePublisher, SignedBundleTree, VerifiedPublisherCandidate},
};

/// Closed identity of the standalone publisher operation surface. The
/// executable artifact is measured separately so a rebuild cannot retain the
/// authority of another binary merely by repeating this definition.
const PUBLISHER_TOOL_DEFINITION_V1: &[u8] = b"ryeos.standalone-bundle-publisher.v1\nPOST /v1/bundle-recipe/authorize-build\nPOST /v1/bundle-recipe/authorize-capture\nPOST /v1/substrate-core/authorize-recipe\nPOST /v1/substrate-build/authorize-recipe\nPOST /v1/bundle-tree/sign\nPOST /v1/bundle-generation/authorize\nPOST /v1/substrate-release/authorize\nPOST /v1/bundle-catalog/authorize-successor\n";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ObservedPublisherToolIdentity {
    pub schema: String,
    pub effective_definition_digest: String,
    pub artifact_identity_hash: String,
}

impl ObservedPublisherToolIdentity {
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.schema == "ryeos.observed_bundle_publisher_tool.v1",
            "unsupported observed publisher tool schema"
        );
        require_hash(
            &self.effective_definition_digest,
            "observed publisher tool definition",
        )?;
        require_hash(
            &self.artifact_identity_hash,
            "observed publisher tool artifact",
        )
    }
}

pub fn observe_publisher_tool(
    executable: &std::path::Path,
) -> anyhow::Result<ObservedPublisherToolIdentity> {
    let pinned = lillux::open_pinned_regular_file_no_follow(executable)
        .with_context(|| format!("pin publisher executable {}", executable.display()))?;
    observe_pinned_publisher_tool(&pinned)
}

/// Measure an already pinned publisher executable, so the bytes measured are
/// those of the file whose ownership the caller checked.
pub fn observe_pinned_publisher_tool(
    pinned: &lillux::PinnedRegularFile,
) -> anyhow::Result<ObservedPublisherToolIdentity> {
    let observation = pinned.observation()?;
    anyhow::ensure!(
        observation.size() > 0 && observation.size() <= 256 * 1024 * 1024,
        "publisher executable is empty or exceeds the measurement bound"
    );
    let artifact_identity_hash = pinned.digest_stable_exact(&observation)?;
    Ok(ObservedPublisherToolIdentity {
        schema: "ryeos.observed_bundle_publisher_tool.v1".to_owned(),
        effective_definition_digest: format!("{:x}", Sha256::digest(PUBLISHER_TOOL_DEFINITION_V1)),
        artifact_identity_hash,
    })
}

/// Measure the inode that is actually executing, not a pathname that could be
/// replaced after process start.
pub fn observe_current_publisher_tool() -> anyhow::Result<ObservedPublisherToolIdentity> {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd as _;
        let executable = std::fs::File::open("/proc/self/exe")
            .context("open current publisher executable descriptor")?;
        lillux::validate_current_executable_descriptor(executable.as_raw_fd() as u32)
            .map_err(anyhow::Error::msg)?;
        let metadata = executable.metadata()?;
        anyhow::ensure!(
            metadata.len() > 0 && metadata.len() <= 256 * 1024 * 1024,
            "running publisher executable is empty or exceeds the measurement bound"
        );
        let (artifact_identity_hash, after) =
            lillux::digest_open_regular_file_stable_exact(&executable, metadata.len())?;
        anyhow::ensure!(
            metadata.len() == after.len(),
            "running publisher executable changed while it was measured"
        );
        Ok(ObservedPublisherToolIdentity {
            schema: "ryeos.observed_bundle_publisher_tool.v1".to_owned(),
            effective_definition_digest: format!(
                "{:x}",
                Sha256::digest(PUBLISHER_TOOL_DEFINITION_V1)
            ),
            artifact_identity_hash,
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        observe_publisher_tool(&std::env::current_exe()?)
    }
}

/// The only mode a publisher secret (its signing key or the bearer it shares
/// with the release node's daemon) may carry: readable and writable by its
/// owning account alone, with no set-id or sticky bits.
const PRIVATE_SECRET_MODE: u32 = 0o600;

/// Bound on a bearer file. The publisher server separately requires 1 to 4096
/// bytes once line endings are trimmed.
pub const MAX_BEARER_FILE_BYTES: u64 = 8 * 1024;

/// Bound on a standalone publisher policy file.
const MAX_PUBLISHER_POLICY_BYTES: u64 = 1024 * 1024;

/// Open one secret of the constrained publisher boundary: an absolute path
/// pinned without following any component, a single-link regular file owned
/// by the reading account, with mode exactly 0600. The caller reads the bytes
/// through the returned descriptor, so what was checked is what is read.
pub fn open_private_secret_file(
    path: &std::path::Path,
    what: &str,
) -> anyhow::Result<lillux::PinnedRegularFile> {
    anyhow::ensure!(path.is_absolute(), "{what} path must be absolute");
    let file = lillux::open_pinned_regular_file_no_follow(path)
        .with_context(|| format!("open {what} {}", path.display()))?;
    file.require_owner(lillux::effective_uid()?)
        .with_context(|| format!("{what} must be a single-link file owned by this account"))?;
    let mode = file.observation()?.full_permission_mode()?;
    anyhow::ensure!(
        mode == PRIVATE_SECRET_MODE,
        "{what} must have mode exactly 0600, found {mode:o}"
    );
    Ok(file)
}

/// Read a bearer file through `open_private_secret_file`, trimming one
/// trailing line ending as the publisher server expects.
pub fn read_private_bearer_file(
    path: &std::path::Path,
) -> anyhow::Result<zeroize::Zeroizing<String>> {
    let file = open_private_secret_file(path, "publisher bearer file")?;
    let bytes = zeroize::Zeroizing::new(
        file.read_stable_bounded(&file.observation()?, MAX_BEARER_FILE_BYTES)
            .context("read publisher bearer file")?,
    );
    let text = std::str::from_utf8(&bytes).context("publisher bearer file is not UTF-8")?;
    Ok(zeroize::Zeroizing::new(
        text.trim_end_matches(['\r', '\n']).to_owned(),
    ))
}

/// A measured publisher executable proves what runs only when its bytes
/// cannot change between measurement and exec. The file and every directory
/// above it must be owned by the administrator and writable by nobody else,
/// so the node's own account cannot replace it.
pub fn open_administrator_owned_executable(
    path: &std::path::Path,
) -> anyhow::Result<lillux::PinnedRegularFile> {
    anyhow::ensure!(
        path.is_absolute(),
        "publisher executable path must be absolute"
    );
    let parent = path
        .parent()
        .context("publisher executable path has no parent directory")?;
    let name = path
        .file_name()
        .context("publisher executable path has no file name")?;
    let directory = lillux::PinnedDirectory::open_owned_hierarchy(parent, 0)
        .with_context(|| {
            format!(
                "publisher executable directory {} and every directory above it must be \
                 administrator-owned and not group- or other-writable",
                parent.display()
            )
        })?
        .context("publisher executable directory is absent")?;
    let file = directory
        .open_pinned_regular(name, false)?
        .context("publisher executable is absent")?;
    file.require_owner(0)
        .context("publisher executable must be administrator-owned and not writable by others")?;
    file.require_executable()?;
    Ok(file)
}

/// Read a standalone publisher policy without following any path component.
/// The file must be owned by this account and not writable by others.
pub fn read_standalone_publisher_policy(
    path: &std::path::Path,
) -> anyhow::Result<StandalonePublisherPolicy> {
    anyhow::ensure!(path.is_absolute(), "publisher policy path must be absolute");
    let file = lillux::open_pinned_regular_file_no_follow(path)
        .with_context(|| format!("open standalone publisher policy {}", path.display()))?;
    file.require_owner(lillux::effective_uid()?)
        .context("standalone publisher policy must be owned by this account")?;
    let bytes = file.read_stable_bounded(&file.observation()?, MAX_PUBLISHER_POLICY_BYTES)?;
    let policy: StandalonePublisherPolicy =
        serde_json::from_slice(&bytes).context("decode standalone publisher policy")?;
    policy.validate()?;
    Ok(policy)
}

/// The one catalog a node's declared constrained publisher serves.
pub const DECLARED_PUBLISHER_CATALOG: &str = "official";

/// Check a node's declared publisher against the applied `bundle_publication`
/// section, unprivileged, as the node's account: at host setup and at each
/// daemon start. The executable is opened through its administrator-owned
/// hierarchy and measured from that pinned file; the key is opened as a
/// node-owned 0600 secret; the prepared policy is read without following
/// links. Any mismatch is refused, naming what differs.
pub fn verify_declared_publisher(
    section: &ryeos_node_runtime::node_policy::sections::bundle_publication::BundlePublicationPolicy,
    executable: &std::path::Path,
    key_file: &std::path::Path,
    policy_file: &std::path::Path,
) -> anyhow::Result<()> {
    let pinned = open_administrator_owned_executable(executable)?;
    let observed = observe_pinned_publisher_tool(&pinned)?;
    let key = open_private_secret_file(key_file, "publisher signing key")?;
    let identity = ryeos_node_runtime::identity::NodeIdentity::load_from_pinned_file(&key)
        .context("load publisher signing key")?;
    drop(key);
    let prepared = read_standalone_publisher_policy(policy_file)?;
    require_declared_publisher(section, identity.fingerprint(), &observed, &prepared)
}

/// The comparisons of `verify_declared_publisher`, over values already read.
pub fn require_declared_publisher(
    section: &ryeos_node_runtime::node_policy::sections::bundle_publication::BundlePublicationPolicy,
    key_fingerprint: &str,
    observed: &ObservedPublisherToolIdentity,
    prepared: &StandalonePublisherPolicy,
) -> anyhow::Result<()> {
    section.validate()?;
    observed.validate()?;
    let catalog = section
        .require_catalog(DECLARED_PUBLISHER_CATALOG)
        .context("the applied bundle_publication section has no `official` catalog")?;
    anyhow::ensure!(
        catalog.publisher_fingerprint == key_fingerprint,
        "publisher key fingerprint {key_fingerprint} is not the `official` catalog's \
         publisher_fingerprint {}",
        catalog.publisher_fingerprint
    );
    anyhow::ensure!(
        catalog.publisher_tool_artifact_identity_hash == observed.artifact_identity_hash
            && catalog.publisher_tool_effective_definition_digest
                == observed.effective_definition_digest,
        "publisher executable bytes {} are not the `official` catalog's measured \
         publisher_tool_artifact_identity_hash {}",
        observed.artifact_identity_hash,
        catalog.publisher_tool_artifact_identity_hash
    );
    let expected =
        StandalonePublisherPolicy::from_node_policy(section, DECLARED_PUBLISHER_CATALOG)?;
    anyhow::ensure!(
        lillux::canonical_json(&serde_json::to_value(&expected)?)?
            == lillux::canonical_json(&serde_json::to_value(prepared)?)?,
        "the prepared publisher policy file is not the policy derived from the applied \
         `official` catalog; prepare it again with `ryeos-bundle-publisher --prepare-policy`"
    );
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StandalonePublisherPolicy {
    pub schema: String,
    pub catalog_namespace: String,
    pub catalog_publisher_fingerprint: String,
    pub bundle_publication_policy_section_digest: String,
    pub trust_epoch: u64,
    pub calibration_execution_environment:
        ryeos_node_runtime::calibration_policy::CalibrationEnvironmentEvidence,
    pub qualification_signer_public_key: [u8; 32],
    pub qualification_signer_fingerprint: String,
    pub portable_qualification_policy: ProductQualificationPolicySource,
    pub portable_qualification_verifier_effective_definition_digest: String,
    pub portable_qualification_verifier_artifact_identity: AdmittedLaunchArtifactIdentity,
    pub required_portable_qualification_claims: Vec<String>,
    pub native_qualification_policy: ProductQualificationPolicySource,
    pub native_qualification_verifier_effective_definition_digest: String,
    pub native_qualification_verifier_artifact_identity: AdmittedLaunchArtifactIdentity,
    pub required_native_qualification_claims: Vec<String>,
    pub substrate_qualification_policy: ProductQualificationPolicySource,
    pub substrate_qualification_verifier_effective_definition_digest: String,
    pub substrate_qualification_verifier_artifact_identity: AdmittedLaunchArtifactIdentity,
    pub required_substrate_qualification_claims: Vec<String>,
    pub core_seed_qualification_policy: ProductQualificationPolicySource,
    pub core_seed_qualification_verifier_effective_definition_digest: String,
    pub core_seed_qualification_verifier_artifact_identity: AdmittedLaunchArtifactIdentity,
    pub required_core_seed_qualification_claims: Vec<String>,
    pub substrate_build_signer_public_key: [u8; 32],
    pub substrate_build_signer_fingerprint: String,
    pub publisher_tool_effective_definition_digest: String,
    pub publisher_tool_artifact_identity_hash: String,
}

impl StandalonePublisherPolicy {
    /// Derive publisher pins from the exact same typed section installed on
    /// release, source and consumer nodes. This does not discover or authorize
    /// identities: the operator supplies the measured section explicitly.
    pub fn from_node_policy(
        section: &ryeos_node_runtime::node_policy::sections::bundle_publication::BundlePublicationPolicy,
        namespace: &str,
    ) -> anyhow::Result<Self> {
        section.validate()?;
        let catalog = section.require_catalog(namespace)?;
        anyhow::ensure!(!catalog.frozen, "catalog is frozen");
        let policy = Self {
            schema: "ryeos.standalone_bundle_publisher_policy.v2".into(),
            core_seed_qualification_policy: catalog.core_seed_qualification_policy.clone(),
            core_seed_qualification_verifier_effective_definition_digest: catalog
                .core_seed_qualification_verifier_effective_definition_digest
                .clone(),
            core_seed_qualification_verifier_artifact_identity: catalog
                .core_seed_qualification_verifier_artifact_identity
                .clone(),
            required_core_seed_qualification_claims: catalog
                .required_core_seed_qualification_claims
                .clone(),
            catalog_namespace: catalog.namespace.clone(),
            catalog_publisher_fingerprint: catalog.publisher_fingerprint.clone(),
            bundle_publication_policy_section_digest: section.section_digest()?,
            trust_epoch: catalog.trust_epoch,
            calibration_execution_environment: catalog.calibration_execution_environment.clone(),
            qualification_signer_public_key: catalog.qualification_signer_public_key,
            qualification_signer_fingerprint: catalog.qualification_signer_fingerprint.clone(),
            portable_qualification_policy: catalog.portable_qualification_policy.clone(),
            portable_qualification_verifier_effective_definition_digest: catalog
                .portable_qualification_verifier_effective_definition_digest
                .clone(),
            portable_qualification_verifier_artifact_identity: catalog
                .portable_qualification_verifier_artifact_identity
                .clone(),
            required_portable_qualification_claims: catalog
                .required_portable_qualification_claims
                .clone(),
            native_qualification_policy: catalog.native_qualification_policy.clone(),
            native_qualification_verifier_effective_definition_digest: catalog
                .native_qualification_verifier_effective_definition_digest
                .clone(),
            native_qualification_verifier_artifact_identity: catalog
                .native_qualification_verifier_artifact_identity
                .clone(),
            required_native_qualification_claims: catalog
                .required_native_qualification_claims
                .clone(),
            substrate_qualification_policy: catalog.substrate_qualification_policy.clone(),
            substrate_qualification_verifier_effective_definition_digest: catalog
                .substrate_qualification_verifier_effective_definition_digest
                .clone(),
            substrate_qualification_verifier_artifact_identity: catalog
                .substrate_qualification_verifier_artifact_identity
                .clone(),
            required_substrate_qualification_claims: catalog
                .required_substrate_qualification_claims
                .clone(),
            substrate_build_signer_public_key: catalog.substrate_build_signer_public_key,
            substrate_build_signer_fingerprint: catalog.substrate_build_signer_fingerprint.clone(),
            publisher_tool_effective_definition_digest: catalog
                .publisher_tool_effective_definition_digest
                .clone(),
            publisher_tool_artifact_identity_hash: catalog
                .publisher_tool_artifact_identity_hash
                .clone(),
        };
        policy.validate()?;
        Ok(policy)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.schema == "ryeos.standalone_bundle_publisher_policy.v2",
            "unsupported standalone publisher policy schema"
        );
        require_hash(
            &self.bundle_publication_policy_section_digest,
            "bundle publication policy",
        )?;
        require_hash(
            &self.catalog_publisher_fingerprint,
            "catalog publisher fingerprint",
        )?;
        require_hash(
            &self.portable_qualification_verifier_effective_definition_digest,
            "portable qualification verifier definition",
        )?;
        require_hash(
            &self.native_qualification_verifier_effective_definition_digest,
            "native qualification verifier definition",
        )?;
        require_hash(
            &self.substrate_qualification_verifier_effective_definition_digest,
            "substrate qualification verifier definition",
        )?;
        require_hash(
            &self.publisher_tool_effective_definition_digest,
            "publisher tool definition",
        )?;
        require_hash(
            &self.publisher_tool_artifact_identity_hash,
            "publisher tool artifact",
        )?;
        anyhow::ensure!(
            !self.catalog_namespace.is_empty() && self.catalog_namespace.len() <= 256,
            "invalid catalog namespace"
        );
        anyhow::ensure!(self.trust_epoch > 0, "trust epoch must be nonzero");
        self.calibration_execution_environment.validate()?;
        require_closed_bundle_qualification(
            &self.portable_qualification_policy,
            &self.required_portable_qualification_claims,
            "config:bundle-release/portable-qualification",
            ryeos_bundle_publication_contract::PORTABLE_QUALIFIER,
            "portable_bundle_release_checks_v1",
        )?;
        require_closed_bundle_qualification(
            &self.native_qualification_policy,
            &self.required_native_qualification_claims,
            "config:bundle-release/native-qualification",
            "tool:ryeos/bundle-release/native-qualify",
            "native_bundle_release_checks_v1",
        )?;
        self.core_seed_qualification_policy.validate()?;
        self.core_seed_qualification_verifier_artifact_identity
            .validate()?;
        require_hash(
            &self.core_seed_qualification_verifier_effective_definition_digest,
            "Core seed verifier definition",
        )?;
        anyhow::ensure!(
            self.core_seed_qualification_policy.canonical_ref
                == ryeos_bundle_publication_contract::CORE_SEED_QUALIFICATION_POLICY
                && self.core_seed_qualification_policy.policy.verifier_ref
                    == ryeos_bundle_publication_contract::CORE_SEED_QUALIFIER
                && self
                    .core_seed_qualification_policy
                    .policy
                    .verifier_parameters
                    == serde_json::json!({})
                && self
                    .core_seed_qualification_policy
                    .policy
                    .subject_declaration_id
                    == "subject"
                && self.core_seed_qualification_policy.policy.allowed_claims
                    == [
                        ryeos_bundle_publication_contract::CORE_SEED_QUALIFICATION_CLAIM.to_owned()
                    ]
                && self.required_core_seed_qualification_claims
                    == vec![
                        ryeos_bundle_publication_contract::CORE_SEED_QUALIFICATION_CLAIM.to_owned()
                    ],
            "invalid Core seed qualification policy pins"
        );
        require_closed_bundle_qualification(
            &self.substrate_qualification_policy,
            &self.required_substrate_qualification_claims,
            "config:bundle-release/substrate-qualification",
            ryeos_bundle_publication_contract::SUBSTRATE_QUALIFIER,
            "substrate_release_checks_v1",
        )?;
        require_distinct_qualification_verifiers(
            &self.portable_qualification_policy.policy.verifier_ref,
            &self.native_qualification_policy.policy.verifier_ref,
            &self.core_seed_qualification_policy.policy.verifier_ref,
            &self.substrate_qualification_policy.policy.verifier_ref,
        )?;
        let qualification_key =
            lillux::crypto::VerifyingKey::from_bytes(&self.qualification_signer_public_key)?;
        anyhow::ensure!(
            lillux::crypto::fingerprint(&qualification_key)
                == self.qualification_signer_fingerprint,
            "qualification signer key and fingerprint disagree"
        );
        let substrate_build_key =
            lillux::crypto::VerifyingKey::from_bytes(&self.substrate_build_signer_public_key)?;
        anyhow::ensure!(
            lillux::crypto::fingerprint(&substrate_build_key)
                == self.substrate_build_signer_fingerprint,
            "substrate build signer key and fingerprint disagree"
        );
        self.portable_qualification_verifier_artifact_identity
            .validate()?;
        self.native_qualification_verifier_artifact_identity
            .validate()?;
        self.substrate_qualification_verifier_artifact_identity
            .validate()?;
        anyhow::ensure!(
            !self.required_substrate_qualification_claims.is_empty()
                && self
                    .required_substrate_qualification_claims
                    .windows(2)
                    .all(|pair| pair[0] < pair[1]),
            "substrate qualification claims must be sorted, unique, and non-empty"
        );
        anyhow::ensure!(
            self.required_substrate_qualification_claims == ["substrate_release_checks_v1"],
            "substrate qualification requires the closed substrate release claim"
        );
        Ok(())
    }

    pub fn require_observed_tool(
        &self,
        observed: &ObservedPublisherToolIdentity,
    ) -> anyhow::Result<()> {
        observed.validate()?;
        anyhow::ensure!(
            self.publisher_tool_effective_definition_digest == observed.effective_definition_digest
                && self.publisher_tool_artifact_identity_hash == observed.artifact_identity_hash,
            "observed publisher tool identity violates pinned policy"
        );
        Ok(())
    }
}

fn require_distinct_qualification_verifiers(
    portable: &str,
    native: &str,
    core_seed: &str,
    substrate: &str,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        portable != native
            && portable != core_seed
            && portable != substrate
            && native != core_seed
            && native != substrate
            && core_seed != substrate,
        "portable, native, Core seed, and substrate qualification policies must use pairwise-distinct verifiers"
    );
    Ok(())
}

fn require_closed_bundle_qualification(
    policy: &ProductQualificationPolicySource,
    required_claims: &[String],
    policy_ref: &str,
    verifier_ref: &str,
    claim: &str,
) -> anyhow::Result<()> {
    policy.validate()?;
    anyhow::ensure!(
        policy.canonical_ref == policy_ref
            && policy.policy.verifier_ref == verifier_ref
            && policy.policy.subject_declaration_id == "subject"
            && policy.policy.verifier_parameters == serde_json::json!({})
            && policy.policy.allowed_claims == [claim.to_owned()]
            && required_claims == [claim.to_owned()],
        "bundle qualification must use its exact lane policy, verifier, and claim"
    );
    Ok(())
}

#[cfg(test)]
mod policy_invariant_tests {
    use super::{
        expected_non_core_selections, require_distinct_qualification_verifiers,
        require_non_core_release_input, require_non_core_selections,
    };
    use ryeos_bundle_publication_contract::{
        BUNDLE_GENERATION_KIND, BUNDLE_GENERATION_SCHEMA, BundleGeneration, BundlePayloadOwnership,
        BundleTarget,
    };
    use ryeos_node_runtime::calibration_policy::{
        CalibrationEnvironmentSelection, CalibrationProductSelection,
    };
    use serde_json::{Value, json};

    /// Payload ownership for `example`: one native payload granting
    /// `features`, or a data-only bundle.
    fn ownership(native: bool, features: &[&str]) -> BundlePayloadOwnership {
        let (data_only, bundles) = if native {
            (
                json!([]),
                json!([{
                    "bundle_name": "example",
                    "bundle_sets": ["example"],
                    "host_features": [],
                    "payloads": [{
                        "binary": "example-bin", "cargo_package": "example-bin",
                        "build_class": "release", "cargo_features": features
                    }]
                }]),
            )
        } else {
            (json!(["example"]), json!([]))
        };
        BundlePayloadOwnership::from_current_value(&json!({
            "schema": "ryeos.bundle_payload_ownership.v2",
            "kind": "bundle_payload_ownership",
            "host_packages": [],
            "no_default_features_packages": ["example-bin"],
            "feature_implications": {},
            "data_only_bundles": data_only,
            "host_only_bundles": [],
            "bundles": bundles,
        }))
        .unwrap()
    }

    fn release_input(native: bool, features: &[&str]) -> Value {
        let target = if native {
            json!({"kind":"triple","triple":"x86_64-unknown-linux-gnu"})
        } else {
            json!({"kind":"portable"})
        };
        json!({
            "schema": "ryeos.bundle_release_input_plan.v2",
            "project_path": "/source",
            "bundle_name": "example",
            "authored_manifest": {
                "name": "example", "version": "1.0.0",
                "provides_kinds": [], "requires_kinds": []
            },
            "source_snapshot_hash": "a".repeat(64),
            "predecessor_generation_hash": null,
            "target": target,
            "build_profile": "release",
            "payload_ownership_item_ref": "config:bundle-release/payload-ownership",
            "payload_ownership_content_hash": ownership(native, features).content_hash().unwrap(),
            "payloads": if native { json!([{
                "bundle":"example", "binary":"example-bin", "cargo_package":"example-bin",
                "build_class":"release", "bundle_sets":["example"], "required_features":features
            }]) } else { json!([]) },
            "cargo_packages": if native { json!(["example-bin"]) } else { json!([]) },
            "cargo_feature_selections": if native { json!([{"cargo_package":"example-bin","features":features}]) } else { json!([]) },
            "build_classes": if native { json!(["release"]) } else { json!([]) },
            "requires_binary_build": native,
            "clean_output_required": true,
            "ambient_target_reuse_allowed": false
        })
    }

    fn generation(target: Value, owner_hash: String) -> BundleGeneration {
        serde_json::from_value(json!({
            "schema": BUNDLE_GENERATION_SCHEMA,
            "kind": BUNDLE_GENERATION_KIND,
            "bundle_name": "example",
            "authored_version": "1.0.0",
            "content_manifest_hash": "c".repeat(64),
            "manifest_item_hash": "d".repeat(64),
            "target": target,
            "build_profile": "release",
            "substrate_protocol": 1,
            "bundle_manifest_format": "ryeos.bundle-manifest/v1",
            "accepted_product_result_hash": "e".repeat(64),
            "selected_product_identity": "example",
            "selected_product_witness": "f".repeat(64),
            "publisher_materialization_result_hash": "1".repeat(64),
            "accepted_capture_result_hash": "2".repeat(64),
            "selected_signed_product_identity": "signed_example",
            "selected_signed_product_witness": "3".repeat(64),
            "payload_ownership_hash": owner_hash,
            "source_snapshot_hash": "a".repeat(64),
            "qualification_evidence_hashes": ["4".repeat(64)],
            "provenance_hash": null,
            "sbom_hash": null
        }))
        .unwrap()
    }

    fn environment() -> CalibrationEnvironmentSelection {
        let selection = |product: char, qualification: char| CalibrationProductSelection {
            product_witness_hash: product.to_string().repeat(64),
            qualification_attestation_hash: qualification.to_string().repeat(64),
        };
        CalibrationEnvironmentSelection {
            python_runtime: selection('a', 'b'),
            platform: selection('c', 'd'),
            cargo_vendor: selection('e', 'f'),
            static_link_inputs: selection('1', '2'),
        }
    }

    #[test]
    fn qualification_verifiers_are_pairwise_distinct() {
        assert!(
            require_distinct_qualification_verifiers("portable", "native", "core", "substrate")
                .is_ok()
        );
        assert!(
            require_distinct_qualification_verifiers("same", "same", "core", "substrate").is_err()
        );
        assert!(
            require_distinct_qualification_verifiers("portable", "same", "same", "substrate")
                .is_err()
        );
        assert!(
            require_distinct_qualification_verifiers("portable", "native", "same", "same").is_err()
        );
        assert!(
            require_distinct_qualification_verifiers("same", "native", "core", "same").is_err()
        );
    }

    #[test]
    fn non_core_release_metadata_must_match_authenticated_input_in_both_lanes() {
        let portable_owner = ownership(false, &[]);
        let native_owner = ownership(true, &[]);
        let portable_input = release_input(false, &[]);
        let native_input = release_input(true, &[]);
        let portable_generation = generation(
            portable_input["target"].clone(),
            portable_owner.content_hash().unwrap(),
        );
        let native_generation = generation(
            native_input["target"].clone(),
            native_owner.content_hash().unwrap(),
        );
        let check =
            |generation: &BundleGeneration, input: &Value, owner: &BundlePayloadOwnership| {
                require_non_core_release_input(generation, input, owner)
            };
        assert!(check(&portable_generation, &portable_input, &portable_owner).is_ok());
        assert!(check(&native_generation, &native_input, &native_owner).is_ok());
        assert!(check(&portable_generation, &native_input, &portable_owner).is_err());
        assert!(check(&native_generation, &portable_input, &native_owner).is_err());
        for field in ["bundle_name", "source_snapshot_hash"] {
            let mut altered = portable_input.clone();
            altered[field] = json!("different");
            assert!(check(&portable_generation, &altered, &portable_owner).is_err());
        }
        let mut altered = portable_input.clone();
        altered["authored_manifest"]["version"] = json!("2.0.0");
        assert!(check(&portable_generation, &altered, &portable_owner).is_err());
    }

    #[test]
    fn consumer_resolves_committed_ownership_from_the_fetched_cas() {
        let temp = tempfile::tempdir().unwrap();
        let cas = lillux::CasStore::new(temp.path().to_path_buf());
        let owner = ownership(true, &["granted"]);
        let input = release_input(true, &["granted"]);
        // Absent from the CAS: refused.
        assert!(super::resolve_committed_ownership(&cas, &input).is_err());
        cas.store_object(&owner.to_value().unwrap()).unwrap();
        let resolved = super::resolve_committed_ownership(&cas, &input).unwrap();
        let generation = generation(input["target"].clone(), owner.content_hash().unwrap());
        assert!(require_non_core_release_input(&generation, &input, &resolved).is_ok());
        // A different ownership stored in the CAS does not satisfy the commitment.
        let other = ownership(true, &["forged"]);
        cas.store_object(&other.to_value().unwrap()).unwrap();
        let mut elsewhere = input.clone();
        elsewhere["payload_ownership_content_hash"] = json!(other.content_hash().unwrap());
        let widened = super::resolve_committed_ownership(&cas, &elsewhere).unwrap();
        assert!(require_non_core_release_input(&generation, &input, &widened).is_err());
        // Tampered bytes under the committed hash are refused.
        let hash = owner.content_hash().unwrap();
        let path = lillux::cas::shard_path(temp.path(), "objects", &hash, ".json");
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, other.to_value().unwrap().to_string()).unwrap();
        assert!(super::resolve_committed_ownership(&cas, &input).is_err());
    }

    #[test]
    fn proof_admits_granted_features_and_refuses_forged_ones() {
        let owner = ownership(true, &["granted"]);
        let generation = generation(
            release_input(true, &["granted"])["target"].clone(),
            owner.content_hash().unwrap(),
        );
        let granted = release_input(true, &["granted"]);
        assert!(require_non_core_release_input(&generation, &granted, &owner).is_ok());
        let forged = release_input(true, &["forged"]);
        assert!(require_non_core_release_input(&generation, &forged, &owner).is_err());
        let mut widened = granted.clone();
        widened["payloads"][0]["required_features"] = json!(["granted", "forged"]);
        widened["cargo_feature_selections"][0]["features"] = json!(["granted", "forged"]);
        assert!(require_non_core_release_input(&generation, &widened, &owner).is_err());
        let mut stripped = granted;
        stripped["cargo_feature_selections"][0]["features"] = json!([]);
        assert!(require_non_core_release_input(&generation, &stripped, &owner).is_err());
    }

    #[test]
    fn generation_ownership_binding_refuses_a_different_valid_ownership() {
        let owner = ownership(true, &["granted"]);
        let other = ownership(true, &["forged"]);
        let generation = generation(
            release_input(true, &["granted"])["target"].clone(),
            owner.content_hash().unwrap(),
        );
        assert!(super::require_generation_ownership(&generation, &owner).is_ok());
        let refusal = super::require_generation_ownership(&generation, &other)
            .unwrap_err()
            .to_string();
        assert!(refusal.contains(&owner.content_hash().unwrap()));
        assert!(refusal.contains(&other.content_hash().unwrap()));
    }

    #[test]
    fn build_and_capture_select_exact_phase_products_and_signed_build_witness() {
        let environment = environment();
        let portable = BundleTarget::Portable;
        let native = BundleTarget::Triple {
            triple: "x86_64-unknown-linux-gnu".to_owned(),
        };
        let build_witness = "3".repeat(64);
        for (target, build_count) in [(&portable, 1), (&native, 4)] {
            let build =
                expected_non_core_selections(&environment, target, false, &build_witness).unwrap();
            let capture =
                expected_non_core_selections(&environment, target, true, &build_witness).unwrap();
            assert_eq!(build.len(), build_count);
            assert_eq!(capture.len(), 2);
            assert!(
                require_non_core_selections(
                    &json!(build),
                    &environment,
                    target,
                    false,
                    &build_witness
                )
                .is_ok()
            );
            assert!(
                require_non_core_selections(
                    &json!(capture),
                    &environment,
                    target,
                    true,
                    &build_witness
                )
                .is_ok()
            );
            assert!(
                require_non_core_selections(
                    &json!(build),
                    &environment,
                    target,
                    true,
                    &build_witness
                )
                .is_err()
            );
            assert!(
                require_non_core_selections(
                    &json!(capture),
                    &environment,
                    target,
                    false,
                    &build_witness
                )
                .is_err()
            );
        }
        let capture =
            expected_non_core_selections(&environment, &native, true, &build_witness).unwrap();
        let mut wrong_witness = json!(capture);
        wrong_witness[1]["selection"]["witness_hash"] = json!("4".repeat(64));
        assert!(
            require_non_core_selections(
                &wrong_witness,
                &environment,
                &native,
                true,
                &build_witness,
            )
            .is_err()
        );
        let mut wrong_qualification = json!(capture);
        wrong_qualification[0]["selection"]["qualification_hash"] = json!("5".repeat(64));
        assert!(
            require_non_core_selections(
                &wrong_qualification,
                &environment,
                &native,
                true,
                &build_witness,
            )
            .is_err()
        );
        let mut wrong_root = json!(capture);
        wrong_root[1]["target"] = json!({"kind":"content_dependency","binding":"other"});
        assert!(
            require_non_core_selections(&wrong_root, &environment, &native, true, &build_witness,)
                .is_err()
        );
        let mut extra = json!(capture);
        extra.as_array_mut().unwrap().push(json!({
            "target":{"kind":"root"},
            "selection":{"declaration_id":"unexpected", "witness_hash":"6".repeat(64),
                "witness_source":{"kind":"local_capture"}, "qualification_hash":null, "remote_testimony":null}
        }));
        assert!(
            require_non_core_selections(&extra, &environment, &native, true, &build_witness,)
                .is_err()
        );
    }
}

pub struct StandalonePublisherProof {
    cas: Arc<lillux::CasStore>,
    policy: StandalonePublisherPolicy,
    qualification_key: lillux::crypto::VerifyingKey,
    /// `Some` pins the ownership every release input must select; `None`
    /// resolves each input's ownership from the proof's CAS by the content
    /// hash the input commits to.
    ownership: Option<ryeos_bundle_publication_contract::BundlePayloadOwnership>,
}

/// Content-addressed lookup of the ownership a release input commits to. The
/// hash lives inside a publisher-attested release input, so the object is
/// authentic exactly when it hashes to that commitment.
pub fn resolve_committed_ownership(
    cas: &lillux::CasStore,
    release_value: &serde_json::Value,
) -> anyhow::Result<ryeos_bundle_publication_contract::BundlePayloadOwnership> {
    let hash = release_value
        .get("payload_ownership_content_hash")
        .and_then(serde_json::Value::as_str)
        .context("release input names no payload ownership hash")?;
    anyhow::ensure!(
        lillux::cas::valid_hash(hash),
        "invalid payload ownership hash"
    );
    let value = cas
        .get_object(hash)?
        .context("payload ownership item is absent from the fetched CAS")?;
    let ownership =
        ryeos_bundle_publication_contract::BundlePayloadOwnership::from_current_value(&value)?;
    anyhow::ensure!(
        ownership.content_hash()? == hash,
        "payload ownership item differs from the hash the release input commits to"
    );
    Ok(ownership)
}

impl StandalonePublisherProof {
    fn ownership_for(
        &self,
        release_value: &serde_json::Value,
    ) -> anyhow::Result<ryeos_bundle_publication_contract::BundlePayloadOwnership> {
        match &self.ownership {
            Some(pinned) => Ok(pinned.clone()),
            None => resolve_committed_ownership(&self.cas, release_value),
        }
    }

    /// Prove against the ownership each release input commits to, resolved
    /// from `cas`. For a consumer that holds no release source or bundle.
    pub fn new_resolving(
        cas: Arc<lillux::CasStore>,
        policy: StandalonePublisherPolicy,
    ) -> anyhow::Result<Self> {
        policy.validate()?;
        let qualification_key =
            lillux::crypto::VerifyingKey::from_bytes(&policy.qualification_signer_public_key)?;
        Ok(Self {
            cas,
            policy,
            qualification_key,
            ownership: None,
        })
    }

    /// `ownership` is the verified payload ownership every proven release
    /// input must select exactly, payload features included.
    pub fn new(
        cas: Arc<lillux::CasStore>,
        policy: StandalonePublisherPolicy,
        ownership: ryeos_bundle_publication_contract::BundlePayloadOwnership,
    ) -> anyhow::Result<Self> {
        policy.validate()?;
        ownership.validate()?;
        let qualification_key =
            lillux::crypto::VerifyingKey::from_bytes(&policy.qualification_signer_public_key)?;
        Ok(Self {
            cas,
            policy,
            qualification_key,
            ownership: Some(ownership),
        })
    }
}

impl PublisherMaterializationProof for StandalonePublisherProof {
    fn verify_closed_mutation(
        &self,
        result: &ryeos_bundle_publication_contract::PublisherMaterializationResult,
        input: &ExternalContentManifestObject,
        output: &ExternalContentManifestObject,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(
            result.publisher_tool_effective_definition_digest
                == self.policy.publisher_tool_effective_definition_digest
                && result.publisher_tool_artifact_identity_hash
                    == self.policy.publisher_tool_artifact_identity_hash,
            "publisher tool identity violates pinned policy"
        );
        let mut before = input.entries.clone();
        let mut after = output.entries.clone();
        let signed = after
            .iter()
            .find(|entry| entry.path == ".ai/manifest.yaml")
            .context("signed tree omits bundle manifest")?;
        anyhow::ensure!(
            signed.blob_hash.as_deref() == Some(&result.output_manifest_item_hash),
            "signed manifest identity disagrees with materialization"
        );
        before.retain(|entry| entry.path != ".ai/manifest.yaml");
        after.retain(|entry| entry.path != ".ai/manifest.yaml");
        anyhow::ensure!(
            before == after,
            "publisher changed content outside bundle manifest"
        );
        Ok(())
    }
}

impl BundleReleaseEvidenceProof for StandalonePublisherProof {
    fn verify_substrate_release_evidence(
        &self,
        release: &ryeos_bundle_publication_contract::SubstrateRelease,
        accepted: &ryeos_state::external_content::products::accepted_result::ProductBuildAcceptedResult,
        binding: &ReleasePolicyBinding,
    ) -> anyhow::Result<()> {
        release.validate()?;
        accepted.validate()?;
        anyhow::ensure!(
            binding.catalog_namespace == self.policy.catalog_namespace
                && binding.bundle_publication_policy_section_digest
                    == self.policy.bundle_publication_policy_section_digest
                && binding.trust_epoch == self.policy.trust_epoch
                && release.catalog_namespace == binding.catalog_namespace
                && release.bundle_publication_policy_section_digest
                    == binding.bundle_publication_policy_section_digest
                && release.trust_epoch == binding.trust_epoch,
            "substrate release violates pinned publication policy"
        );
        anyhow::ensure!(
            accepted.content_hash()? == release.substrate_build_accepted_result_hash,
            "substrate release accepted build identity changed"
        );
        let selected = accepted
            .products
            .iter()
            .find(|product| product.product_name == release.selected_substrate_product_identity)
            .context("substrate accepted build omits selected product")?;
        anyhow::ensure!(
            selected.witness_hash == release.selected_substrate_product_witness,
            "substrate release witness differs from accepted build"
        );
        let witness = Attestation::from_value(&super::read_exact(
            self.cas.as_ref(),
            &selected.witness_hash,
        )?)?;
        let build_key = lillux::crypto::VerifyingKey::from_bytes(
            &self.policy.substrate_build_signer_public_key,
        )?;
        anyhow::ensure!(
            lillux::crypto::fingerprint(&build_key)
                == self.policy.substrate_build_signer_fingerprint,
            "substrate build signer key and fingerprint disagree"
        );
        let evidence = ryeos_state::external_content::products::ProductCaptureEvidence::verify_attestation_for_owner(
            &witness, &build_key, &accepted.owner_principal,
        )?;
        evidence.recipe_purpose.require_bundle_release()?;
        anyhow::ensure!(
            !witness.is_expired_at(&lillux::time::iso8601_now())?,
            "substrate build witness expired"
        );
        anyhow::ensure!(
            accepted.producer_ref == "graph:ryeos/bundle-release/substrate-build"
                && evidence.recipe_ref == "config:bundle-release/substrate-build-products"
                && evidence.root_producer.canonical_ref == accepted.producer_ref
                && evidence.root_producer.producer_project_snapshot_hash
                    == accepted.producer_project_snapshot_hash
                && evidence.root_producer.effective_definition_digest
                    == accepted.producer_effective_definition_digest
                && evidence.root_producer.admitted_parameters_digest
                    == accepted.producer_parameters_digest
                && evidence.producer_partition_identity.as_deref()
                    == Some(accepted.producer_partition_identity.as_str())
                && evidence.declaration.name == release.selected_substrate_product_identity,
            "substrate accepted build does not match authenticated substrate producer testimony"
        );
        let manifest = ExternalContentManifestObject::from_value(&super::read_exact(
            self.cas.as_ref(),
            &evidence.manifest_hash,
        )?)?;
        validate_substrate_receipt_tree(&manifest)?;
        let entry = manifest
            .entries
            .iter()
            .find(|entry| entry.path == ".ai/substrate-release.json")
            .context("substrate product omits measured image receipt")?;
        anyhow::ensure!(
            entry.blob_hash.as_deref() == Some(release.substrate_build_receipt_hash.as_str()),
            "substrate receipt is not the authenticated product member"
        );
        anyhow::ensure!(
            entry.size.is_some_and(|size| size > 0 && size <= 64 * 1024),
            "substrate receipt exceeds its bounded product size"
        );
        let bytes = self
            .cas
            .get_blob(&release.substrate_build_receipt_hash)?
            .context("substrate receipt blob absent")?;
        anyhow::ensure!(
            bytes.len() <= 64 * 1024
                && entry.size == Some(bytes.len() as u64)
                && lillux::sha256_hex(&bytes) == release.substrate_build_receipt_hash,
            "substrate receipt bytes or size differ from captured member"
        );
        let value: serde_json::Value = serde_json::from_slice(&bytes)?;
        let receipt =
            ryeos_bundle_publication_contract::SubstrateBuildReceipt::from_current_value(&value)?;
        let retained_receipt =
            super::read_exact(self.cas.as_ref(), &release.substrate_build_receipt_hash)?;
        anyhow::ensure!(
            retained_receipt == value,
            "substrate receipt object closure disagrees with captured bytes"
        );
        anyhow::ensure!(
            receipt.content_hash()? == release.substrate_build_receipt_hash,
            "substrate receipt must use its exact canonical object bytes"
        );
        anyhow::ensure!(
            receipt.substrate_image_digest == release.substrate_image_digest
                && receipt.substrate_protocol == release.substrate_protocol
                && receipt.target == release.target
                && receipt.core_generation_hash == release.core_generation_hash,
            "substrate release contradicts authenticated measured build receipt"
        );
        anyhow::ensure!(
            release.qualification_evidence_hashes.len() == 1,
            "substrate release requires exactly one independent qualification"
        );
        let qualification = Attestation::from_value(&super::read_exact(
            self.cas.as_ref(),
            &release.qualification_evidence_hashes[0],
        )?)?;
        qualification.verify_with_key(&self.qualification_key)?;
        anyhow::ensure!(
            !qualification.is_expired_at(&lillux::time::iso8601_now())?,
            "substrate qualification expired"
        );
        let qualified = ProductQualificationEvidence::from_attestation(&qualification)?;
        anyhow::ensure!(
            qualification.subject_hash == evidence.manifest_hash
                && qualified.product_witness_hash == release.selected_substrate_product_witness
                && qualified.product_coordinate.owner_principal == accepted.owner_principal,
            "substrate qualification attests another build product"
        );
        qualified.validate_current_policy(
            &self.policy.substrate_qualification_policy,
            &self
                .policy
                .substrate_qualification_verifier_effective_definition_digest,
            &self.policy.required_substrate_qualification_claims,
        )?;
        qualified.validate_current_artifact(
            &self
                .policy
                .substrate_qualification_verifier_artifact_identity,
        )?;
        Ok(())
    }

    fn verify_release_evidence(
        &self,
        generation: &ryeos_bundle_publication_contract::BundleGeneration,
        accepted: &ryeos_state::external_content::products::accepted_result::ProductBuildAcceptedResult,
        accepted_capture: &ryeos_state::external_content::products::accepted_result::ProductBuildAcceptedResult,
        materialization: &ryeos_bundle_publication_contract::PublisherMaterializationResult,
        binding: &ReleasePolicyBinding,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(
            binding.catalog_namespace == self.policy.catalog_namespace
                && binding.bundle_publication_policy_section_digest
                    == self.policy.bundle_publication_policy_section_digest
                && binding.trust_epoch == self.policy.trust_epoch,
            "release policy binding is not the pinned standalone policy"
        );
        anyhow::ensure!(
            generation.provenance_hash.is_none() && generation.sbom_hash.is_none(),
            "unsupported release evidence is present"
        );
        anyhow::ensure!(
            generation.qualification_evidence_hashes.len() == 1,
            "exactly one qualification attestation is required"
        );
        anyhow::ensure!(
            materialization.publisher_tool_effective_definition_digest
                == self.policy.publisher_tool_effective_definition_digest
                && materialization.publisher_tool_artifact_identity_hash
                    == self.policy.publisher_tool_artifact_identity_hash,
            "publisher tool identity violates pinned policy"
        );
        let hash = &generation.qualification_evidence_hashes[0];
        let selected = accepted_capture
            .products
            .iter()
            .find(|product| product.product_name == generation.selected_signed_product_identity)
            .context("capture result omits selected signed generation product")?;
        anyhow::ensure!(
            selected.witness_hash == generation.selected_signed_product_witness,
            "generation qualification subject is not the captured signed product"
        );
        let value = self
            .cas
            .get_object(hash)?
            .context("qualification attestation is absent")?;
        anyhow::ensure!(
            lillux::cas::sha256_hex(lillux::canonical_json(&value)?.as_bytes()) == *hash,
            "qualification CAS identity mismatch"
        );
        let attestation = Attestation::from_value(&value)?;
        attestation.verify_with_key(&self.qualification_key)?;
        anyhow::ensure!(
            !attestation.is_expired_at(&lillux::time::iso8601_now())?,
            "qualification attestation is expired"
        );
        let evidence = ProductQualificationEvidence::from_attestation(&attestation)?;
        anyhow::ensure!(
            attestation.subject_hash == generation.content_manifest_hash,
            "qualification subject is not the released tree"
        );
        anyhow::ensure!(
            evidence.product_witness_hash == generation.selected_signed_product_witness,
            "qualification product witness differs from generation"
        );
        anyhow::ensure!(
            evidence.product_coordinate.owner_principal == accepted_capture.owner_principal,
            "qualification belongs to another product owner"
        );
        let build_key = lillux::crypto::VerifyingKey::from_bytes(
            &self.policy.substrate_build_signer_public_key,
        )?;
        for (result, witness_hash) in [
            (accepted, &generation.selected_product_witness),
            (
                accepted_capture,
                &generation.selected_signed_product_witness,
            ),
        ] {
            let witness =
                Attestation::from_value(&super::read_exact(self.cas.as_ref(), witness_hash)?)?;
            let product = ryeos_state::external_content::products::ProductCaptureEvidence::verify_attestation_for_owner(
                &witness,
                &build_key,
                &result.owner_principal,
            )?;
            product.recipe_purpose.require_bundle_release()?;
        }
        if generation.bundle_name == "core" {
            anyhow::ensure!(
                accepted.producer_ref == super::core_seed::BUILD_GRAPH
                    && accepted_capture.producer_ref == super::core_seed::CAPTURE_GRAPH
                    && accepted.owner_principal == accepted_capture.owner_principal
                    && generation.selected_product_identity == "core_seed"
                    && generation.selected_signed_product_identity == "signed_core_seed",
                "Core generation requires dedicated substrate Core seed producer and capture"
            );
            for (result, witness_hash, recipe_ref, manifest_hash, product_name) in [
                (
                    accepted,
                    &generation.selected_product_witness,
                    super::core_seed::BUILD_RECIPE,
                    &materialization.input_content_manifest_hash,
                    "core_seed",
                ),
                (
                    accepted_capture,
                    &generation.selected_signed_product_witness,
                    super::core_seed::CAPTURE_RECIPE,
                    &materialization.output_content_manifest_hash,
                    "signed_core_seed",
                ),
            ] {
                let witness =
                    Attestation::from_value(&super::read_exact(self.cas.as_ref(), witness_hash)?)?;
                let product = ryeos_state::external_content::products::ProductCaptureEvidence::verify_attestation_for_owner(
                    &witness, &build_key, &result.owner_principal,
                )?;
                anyhow::ensure!(
                    !witness.is_expired_at(&lillux::time::iso8601_now())?,
                    "Core seed product witness expired"
                );
                anyhow::ensure!(
                    product.recipe_ref == recipe_ref
                        && product.manifest_hash == *manifest_hash
                        && product.declaration.name == product_name
                        && product.root_producer.canonical_ref == result.producer_ref
                        && product.root_producer.producer_project_snapshot_hash
                            == result.producer_project_snapshot_hash
                        && product.root_producer.effective_definition_digest
                            == result.producer_effective_definition_digest
                        && product.root_producer.admitted_parameters_digest
                            == result.producer_parameters_digest
                        && product.producer_partition_identity.as_deref()
                            == Some(result.producer_partition_identity.as_str()),
                    "Core seed accepted product contradicts authenticated capture evidence"
                );
                let relationship = product
                    .relationships
                    .relationships
                    .iter()
                    .find(|relationship| {
                        relationship.producer.canonical_ref == result.producer_ref
                            && relationship.producer.product_name == product_name
                    })
                    .context("Core seed witness omits its exact producer relationship")?;
                relationship.validate_product_evidence(&product)?;
                let release_value = relationship
                    .producer
                    .parameters
                    .get("release_input")
                    .context("Core seed producer omitted release input")?;
                let ownership = self.ownership_for(release_value)?;
                require_generation_ownership(generation, &ownership)?;
                let input = super::admitted_build::AdmittedReleaseInput::from_core_seed_value_with_ownership(
                    release_value,
                    &ownership,
                )?;
                anyhow::ensure!(
                    generation.source_snapshot_hash.as_deref()
                        == Some(input.source_snapshot_hash.as_str())
                        && generation.authored_version == input.authored_manifest.version
                        && generation.target == input.target,
                    "Core generation metadata differs from authenticated Core seed input"
                );
                if recipe_ref == super::core_seed::CAPTURE_RECIPE {
                    anyhow::ensure!(
                        relationship.producer.parameters["materialization_result_hash"]
                            == generation.publisher_materialization_result_hash
                            && relationship.producer.parameters["signed_tree_manifest_hash"]
                                == generation.content_manifest_hash
                            && relationship.producer.parameters["manifest_item_hash"]
                                == generation.manifest_item_hash,
                        "Core seed capture is not bound to the released publisher transformation"
                    );
                }
            }
            evidence.validate_current_policy(
                &self.policy.core_seed_qualification_policy,
                &self
                    .policy
                    .core_seed_qualification_verifier_effective_definition_digest,
                &self.policy.required_core_seed_qualification_claims,
            )?;
            evidence.validate_current_artifact(
                &self
                    .policy
                    .core_seed_qualification_verifier_artifact_identity,
            )
        } else {
            let (
                build_graph,
                build_recipe,
                build_product,
                build_relationship,
                capture_graph,
                capture_recipe,
                signed_product,
                capture_relationship,
                qualifier,
                qualification_policy,
                verifier_digest,
                verifier_artifact,
                required_claims,
            ) = match &generation.target {
                ryeos_bundle_publication_contract::BundleTarget::Portable => (
                    super::recipe::PORTABLE_BUILD_GRAPH,
                    super::recipe::PORTABLE_BUILD_RECIPE_REF,
                    "portable_bundle",
                    "portable_bundle_to_signed_capture",
                    super::recipe::PORTABLE_CAPTURE_GRAPH,
                    super::recipe::PORTABLE_CAPTURE_RECIPE_REF,
                    "signed_portable_bundle",
                    "signed_portable_bundle_to_release_qualification",
                    ryeos_bundle_publication_contract::PORTABLE_QUALIFIER,
                    &self.policy.portable_qualification_policy,
                    &self
                        .policy
                        .portable_qualification_verifier_effective_definition_digest,
                    &self
                        .policy
                        .portable_qualification_verifier_artifact_identity,
                    &self.policy.required_portable_qualification_claims,
                ),
                ryeos_bundle_publication_contract::BundleTarget::Triple { .. } => (
                    super::recipe::BUILD_GRAPH,
                    super::recipe::BUILD_RECIPE_REF,
                    "native_bundle",
                    "native_bundle_to_signed_capture",
                    super::recipe::CAPTURE_GRAPH,
                    super::recipe::CAPTURE_RECIPE_REF,
                    "signed_native_bundle",
                    "signed_native_bundle_to_release_qualification",
                    "tool:ryeos/bundle-release/native-qualify",
                    &self.policy.native_qualification_policy,
                    &self
                        .policy
                        .native_qualification_verifier_effective_definition_digest,
                    &self.policy.native_qualification_verifier_artifact_identity,
                    &self.policy.required_native_qualification_claims,
                ),
            };
            anyhow::ensure!(
                accepted.producer_ref == build_graph
                    && accepted_capture.producer_ref == capture_graph
                    && accepted.owner_principal == accepted_capture.owner_principal
                    && generation.selected_product_identity == build_product
                    && generation.selected_signed_product_identity == signed_product,
                "bundle generation selected a product outside its authenticated target lane"
            );
            let mut release_input_value = None;
            for (
                result,
                witness_hash,
                recipe_ref,
                manifest_hash,
                product_name,
                relationship_name,
                consumer_ref,
                consumer_declaration,
            ) in [
                (
                    accepted,
                    &generation.selected_product_witness,
                    build_recipe,
                    &materialization.input_content_manifest_hash,
                    build_product,
                    build_relationship,
                    capture_graph,
                    "unsigned_bundle",
                ),
                (
                    accepted_capture,
                    &generation.selected_signed_product_witness,
                    capture_recipe,
                    &materialization.output_content_manifest_hash,
                    signed_product,
                    capture_relationship,
                    qualifier,
                    "subject",
                ),
            ] {
                let witness =
                    Attestation::from_value(&super::read_exact(self.cas.as_ref(), witness_hash)?)?;
                anyhow::ensure!(
                    !witness.is_expired_at(&lillux::time::iso8601_now())?,
                    "bundle product witness expired"
                );
                let product = ryeos_state::external_content::products::ProductCaptureEvidence::verify_attestation_for_owner(
                    &witness, &build_key, &result.owner_principal,
                )?;
                product.recipe_purpose.require_bundle_release()?;
                anyhow::ensure!(
                    product.recipe_ref == recipe_ref
                        && product.manifest_hash == *manifest_hash
                        && product.declaration.name == product_name
                        && product.root_producer.canonical_ref == result.producer_ref
                        && product.root_producer.producer_project_snapshot_hash
                            == result.producer_project_snapshot_hash
                        && product.root_producer.effective_definition_digest
                            == result.producer_effective_definition_digest
                        && product.root_producer.admitted_parameters_digest
                            == result.producer_parameters_digest
                        && product.producer_partition_identity.as_deref()
                            == Some(result.producer_partition_identity.as_str()),
                    "accepted bundle product contradicts authenticated capture evidence"
                );
                let relationship = product.relationships.select(relationship_name)?;
                relationship.validate_product_evidence(&product)?;
                anyhow::ensure!(
                    relationship.producer.canonical_ref == result.producer_ref
                        && relationship.producer.product_name == product_name
                        && relationship.consumer.canonical_ref == consumer_ref
                        && relationship.consumer.declaration_id == consumer_declaration,
                    "bundle product relationship differs from its target lane"
                );
                let parameters = relationship
                    .producer
                    .parameters
                    .as_object()
                    .context("bundle producer parameters are not an object")?;
                let release_value = parameters
                    .get("release_input")
                    .context("bundle producer omitted release input")?;
                let ownership = self.ownership_for(release_value)?;
                require_non_core_release_input(generation, release_value, &ownership)?;
                if let Some(previous) = &release_input_value {
                    anyhow::ensure!(
                        previous == release_value,
                        "build and capture witnesses name different release inputs"
                    );
                } else {
                    release_input_value = Some(release_value.clone());
                }
                require_non_core_selections(
                    parameters
                        .get("child_product_selections")
                        .context("bundle producer omitted child product selections")?,
                    &calibration_environment_selection(
                        &self.policy.calibration_execution_environment,
                    ),
                    &generation.target,
                    recipe_ref == capture_recipe,
                    &generation.selected_product_witness,
                )?;
                if recipe_ref == capture_recipe {
                    anyhow::ensure!(
                        parameters.len() == 6
                            && parameters["materialization_result_hash"]
                                == generation.publisher_materialization_result_hash
                            && parameters["signed_tree_manifest_hash"]
                                == generation.content_manifest_hash
                            && parameters["manifest_item_hash"] == generation.manifest_item_hash
                            && parameters["signed_manifest"]
                                .as_str()
                                .is_some_and(|manifest| lillux::sha256_hex(manifest.as_bytes())
                                    == generation.manifest_item_hash),
                        "bundle capture is not bound to the released publisher transformation"
                    );
                    anyhow::ensure!(
                        relationship.qualification.policy_ref.as_deref()
                            == Some(qualification_policy.canonical_ref.as_str())
                            && relationship.qualification.required_claims == *required_claims,
                        "bundle capture qualification relationship differs from its target lane"
                    );
                } else {
                    anyhow::ensure!(
                        parameters.len() == 2
                            && relationship.qualification.policy_ref.is_none()
                            && relationship.qualification.required_claims.is_empty(),
                        "bundle build relationship differs from its target lane"
                    );
                }
            }
            evidence.validate_current_policy(
                qualification_policy,
                verifier_digest,
                required_claims,
            )?;
            evidence.validate_current_artifact(verifier_artifact)
        }
    }
}

fn calibration_environment_selection(
    environment: &ryeos_node_runtime::calibration_policy::CalibrationEnvironmentEvidence,
) -> ryeos_node_runtime::calibration_policy::CalibrationEnvironmentSelection {
    ryeos_node_runtime::calibration_policy::CalibrationEnvironmentSelection {
        python_runtime: environment.python_runtime.selection.clone(),
        platform: environment.platform.selection.clone(),
        cargo_vendor: environment.cargo_vendor.selection.clone(),
        static_link_inputs: environment.static_link_inputs.selection.clone(),
    }
}

fn expected_non_core_selections(
    environment: &ryeos_node_runtime::calibration_policy::CalibrationEnvironmentSelection,
    target: &ryeos_bundle_publication_contract::BundleTarget,
    capture: bool,
    build_witness: &str,
) -> anyhow::Result<super::recipe::ReleaseChildProductSelections> {
    use ryeos_state::external_content::products::{
        composition::{
            ProductSelection, ProductSelectionInput, ProductSelectionTarget,
            canonicalize_product_selection_inputs,
        },
        transfer::ProductWitnessSource,
    };
    environment.validate()?;
    let environment_selection =
        |declaration_id: &str,
         selected: &ryeos_node_runtime::calibration_policy::CalibrationProductSelection| {
            ProductSelectionInput {
                target: ProductSelectionTarget::Root {},
                selection: ProductSelection {
                    declaration_id: declaration_id.to_owned(),
                    witness_hash: selected.product_witness_hash.clone(),
                    witness_source: ProductWitnessSource::LocalCapture {},
                    qualification_hash: Some(selected.qualification_attestation_hash.clone()),
                    remote_testimony: None,
                },
            }
        };
    let mut selections = vec![environment_selection("python", &environment.python_runtime)];
    if capture {
        selections.push(ProductSelectionInput {
            target: ProductSelectionTarget::Root {},
            selection: ProductSelection {
                declaration_id: "unsigned_bundle".to_owned(),
                witness_hash: build_witness.to_owned(),
                witness_source: ProductWitnessSource::LocalCapture {},
                qualification_hash: None,
                remote_testimony: None,
            },
        });
    } else if matches!(
        target,
        ryeos_bundle_publication_contract::BundleTarget::Triple { .. }
    ) {
        selections.extend([
            environment_selection("cargo-vendor", &environment.cargo_vendor),
            environment_selection("platform", &environment.platform),
            environment_selection("static-link-inputs", &environment.static_link_inputs),
        ]);
    }
    canonicalize_product_selection_inputs(selections)
}

fn require_non_core_selections(
    observed: &serde_json::Value,
    environment: &ryeos_node_runtime::calibration_policy::CalibrationEnvironmentSelection,
    target: &ryeos_bundle_publication_contract::BundleTarget,
    capture: bool,
    build_witness: &str,
) -> anyhow::Result<()> {
    let selected: super::recipe::ReleaseChildProductSelections =
        serde_json::from_value(observed.clone())?;
    super::recipe::validate_child_product_selections(&selected)?;
    anyhow::ensure!(
        selected == expected_non_core_selections(environment, target, capture, build_witness)?,
        "bundle phase selects products outside its pinned calibration and signed build witness"
    );
    Ok(())
}

fn require_generation_ownership(
    generation: &ryeos_bundle_publication_contract::BundleGeneration,
    ownership: &ryeos_bundle_publication_contract::BundlePayloadOwnership,
) -> anyhow::Result<()> {
    let owned = ownership.content_hash()?;
    anyhow::ensure!(
        generation.payload_ownership_hash == owned,
        "bundle generation names payload ownership {} but its release input resolves to {}",
        generation.payload_ownership_hash,
        owned
    );
    Ok(())
}

fn require_non_core_release_input(
    generation: &ryeos_bundle_publication_contract::BundleGeneration,
    release_value: &serde_json::Value,
    ownership: &ryeos_bundle_publication_contract::BundlePayloadOwnership,
) -> anyhow::Result<()> {
    require_generation_ownership(generation, ownership)?;
    let input = super::admitted_build::AdmittedReleaseInput::from_value_with_ownership(
        release_value,
        ownership,
    )?;
    anyhow::ensure!(
        generation.bundle_name == input.bundle_name
            && generation.authored_version == input.authored_manifest.version
            && generation.source_snapshot_hash.as_deref()
                == Some(input.source_snapshot_hash.as_str())
            && generation.target == input.target,
        "bundle generation metadata differs from authenticated release input"
    );
    Ok(())
}

fn validate_substrate_receipt_tree(manifest: &ExternalContentManifestObject) -> anyhow::Result<()> {
    use ryeos_state::objects::ExternalContentManifestEntryKind;
    manifest.validate()?;
    let mut receipts = 0;
    for entry in &manifest.entries {
        match (entry.path.as_str(), &entry.kind) {
            (".ai", ExternalContentManifestEntryKind::Dir) => {}
            (".ai/substrate-release.json", ExternalContentManifestEntryKind::File) => {
                anyhow::ensure!(
                    entry.mode == Some(0o644),
                    "substrate receipt must be a non-executable regular file"
                );
                receipts += 1;
            }
            _ => anyhow::bail!("substrate receipt product contains an undeclared entry"),
        }
    }
    anyhow::ensure!(
        receipts == 1,
        "substrate product requires exactly one canonical receipt"
    );
    Ok(())
}

pub struct ManifestOnlyTreePublisher {
    cas: Arc<lillux::CasStore>,
    identity: ryeos_node_runtime::identity::NodeIdentity,
    policy: StandalonePublisherPolicy,
    ownership: ryeos_bundle_publication_contract::BundlePayloadOwnership,
}

impl ManifestOnlyTreePublisher {
    pub fn new(
        cas: Arc<lillux::CasStore>,
        identity: ryeos_node_runtime::identity::NodeIdentity,
        policy: StandalonePublisherPolicy,
        ownership: ryeos_bundle_publication_contract::BundlePayloadOwnership,
    ) -> anyhow::Result<Self> {
        policy.validate()?;
        ownership.validate()?;
        Ok(Self {
            cas,
            identity,
            policy,
            ownership,
        })
    }
}

impl ConstrainedBundleTreePublisher for ManifestOnlyTreePublisher {
    fn authorize_substrate_build_recipe(
        &self,
        request: &super::recipe::AuthorizeSubstrateBuildRecipeRequest,
    ) -> anyhow::Result<serde_json::Value> {
        request.require_policy(
            &self.policy.catalog_namespace,
            &self.policy.bundle_publication_policy_section_digest,
            self.policy.trust_epoch,
        )?;
        let body = request.config_body()?;
        let signed = lillux::signature::sign_content(&body, self.identity.signing_key(), "#", None);
        let blob = self.cas.put_blob(signed.as_bytes())?;
        Ok(serde_json::json!({
            "schema":"ryeos.substrate_build_recipe_authorization.v1",
            "canonical_ref":super::recipe::SUBSTRATE_BUILD_RECIPE_REF,
            "publisher_fingerprint":self.identity.fingerprint(),
            "body_hash":lillux::signature::content_hash(&body),
            "signed_blob_hash":blob.hash,
            "signed_config":signed
        }))
    }
    fn authorize_core_seed_recipe(
        &self,
        request: &super::core_seed::CoreSeedRecipeRequest,
    ) -> anyhow::Result<serde_json::Value> {
        request.require_policy(
            &self.policy.catalog_namespace,
            &self.policy.bundle_publication_policy_section_digest,
            self.policy.trust_epoch,
            &self.ownership,
        )?;
        let body = request.config_body(&self.ownership)?;
        let signed = lillux::signature::sign_content(&body, self.identity.signing_key(), "#", None);
        let blob = self.cas.put_blob(signed.as_bytes())?;
        Ok(
            serde_json::json!({"schema":"ryeos.core_seed_recipe_authorization.v1",
            "canonical_ref":request.canonical_ref(),"publisher_fingerprint":self.identity.fingerprint(),
            "body_hash":lillux::signature::content_hash(&body),"signed_blob_hash":blob.hash,"signed_config":signed}),
        )
    }
    fn authorize_build_recipe(
        &self,
        request: &super::recipe::AuthorizeBuildRecipeRequest,
    ) -> anyhow::Result<serde_json::Value> {
        request.require_policy(
            &self.policy.catalog_namespace,
            &self.policy.bundle_publication_policy_section_digest,
            self.policy.trust_epoch,
        )?;
        let body = request.config_body()?;
        let signed = lillux::signature::sign_content(&body, self.identity.signing_key(), "#", None);
        let blob = self.cas.put_blob(signed.as_bytes())?;
        Ok(serde_json::json!({
            "schema": "ryeos.bundle_build_recipe_authorization.v1",
            "canonical_ref": request.canonical_ref()?,
            "publisher_fingerprint": self.identity.fingerprint(),
            "body_hash": lillux::signature::content_hash(&body),
            "signed_blob_hash": blob.hash,
            "signed_config": signed
        }))
    }

    fn authorize_capture_recipe(
        &self,
        request: &super::recipe::AuthorizeCaptureRecipeRequest,
    ) -> anyhow::Result<serde_json::Value> {
        request.require_policy(
            &self.policy.catalog_namespace,
            &self.policy.bundle_publication_policy_section_digest,
            self.policy.trust_epoch,
        )?;
        let body = request.config_body()?;
        let signed = lillux::signature::sign_content(&body, self.identity.signing_key(), "#", None);
        let blob = self.cas.put_blob(signed.as_bytes())?;
        Ok(serde_json::json!({
            "schema": "ryeos.bundle_capture_recipe_authorization.v1",
            "canonical_ref": request.canonical_ref()?,
            "publisher_fingerprint": self.identity.fingerprint(),
            "body_hash": lillux::signature::content_hash(&body),
            "signed_blob_hash": blob.hash,
            "signed_config": signed
        }))
    }

    fn materialize_and_sign(
        &self,
        candidate: &VerifiedPublisherCandidate,
    ) -> anyhow::Result<SignedBundleTree> {
        let mut output = candidate.input_manifest().clone();
        let entry = output
            .entries
            .iter_mut()
            .find(|entry| entry.path == ".ai/manifest.yaml")
            .context("bundle candidate omits .ai/manifest.yaml")?;
        let input_hash = entry
            .blob_hash
            .as_deref()
            .context("bundle manifest has no blob")?;
        let bytes = self
            .cas
            .get_blob(input_hash)?
            .context("bundle manifest blob is absent")?;
        let body = std::str::from_utf8(&bytes).context("bundle manifest is not UTF-8")?;
        let signed = lillux::signature::sign_content(body, self.identity.signing_key(), "#", None);
        let stored = self.cas.put_blob(signed.as_bytes())?;
        let old_size = entry.size.context("bundle manifest has no size")?;
        entry.blob_hash = Some(stored.hash.clone());
        entry.size = Some(signed.len() as u64);
        output.total_bytes = output
            .total_bytes
            .checked_sub(old_size)
            .and_then(|v| v.checked_add(signed.len() as u64))
            .context("signed tree size overflow")?;
        super::tree::validate_native_bundle_tree(&output)?;
        let manifest_hash = self.cas.put_object(&serde_json::to_value(&output)?)?.hash;
        Ok(SignedBundleTree {
            output_content_manifest_hash: manifest_hash,
            output_manifest_item_hash: stored.hash,
            publisher_fingerprint: self.identity.fingerprint().to_owned(),
            publisher_tool_effective_definition_digest: self
                .policy
                .publisher_tool_effective_definition_digest
                .clone(),
            publisher_tool_artifact_identity_hash: self
                .policy
                .publisher_tool_artifact_identity_hash
                .clone(),
        })
    }
}

fn require_hash(value: &str, label: &str) -> anyhow::Result<()> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        bail!("{label} must be lowercase 64-hex");
    }
    Ok(())
}

#[cfg(test)]
mod observed_tool_tests {
    use super::*;

    #[test]
    fn substrate_receipt_tree_is_closed_and_non_executable() {
        let value = serde_json::json!({
            "schema":ryeos_state::objects::EXTERNAL_CONTENT_TREE_SCHEMA,
            "kind":ryeos_state::objects::EXTERNAL_CONTENT_MANIFEST_KIND,
            "entries":[
                {"path":".ai", "kind":"dir"},
                {"path":".ai/substrate-release.json", "kind":"file", "mode":420,
                    "blob_hash":"a".repeat(64), "size":1}
            ],
            "entry_count":2,"total_bytes":1
        });
        let manifest = ExternalContentManifestObject::from_value(&value).unwrap();
        validate_substrate_receipt_tree(&manifest).unwrap();
        let mut executable = manifest.clone();
        executable.entries[1].mode = Some(0o755);
        assert!(validate_substrate_receipt_tree(&executable).is_err());
        let mut foreign = manifest;
        foreign.entries[1].path = ".ai/manifest.yaml".into();
        assert!(validate_substrate_receipt_tree(&foreign).is_err());
    }

    #[test]
    fn executable_bytes_are_part_of_the_observed_identity() {
        let root = tempfile::tempdir().unwrap();
        let executable = root.path().join("publisher");
        std::fs::write(&executable, b"publisher-one").unwrap();
        let first = observe_publisher_tool(&executable).unwrap();
        std::fs::write(&executable, b"publisher-two").unwrap();
        let second = observe_publisher_tool(&executable).unwrap();
        assert_eq!(
            first.effective_definition_digest,
            second.effective_definition_digest
        );
        assert_ne!(first.artifact_identity_hash, second.artifact_identity_hash);
    }

    #[cfg(unix)]
    #[test]
    fn tool_measurement_refuses_symlinks() {
        use std::os::unix::fs::symlink;
        let root = tempfile::tempdir().unwrap();
        let executable = root.path().join("publisher");
        let alias = root.path().join("alias");
        std::fs::write(&executable, b"publisher").unwrap();
        symlink(&executable, &alias).unwrap();
        assert!(observe_publisher_tool(&alias).is_err());
    }
}

#[cfg(test)]
mod publisher_custody_tests {
    use super::*;

    /// Write `bytes` at `path` with exactly `mode`, through Lillux.
    fn write_with_mode(path: &std::path::Path, bytes: &[u8], mode: u32) {
        std::fs::write(path, bytes).unwrap();
        let file = std::fs::File::open(path).unwrap();
        lillux::set_open_regular_file_mode(&file, mode).unwrap();
    }

    #[test]
    fn a_private_secret_is_accepted_only_at_mode_0600() {
        let root = tempfile::tempdir().unwrap();
        let secret = root.path().join("bearer");
        write_with_mode(&secret, b"token\n", 0o600);
        assert_eq!(read_private_bearer_file(&secret).unwrap().as_str(), "token");
        for mode in [0o640, 0o644, 0o400, 0o700, 0o660] {
            let file = std::fs::File::open(&secret).unwrap();
            lillux::set_open_regular_file_mode(&file, mode).unwrap();
            let error = open_private_secret_file(&secret, "publisher bearer file")
                .unwrap_err()
                .to_string();
            assert!(!error.is_empty(), "mode {mode:o} must be refused");
        }
    }

    #[test]
    fn a_private_secret_must_be_named_by_an_absolute_path() {
        let error =
            open_private_secret_file(std::path::Path::new("bearer"), "publisher bearer file")
                .unwrap_err()
                .to_string();
        assert!(error.contains("must be absolute"), "{error}");
    }

    #[test]
    fn a_private_secret_is_never_read_through_a_symlink() {
        let root = tempfile::tempdir().unwrap();
        let secret = root.path().join("key");
        write_with_mode(&secret, b"secret", 0o600);
        let directory = lillux::PinnedDirectory::open(root.path()).unwrap().unwrap();
        directory
            .create_symlink(
                std::ffi::OsStr::new("alias"),
                secret.as_os_str().as_encoded_bytes(),
            )
            .unwrap();
        assert!(
            open_private_secret_file(&root.path().join("alias"), "publisher signing key").is_err()
        );
    }

    #[test]
    fn a_publisher_executable_the_node_account_can_write_is_refused() {
        // A test runs as an ordinary account, so its temporary directory is
        // exactly a node-writable place an executable must never come from.
        let root = tempfile::tempdir().unwrap();
        let executable = root.path().join("ryeos-bundle-publisher");
        write_with_mode(&executable, b"publisher", 0o755);
        let error = open_administrator_owned_executable(&executable)
            .unwrap_err()
            .to_string();
        assert!(error.contains("administrator-owned"), "{error}");
    }

    #[test]
    fn a_publisher_executable_must_be_named_by_an_absolute_path() {
        assert!(
            open_administrator_owned_executable(std::path::Path::new("bin/publisher")).is_err()
        );
    }

    #[test]
    fn a_publisher_policy_file_is_read_without_following_links() {
        let root = tempfile::tempdir().unwrap();
        let policy = root.path().join("policy.json");
        write_with_mode(&policy, b"{}", 0o644);
        let directory = lillux::PinnedDirectory::open(root.path()).unwrap().unwrap();
        directory
            .create_symlink(
                std::ffi::OsStr::new("alias.json"),
                policy.as_os_str().as_encoded_bytes(),
            )
            .unwrap();
        assert!(read_standalone_publisher_policy(&root.path().join("alias.json")).is_err());
        assert!(read_standalone_publisher_policy(std::path::Path::new("policy.json")).is_err());
    }
}

#[cfg(test)]
mod declared_publisher_tests {
    use super::*;
    use ryeos_node_runtime::calibration_policy::{
        CalibrationEnvironmentEvidence, CalibrationEnvironmentKind, CalibrationEnvironmentProduct,
        CalibrationEnvironmentUse, CalibrationProductSelection, CalibrationTerminal,
    };
    use ryeos_node_runtime::identity::NodeIdentity;
    use ryeos_node_runtime::node_policy::sections::bundle_publication::{
        BundleCatalogPolicy, BundlePublicationPolicy,
    };
    use ryeos_state::external_content::products::qualification::{
        PRODUCT_QUALIFICATION_POLICY_SCHEMA, ProductQualificationPolicy,
        VerifierProcessSettlementAuthority,
    };

    fn hash(byte: char) -> String {
        std::iter::repeat_n(byte, 64).collect()
    }

    fn environment() -> CalibrationEnvironmentEvidence {
        let product = CalibrationEnvironmentProduct {
            selection: CalibrationProductSelection {
                product_witness_hash: hash('a'),
                qualification_attestation_hash: hash('b'),
            },
            owner_principal: format!("fp:{}", hash('c')),
            producer: ryeos_state::external_content::products::ProductProducerAdmission {
                canonical_ref: "graph:test/producer".into(),
                effective_definition_digest: hash('d'),
                exact_program_hash: hash('e'),
                producer_project_snapshot_hash: hash('4'),
                launch_authority_digest: hash('5'),
                admitted_parameters_digest: hash('6'),
            },
            recipe_ref: "config:test/products".into(),
            recipe_raw_content_digest: hash('7'),
            qualification_policy_item_hash: hash('f'),
            verifier_artifact_hash: hash('1'),
            qualification_probe_evidence: serde_json::json!({"schema":"test.v1"}),
        };
        use CalibrationEnvironmentKind::*;
        use CalibrationTerminal::*;
        let terminal_uses = [
            PortableBuild,
            PortableCapture,
            PortableQualification,
            NativeBuild,
            NativeCapture,
            NativeQualification,
            CoreSeedBuild,
            CoreSeedCapture,
            CoreSeedQualification,
            SubstrateBuild,
            SubstrateQualification,
        ]
        .into_iter()
        .map(|terminal| (terminal, PythonRuntime))
        .chain(
            [NativeBuild, CoreSeedBuild]
                .into_iter()
                .flat_map(|terminal| {
                    [Platform, CargoVendor, StaticLinkInputs]
                        .into_iter()
                        .map(move |kind| (terminal, kind))
                }),
        )
        .map(|(terminal, environment)| CalibrationEnvironmentUse {
            relationship_name: match (terminal, environment) {
                (PortableBuild, PythonRuntime) => "python_to_portable_build",
                (PortableCapture, PythonRuntime) => "python_to_portable_signed_capture",
                (PortableQualification, PythonRuntime) => "python_to_portable_qualify",
                (NativeBuild, PythonRuntime) => "python_to_native_build",
                (NativeBuild, Platform) => "platform_to_native_build",
                (NativeBuild, CargoVendor) => "cargo_vendor_to_native_build",
                (NativeBuild, StaticLinkInputs) => "static_link_inputs_to_native_build",
                (NativeCapture, PythonRuntime) => "python_to_signed_capture",
                (NativeQualification, PythonRuntime) => "python_to_native_qualify",
                (CoreSeedBuild, PythonRuntime) => "python_to_core_seed_build",
                (CoreSeedBuild, Platform) => "platform_to_core_seed_build",
                (CoreSeedBuild, CargoVendor) => "cargo_vendor_to_core_seed_build",
                (CoreSeedBuild, StaticLinkInputs) => "static_link_inputs_to_core_seed_build",
                (CoreSeedCapture, PythonRuntime) => "python_to_core_seed_capture",
                (CoreSeedQualification, PythonRuntime) => "python_to_core_seed_qualify",
                (SubstrateBuild, PythonRuntime) => "python_to_substrate_build",
                (SubstrateQualification, PythonRuntime) => "python_to_substrate_qualify",
                _ => unreachable!(),
            }
            .into(),
            terminal,
            environment,
            relationship_config_item_hash: hash('2'),
        })
        .collect();
        CalibrationEnvironmentEvidence {
            node_policy_generation_hash: hash('3'),
            python_runtime: product.clone(),
            platform: product.clone(),
            cargo_vendor: product.clone(),
            static_link_inputs: product,
            terminal_uses,
        }
    }

    fn qualification(
        policy_ref: &str,
        verifier_ref: &str,
        claim: &str,
    ) -> ProductQualificationPolicySource {
        ProductQualificationPolicySource {
            canonical_ref: policy_ref.to_owned(),
            raw_content_digest: hash('a'),
            effective_definition_digest: hash('b'),
            publisher_fingerprint: hash('c'),
            policy: ProductQualificationPolicy {
                schema: PRODUCT_QUALIFICATION_POLICY_SCHEMA.to_owned(),
                verifier_ref: verifier_ref.to_owned(),
                subject_declaration_id: "subject".to_owned(),
                allowed_claims: vec![claim.to_owned()],
                minimum_verifier_process_settlement: Some(
                    VerifierProcessSettlementAuthority::ScopeEmpty,
                ),
                verifier_parameters: serde_json::json!({}),
                consumer_execution_context: None,
                producer_scenarios: Default::default(),
                launch_shape: None,
            },
        }
    }

    fn artifact(seed: char) -> AdmittedLaunchArtifactIdentity {
        AdmittedLaunchArtifactIdentity::ManagedRuntime {
            runtime_ref: "runtime:test/runtime".into(),
            runtime_content_hash: hash(seed),
            runtime_signer_fingerprint: hash('1'),
            protocol_ref: "protocol:test/protocol".into(),
            protocol_content_hash: hash(seed),
            protocol_signer_fingerprint: hash('2'),
            executor_ref: "tool:test/executor".into(),
            executor_content_hash: hash(seed),
            executor_bundle_manifest_hash: hash(seed),
            executor_bundle_signer_fingerprint: hash('3'),
        }
    }

    /// A complete, valid section with one `official` catalog whose publisher
    /// is `publisher` and whose measured tool is `tool`.
    fn section(
        publisher: &NodeIdentity,
        tool: &ObservedPublisherToolIdentity,
    ) -> BundlePublicationPolicy {
        use ryeos_bundle_publication_contract as contract;
        let signer_key = publisher.verifying_key().to_bytes();
        let signer_fingerprint = lillux::crypto::fingerprint(publisher.verifying_key());
        BundlePublicationPolicy {
            schema: 2,
            catalogs: vec![BundleCatalogPolicy {
                namespace: DECLARED_PUBLISHER_CATALOG.to_owned(),
                publisher_fingerprint: publisher.fingerprint().to_owned(),
                authorized_uploaders: vec![],
                generation_claim: contract::BUNDLE_GENERATION_RELEASE_CLAIM.to_owned(),
                set_claim: contract::BUNDLE_SET_RELEASE_CLAIM.to_owned(),
                catalog_publication_claim: contract::BUNDLE_CATALOG_RELEASE_CLAIM.to_owned(),
                policy: contract::BUNDLE_PUBLICATION_POLICY.to_owned(),
                trust_epoch: 1,
                frozen: false,
                calibration_run_attestation_hash: hash('9'),
                calibration_execution_environment: environment(),
                qualification_signer_public_key: signer_key,
                qualification_signer_fingerprint: signer_fingerprint.clone(),
                portable_qualification_policy: qualification(
                    "config:bundle-release/portable-qualification",
                    contract::PORTABLE_QUALIFIER,
                    "portable_bundle_release_checks_v1",
                ),
                portable_qualification_verifier_effective_definition_digest: hash('4'),
                portable_qualification_verifier_artifact_identity: artifact('a'),
                required_portable_qualification_claims: vec![
                    "portable_bundle_release_checks_v1".to_owned(),
                ],
                native_qualification_policy: qualification(
                    "config:bundle-release/native-qualification",
                    "tool:ryeos/bundle-release/native-qualify",
                    "native_bundle_release_checks_v1",
                ),
                native_qualification_verifier_effective_definition_digest: hash('5'),
                native_qualification_verifier_artifact_identity: artifact('b'),
                required_native_qualification_claims: vec![
                    "native_bundle_release_checks_v1".to_owned(),
                ],
                substrate_qualification_policy: qualification(
                    "config:bundle-release/substrate-qualification",
                    contract::SUBSTRATE_QUALIFIER,
                    "substrate_release_checks_v1",
                ),
                substrate_qualification_verifier_effective_definition_digest: hash('6'),
                substrate_qualification_verifier_artifact_identity: artifact('c'),
                required_substrate_qualification_claims: vec![
                    "substrate_release_checks_v1".to_owned(),
                ],
                core_seed_qualification_policy: qualification(
                    contract::CORE_SEED_QUALIFICATION_POLICY,
                    contract::CORE_SEED_QUALIFIER,
                    contract::CORE_SEED_QUALIFICATION_CLAIM,
                ),
                core_seed_qualification_verifier_effective_definition_digest: hash('7'),
                core_seed_qualification_verifier_artifact_identity: artifact('d'),
                required_core_seed_qualification_claims: vec![
                    contract::CORE_SEED_QUALIFICATION_CLAIM.to_owned(),
                ],
                substrate_build_signer_public_key: signer_key,
                substrate_build_signer_fingerprint: signer_fingerprint,
                publisher_tool_effective_definition_digest: tool
                    .effective_definition_digest
                    .clone(),
                publisher_tool_artifact_identity_hash: tool.artifact_identity_hash.clone(),
            }],
        }
    }

    #[test]
    fn a_declared_publisher_must_match_the_official_catalog_in_every_pin() {
        let root = tempfile::tempdir().unwrap();
        let publisher = NodeIdentity::create(&root.path().join("publisher.pem")).unwrap();
        let other = NodeIdentity::create(&root.path().join("other.pem")).unwrap();
        let executable = root.path().join("ryeos-bundle-publisher");
        std::fs::write(&executable, b"publisher-one").unwrap();
        let tool = observe_publisher_tool(&executable).unwrap();
        let section = section(&publisher, &tool);
        section.validate().unwrap();
        let prepared =
            StandalonePublisherPolicy::from_node_policy(&section, DECLARED_PUBLISHER_CATALOG)
                .unwrap();
        require_declared_publisher(&section, publisher.fingerprint(), &tool, &prepared).unwrap();

        // Another key than the catalog's publisher.
        let error = require_declared_publisher(&section, other.fingerprint(), &tool, &prepared)
            .unwrap_err();
        assert!(
            format!("{error:#}").contains("publisher_fingerprint"),
            "{error:#}"
        );

        // Other executable bytes than the measured ones.
        std::fs::write(&executable, b"publisher-two").unwrap();
        let rebuilt = observe_publisher_tool(&executable).unwrap();
        let error =
            require_declared_publisher(&section, publisher.fingerprint(), &rebuilt, &prepared)
                .unwrap_err();
        assert!(
            format!("{error:#}").contains("publisher_tool_artifact_identity_hash"),
            "{error:#}"
        );

        // A prepared policy that is not the one derived from the section.
        let mut stale = prepared.clone();
        stale.trust_epoch += 1;
        let error = require_declared_publisher(&section, publisher.fingerprint(), &tool, &stale)
            .unwrap_err();
        assert!(
            format!("{error:#}").contains("prepared publisher policy"),
            "{error:#}"
        );

        // No `official` catalog at all.
        let mut renamed = section.clone();
        renamed.catalogs[0].namespace = "community".to_owned();
        renamed.validate().unwrap();
        let error = require_declared_publisher(&renamed, publisher.fingerprint(), &tool, &prepared)
            .unwrap_err();
        assert!(
            format!("{error:#}").contains("no `official` catalog"),
            "{error:#}"
        );
    }

    #[test]
    fn a_declared_publisher_executable_the_node_account_can_write_is_refused() {
        // A test runs as an ordinary account, so its temporary directory is
        // exactly a node-writable place a declared executable must not be.
        let root = tempfile::tempdir().unwrap();
        let executable = root.path().join("ryeos-bundle-publisher");
        std::fs::write(&executable, b"publisher").unwrap();
        let file = std::fs::File::open(&executable).unwrap();
        lillux::set_open_regular_file_mode(&file, 0o755).unwrap();
        let section = BundlePublicationPolicy {
            schema: 2,
            catalogs: vec![],
        };
        let error = verify_declared_publisher(
            &section,
            &executable,
            &root.path().join("key.pem"),
            &root.path().join("policy.json"),
        )
        .unwrap_err();
        assert!(
            format!("{error:#}").contains("administrator-owned"),
            "{error:#}"
        );
    }
}
