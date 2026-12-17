use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use ryeos_engine::contracts::{SignatureHeader, TrustClass};
use ryeos_engine::trust::{
    SignerContext, TrustStore, TrustedSignerEntry, trusted_signers_digest,
    verify_item_signature_with_hash,
};
use serde::{Serialize, de::DeserializeOwned};
use thiserror::Error;

const MAX_CONFIG_SOURCE_BYTES: u64 = 1024 * 1024;

/// Error returned by the signed config loaders on [`VerifiedLoader`].
///
/// Distinguishes "candidate file is absent" (`Ok(None)`) from "candidate
/// file exists but is broken" (`Err(_)`). Each variant carries the
/// offending file path so operators can act without re-running with
/// debug logs.
#[derive(Debug, Error)]
pub enum ConfigLoadError {
    #[error("config verify failed at {}: {source}", path.display())]
    VerifyFailed {
        path: PathBuf,
        #[source]
        source: anyhow::Error,
    },
    #[error(
        "config {} is unsigned; refusing to load it. Cure: sign it with a signer \
         trusted for its space",
        path.display()
    )]
    Unsigned { path: PathBuf },
    #[error(
        "config {} is signed by {signer_fingerprint}, which is not trusted for this \
         space (or is not in the trusted signer list); refusing to load it. Cure: \
         re-sign it with a trusted signer, or have the operator endorse it: \
         `ryeos endorse --item <ref>`",
        path.display()
    )]
    UntrustedSigner {
        path: PathBuf,
        signer_fingerprint: String,
    },
    #[error("config raw-YAML parse failed at {}: {source}", path.display())]
    RawYamlParseFailed {
        path: PathBuf,
        #[source]
        source: serde_yaml::Error,
    },
    #[error("config typed-parse failed at {}: {source}", path.display())]
    TypedParseFailed {
        path: PathBuf,
        #[source]
        source: serde_yaml::Error,
    },
}

impl ConfigLoadError {
    /// File path of the candidate that triggered the error. Useful for
    /// callers wrapping the error in higher-level diagnostics.
    pub fn path(&self) -> &Path {
        match self {
            Self::VerifyFailed { path, .. }
            | Self::Unsigned { path }
            | Self::UntrustedSigner { path, .. }
            | Self::RawYamlParseFailed { path, .. }
            | Self::TypedParseFailed { path, .. } => path,
        }
    }
}

pub struct VerifiedLoader {
    project_root: PathBuf,
    /// The logical project of `project_root` for signer project scopes: the
    /// project as the node knows it. It differs from `project_root` when the
    /// loader reads a pinned or COW checkout. Defaults to `project_root`,
    /// which is correct for a live project.
    /// The identity project-space signatures are judged against. A loader
    /// built from a launch's signer list judges scoped signers already
    /// resolved for the launch, so it needs none.
    logical_project: ryeos_engine::contracts::LogicalProject,
    project_config_enabled: bool,
    node_config_root: Option<PathBuf>,
    bundle_roots: Vec<PathBuf>,
    /// Trust built from the signer list the daemon handed over; the only
    /// trust source the loader has.
    trust_store: TrustStore,
    trusted_signers_digest: String,
}

#[derive(Debug)]
pub struct VerifiedContent {
    pub content: String,
    pub hash: String,
    pub source_hash: String,
    pub signer_fingerprint: Option<String>,
    pub path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
enum ConfigCandidateState {
    Absent,
    Present {
        source_hash: String,
        content_hash: String,
        signer_fingerprint: Option<String>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum ConfigCandidateRootClass {
    Project,
    Node,
    Bundle,
}

#[derive(Debug, Clone)]
struct ConfigCandidateDependency {
    root_class: ConfigCandidateRootClass,
    root_index: usize,
    logical_path: PathBuf,
    path: PathBuf,
    state: ConfigCandidateState,
}

/// Complete positive and negative dependency proof for one merged config.
///
/// Absolute paths are retained only for live revalidation. The stable digest
/// commits to ordered root class/index and content state, so disposable pinned
/// materialization paths never become config identity.
#[derive(Debug, Clone)]
pub struct ConfigDependencyProof {
    config_id: String,
    trusted_signers_digest: String,
    candidates: Vec<ConfigCandidateDependency>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigDependencyProofStatus {
    Current,
    MutableAuthorityChanged,
    ImmutableAuthorityMismatch,
}

impl ConfigDependencyProof {
    /// Whether the signer list this proof was captured under hashes to
    /// `trusted_signers_digest`.
    pub fn trusted_signers_match(&self, trusted_signers_digest: &str) -> bool {
        self.trusted_signers_digest == trusted_signers_digest
    }

    pub fn identity_digest(&self) -> Result<String> {
        #[derive(Serialize)]
        struct StableCandidate<'a> {
            root_class: ConfigCandidateRootClass,
            root_index: usize,
            logical_path: &'a Path,
            state: &'a ConfigCandidateState,
        }
        #[derive(Serialize)]
        struct StableProof<'a> {
            schema_version: u32,
            config_id: &'a str,
            trusted_signers_digest: &'a str,
            candidates: Vec<StableCandidate<'a>>,
        }
        let value = serde_json::to_value(StableProof {
            schema_version: 2,
            config_id: &self.config_id,
            trusted_signers_digest: &self.trusted_signers_digest,
            candidates: self
                .candidates
                .iter()
                .map(|candidate| StableCandidate {
                    root_class: candidate.root_class,
                    root_index: candidate.root_index,
                    logical_path: &candidate.logical_path,
                    state: &candidate.state,
                })
                .collect(),
        })?;
        let canonical = lillux::canonical_json(&value)?;
        Ok(lillux::sha256_hex(canonical.as_bytes()))
    }

    /// Re-prove every positive and negative dependency against the same roots.
    /// This is required for live cache hits; exact pinned and sealed COW
    /// callers instead bind the proof to admitted content authority.
    pub fn revalidate_current(&self) -> bool {
        self.revalidate_candidates(|candidate| Some(candidate.path.clone()))
    }

    /// Re-prove this snapshot against a new materialization of the same
    /// logical project/bundle authority. This is the COW/pinned cache-hit
    /// path: disposable checkout paths never become part of the proof.
    pub fn revalidate_against(
        &self,
        project_root: Option<&Path>,
        node_config_root: Option<&Path>,
        bundle_roots: &[PathBuf],
    ) -> bool {
        self.revalidate_candidates(|candidate| match candidate.root_class {
            ConfigCandidateRootClass::Project if candidate.root_index == 0 => {
                project_root.map(|root| root.join(&candidate.logical_path))
            }
            ConfigCandidateRootClass::Node if candidate.root_index == 0 => {
                node_config_root.map(|root| root.join(&candidate.logical_path))
            }
            ConfigCandidateRootClass::Bundle => bundle_roots
                .get(candidate.root_index)
                .map(|root| root.join(&candidate.logical_path)),
            _ => None,
        })
    }

    /// Revalidate only roots that remain mutable under the admitted execution
    /// authority. Bundle roots are sealed by the engine generation; an exact
    /// pinned project root is sealed by its opaque materialization proof. Node
    /// config is always mutable and therefore always re-probed.
    pub fn revalidate_mutable_against(
        &self,
        project_root: Option<&Path>,
        node_config_root: Option<&Path>,
        revalidate_project: bool,
    ) -> bool {
        self.candidates
            .iter()
            .all(|candidate| match candidate.root_class {
                ConfigCandidateRootClass::Bundle => true,
                ConfigCandidateRootClass::Project if !revalidate_project => true,
                ConfigCandidateRootClass::Project if candidate.root_index == 0 => project_root
                    .map(|root| root.join(&candidate.logical_path))
                    .is_some_and(|path| revalidate_candidate_at(candidate, &path)),
                ConfigCandidateRootClass::Node if candidate.root_index == 0 => node_config_root
                    .map(|root| root.join(&candidate.logical_path))
                    .is_some_and(|path| revalidate_candidate_at(candidate, &path)),
                _ => false,
            })
    }

    /// Revalidate project inputs against the exact admitted project-content
    /// closure. The verified loader owns config discovery policy; this
    /// method only asks the generic authority to prove the resulting positive
    /// and negative dependencies. Node config remains mutable node-local
    /// authority; the trusted signer list is compared by the caller through
    /// [`ConfigDependencyProof::trusted_signers_match`].
    pub fn revalidate_under_project_authority(
        &self,
        project_root: Option<&Path>,
        node_config_root: Option<&Path>,
        project_content: Option<&dyn ryeos_engine::project_content::AuthoritativeProjectContent>,
    ) -> bool {
        self.revalidate_under_project_authority_status(
            project_root,
            node_config_root,
            project_content,
        ) == ConfigDependencyProofStatus::Current
    }

    /// Classify exact-project contradictions separately from mutable node
    /// configuration changes. Callers may retry the latter under a bound; they
    /// must fail closed immediately when admitted project content disagrees.
    pub fn revalidate_under_project_authority_status(
        &self,
        project_root: Option<&Path>,
        node_config_root: Option<&Path>,
        project_content: Option<&dyn ryeos_engine::project_content::AuthoritativeProjectContent>,
    ) -> ConfigDependencyProofStatus {
        let mut status = ConfigDependencyProofStatus::Current;
        for candidate in &self.candidates {
            let candidate_status = match candidate.root_class {
                ConfigCandidateRootClass::Bundle => ConfigDependencyProofStatus::Current,
                ConfigCandidateRootClass::Node if candidate.root_index == 0 => {
                    if node_config_root
                        .map(|root| root.join(&candidate.logical_path))
                        .is_some_and(|path| revalidate_candidate_at(candidate, &path))
                    {
                        ConfigDependencyProofStatus::Current
                    } else {
                        ConfigDependencyProofStatus::MutableAuthorityChanged
                    }
                }
                ConfigCandidateRootClass::Project if candidate.root_index == 0 => {
                    let (Some(_project_root), Some(content)) = (project_root, project_content)
                    else {
                        return ConfigDependencyProofStatus::ImmutableAuthorityMismatch;
                    };
                    let relative = candidate.logical_path.clone();
                    let matches = match &candidate.state {
                        ConfigCandidateState::Absent => {
                            content.validates_absence(&relative).unwrap_or(false)
                        }
                        ConfigCandidateState::Present { source_hash, .. } => content
                            .validates_file(&relative, source_hash)
                            .unwrap_or(false),
                    };
                    if matches {
                        ConfigDependencyProofStatus::Current
                    } else {
                        ConfigDependencyProofStatus::ImmutableAuthorityMismatch
                    }
                }
                _ => ConfigDependencyProofStatus::ImmutableAuthorityMismatch,
            };
            status = combine_config_proof_status(status, candidate_status);
            if status == ConfigDependencyProofStatus::ImmutableAuthorityMismatch {
                return status;
            }
        }
        status
    }

    fn revalidate_candidates(
        &self,
        mut current_path: impl FnMut(&ConfigCandidateDependency) -> Option<PathBuf>,
    ) -> bool {
        self.candidates.iter().all(|candidate| {
            let Some(path) = current_path(candidate) else {
                return false;
            };
            match (
                &candidate.state,
                lillux::read_optional_regular_file_bounded_no_follow(
                    &path,
                    MAX_CONFIG_SOURCE_BYTES,
                ),
            ) {
                (ConfigCandidateState::Absent, Ok(None)) => true,
                (ConfigCandidateState::Present { source_hash, .. }, Ok(Some(current_source))) => {
                    lillux::sha256_hex(&current_source) == *source_hash
                }
                _ => false,
            }
        })
    }

    pub fn estimated_bytes(&self) -> usize {
        self.config_id
            .capacity()
            .saturating_add(self.trusted_signers_digest.capacity())
            .saturating_add(
                self.candidates
                    .capacity()
                    .saturating_mul(std::mem::size_of::<ConfigCandidateDependency>()),
            )
            .saturating_add(self.candidates.iter().fold(0usize, |total, candidate| {
                total
                    .saturating_add(candidate.logical_path.as_os_str().as_encoded_bytes().len())
                    .saturating_add(candidate.path.as_os_str().as_encoded_bytes().len())
                    .saturating_add(
                        serde_json::to_vec(&candidate.state)
                            .map(|serialized| serialized.len())
                            .unwrap_or(usize::MAX),
                    )
            }))
    }
}

fn combine_config_proof_status(
    left: ConfigDependencyProofStatus,
    right: ConfigDependencyProofStatus,
) -> ConfigDependencyProofStatus {
    use ConfigDependencyProofStatus::{
        Current, ImmutableAuthorityMismatch, MutableAuthorityChanged,
    };
    match (left, right) {
        (ImmutableAuthorityMismatch, _) | (_, ImmutableAuthorityMismatch) => {
            ImmutableAuthorityMismatch
        }
        (MutableAuthorityChanged, _) | (_, MutableAuthorityChanged) => MutableAuthorityChanged,
        (Current, Current) => Current,
    }
}

fn revalidate_candidate_at(candidate: &ConfigCandidateDependency, path: &Path) -> bool {
    match (
        &candidate.state,
        lillux::read_optional_regular_file_bounded_no_follow(path, MAX_CONFIG_SOURCE_BYTES),
    ) {
        (ConfigCandidateState::Absent, Ok(None)) => true,
        (ConfigCandidateState::Present { source_hash, .. }, Ok(Some(current_source))) => {
            lillux::sha256_hex(&current_source) == *source_hash
        }
        _ => false,
    }
}

#[derive(Debug)]
pub struct VerifiedConfigSnapshot<T> {
    pub value: T,
    pub dependency_proof: ConfigDependencyProof,
}

#[derive(Debug)]
pub struct VerifiedOptionalConfigSnapshot<T> {
    pub value: Option<T>,
    /// The merge of every layer below the project (bundles, then node config),
    /// with the project layer left out. A config that carries ceilings clamps
    /// the project's values to this, so a project can lower a ceiling but never
    /// raise or remove one. `None` when no bundle or node layer is present.
    pub below_project: Option<T>,
    pub dependency_proof: ConfigDependencyProof,
}

#[derive(Debug)]
pub struct ScannedItem {
    pub name: String,
    pub path: PathBuf,
    pub root: PathBuf,
}

impl VerifiedLoader {
    fn root_class_for_path(&self, path: &Path) -> ConfigCandidateRootClass {
        if self.bundle_roots.iter().any(|root| path.starts_with(root)) {
            ConfigCandidateRootClass::Bundle
        } else if self
            .node_config_root
            .as_deref()
            .is_some_and(|root| path.starts_with(root))
        {
            ConfigCandidateRootClass::Node
        } else if self.project_config_enabled && path.starts_with(&self.project_root) {
            ConfigCandidateRootClass::Project
        } else {
            ConfigCandidateRootClass::Node
        }
    }

    fn signer_context<'a>(
        &'a self,
        kind: &'a str,
        root_class: ConfigCandidateRootClass,
    ) -> SignerContext<'a> {
        match root_class {
            ConfigCandidateRootClass::Project => {
                SignerContext::project(kind, &self.logical_project)
            }
            ConfigCandidateRootClass::Node => SignerContext::node(kind),
            ConfigCandidateRootClass::Bundle => SignerContext::bundle(kind),
        }
    }

    fn build_trust(trusted_signers: &[TrustedSignerEntry]) -> Result<(TrustStore, String)> {
        let trust_store = TrustStore::from_signer_entries(trusted_signers)
            .context("build runtime trust from launch envelope signers")?;
        Ok((trust_store, trusted_signers_digest(trusted_signers)))
    }

    /// `bundle_roots` are CONFIG search roots only (configs ship in
    /// bundles); trust comes exclusively from `trusted_signers`, the scoped
    /// signer list the daemon carries in the launch envelope. No directory
    /// is read for trust and no hidden env reads happen here.
    pub fn new(
        project_root: PathBuf,
        bundle_roots: Vec<PathBuf>,
        trusted_signers: &[TrustedSignerEntry],
    ) -> Result<Self> {
        Self::new_with_node_config(project_root, None, bundle_roots, trusted_signers)
    }

    /// Construct with an explicit node-local config layer. Config merges in
    /// bundle -> node -> project order; signer trust is the one signer list,
    /// judged per root by each signer's scope.
    pub fn new_with_node_config(
        project_root: PathBuf,
        node_config_root: Option<PathBuf>,
        bundle_roots: Vec<PathBuf>,
        trusted_signers: &[TrustedSignerEntry],
    ) -> Result<Self> {
        let (trust_store, trusted_signers_digest) = Self::build_trust(trusted_signers)?;
        Ok(Self {
            logical_project: ryeos_engine::contracts::LogicalProject::Absent(
                ryeos_engine::contracts::LogicalProjectAbsence::NotStated,
            ),
            project_root,
            project_config_enabled: true,
            node_config_root,
            bundle_roots,
            trust_store,
            trusted_signers_digest,
        })
    }

    /// Construct for a projectless execution. Its scratch cwd is deliberately
    /// excluded from config resolution.
    pub fn new_projectless_with_node_config(
        node_config_root: Option<PathBuf>,
        bundle_roots: Vec<PathBuf>,
        trusted_signers: &[TrustedSignerEntry],
    ) -> Result<Self> {
        let (trust_store, trusted_signers_digest) = Self::build_trust(trusted_signers)?;
        Ok(Self {
            project_root: node_config_root.clone().unwrap_or_default(),
            logical_project: ryeos_engine::contracts::LogicalProject::Absent(
                ryeos_engine::contracts::LogicalProjectAbsence::Projectless,
            ),
            project_config_enabled: false,
            node_config_root,
            bundle_roots,
            trust_store,
            trusted_signers_digest,
        })
    }

    pub fn project_root(&self) -> &Path {
        &self.project_root
    }

    /// State the logical project this loader's project root belongs to, when
    /// the root is a pinned or COW checkout rather than the project itself.
    /// An absent logical project is unknown, so signers scoped to specific
    /// projects admit nothing; a live resolution is the project root itself.
    pub fn with_logical_project_of(
        self,
        roots: &ryeos_engine::item_resolution::ResolutionRoots,
    ) -> Self {
        self.with_logical_project(roots.signer_project().clone())
    }

    /// As [`Self::with_logical_project_of`] with an explicit value.
    pub fn with_logical_project(
        mut self,
        logical_project: ryeos_engine::contracts::LogicalProject,
    ) -> Self {
        self.logical_project = logical_project;
        self
    }

    pub fn trust_store(&self) -> &TrustStore {
        &self.trust_store
    }

    /// Digest of the signer list this loader verifies against. Dependency
    /// proofs captured by this loader carry it.
    pub fn trusted_signers_digest(&self) -> &str {
        &self.trusted_signers_digest
    }

    fn kind_subdir(kind: &str) -> &'static str {
        match kind {
            "directive" => ".ryeos/directives/",
            "tool" => ".ryeos/tools/",
            "knowledge" => ".ryeos/knowledge/",
            "config" => ".ryeos/config/",
            _ => ".ryeos/",
        }
    }

    /// Load and verify a file. The file must carry a signature from a signer
    /// trusted for its root; unsigned and untrusted-signer files are refused.
    pub fn load_verified(&self, kind: &str, path: &Path) -> Result<VerifiedContent> {
        self.load_verified_from_root(kind, path, self.root_class_for_path(path))
    }

    fn load_verified_from_root(
        &self,
        kind: &str,
        path: &Path,
        root_class: ConfigCandidateRootClass,
    ) -> Result<VerifiedContent> {
        let raw = String::from_utf8(
            lillux::read_regular_file_bounded_no_follow(path, MAX_CONFIG_SOURCE_BYTES)
                .with_context(|| format!("securely reading {}", path.display()))?,
        )
        .with_context(|| format!("securely reading {}", path.display()))?;
        self.load_verified_content_from_root(kind, path, raw, root_class)
    }

    fn load_verified_content_from_root(
        &self,
        kind: &str,
        path: &Path,
        raw: String,
        root_class: ConfigCandidateRootClass,
    ) -> Result<VerifiedContent> {
        let source_hash = lillux::sha256_hex(raw.as_bytes());

        let content = lillux::signature::strip_signature_lines(&raw);

        let hash = lillux::sha256_hex(content.as_bytes());
        tracing::trace!(path = %path.display(), hash = %hash, "computed content hash for verification");

        let (prefix, suffix) = Self::signature_format_for(kind);
        let verified = if let Some(sig_header) = Self::parse_first_signature(&raw, prefix, suffix) {
            if sig_header.content_hash != hash {
                bail!(
                    "content hash mismatch in {}: signature says {}, computed {}",
                    path.display(),
                    sig_header.content_hash,
                    hash
                );
            }

            let header = SignatureHeader {
                timestamp: sig_header.timestamp.clone(),
                content_hash: sig_header.content_hash.clone(),
                signature_b64: sig_header.signature_b64.clone(),
                signer_fingerprint: sig_header.signer_fingerprint.clone(),
            };
            let context = self.signer_context(kind, root_class);
            let (trust_class, _) =
                verify_item_signature_with_hash(&hash, &header, &self.trust_store, &context)
                    .map_err(|e| {
                        anyhow::anyhow!(
                            "signature verification failed for {} (signer: {}): {e}",
                            path.display(),
                            sig_header.signer_fingerprint
                        )
                    })?;
            if trust_class != TrustClass::Trusted {
                return Err(anyhow::Error::new(ConfigLoadError::UntrustedSigner {
                    path: path.to_path_buf(),
                    signer_fingerprint: sig_header.signer_fingerprint,
                }));
            }
            VerifiedContent {
                content,
                hash,
                source_hash,
                signer_fingerprint: Some(sig_header.signer_fingerprint),
                path: path.to_path_buf(),
            }
        } else {
            return Err(anyhow::Error::new(ConfigLoadError::Unsigned {
                path: path.to_path_buf(),
            }));
        };

        Ok(verified)
    }

    fn signature_format_for(kind: &str) -> (&'static str, Option<&'static str>) {
        match kind {
            "directive" => ("<!--", Some("-->")),
            "knowledge" => ("<!--", Some("-->")),
            "tool" => ("#", None),
            "config" => ("#", None),
            _ => ("#", None),
        }
    }

    fn parse_first_signature(
        raw: &str,
        prefix: &str,
        suffix: Option<&str>,
    ) -> Option<lillux::signature::SignatureHeader> {
        for line in raw.lines().take(2) {
            if let Some(header) = lillux::signature::parse_signature_line(line, prefix, suffix) {
                return Some(header);
            }
            if prefix != "#"
                && let Some(header) = lillux::signature::parse_signature_line(line, "#", None)
            {
                return Some(header);
            }
        }
        None
    }

    /// Load a config requiring a valid signature from a trusted publisher.
    ///
    /// - `Ok(None)`: no candidate file exists under any space root (absent).
    /// - `Ok(Some(_))`: every present candidate verified against a trusted
    ///   signer for its root and the merge parsed into the typed shape.
    /// - `Err(_)`: a candidate is present but unsigned
    ///   ([`ConfigLoadError::Unsigned`]), signed by an untrusted signer
    ///   ([`ConfigLoadError::UntrustedSigner`]), or otherwise broken.
    ///
    /// Precedence is `project > node > bundle`.
    pub fn load_config_strict_signed<T: DeserializeOwned>(
        &self,
        config_id: &str,
    ) -> std::result::Result<Option<T>, ConfigLoadError> {
        self.load_config_from_roots(config_id, true)
            .map(|opt| opt.map(|(v, _contribs)| v))
    }

    /// Load a signed merged config together with the exact positive and
    /// negative root dependencies that selected it.
    ///
    /// Unlike a selected-value digest, this proof changes when a previously
    /// absent higher-precedence project file appears. It is therefore suitable
    /// as one leg of a content-addressed launch-cache key.
    pub fn load_config_strict_signed_with_proof<T: DeserializeOwned>(
        &self,
        config_id: &str,
    ) -> std::result::Result<Option<VerifiedConfigSnapshot<T>>, ConfigLoadError> {
        self.load_optional_config_strict_signed_with_proof_from_authority(config_id, None)
            .map(|snapshot| {
                snapshot.value.map(|value| VerifiedConfigSnapshot {
                    value,
                    dependency_proof: snapshot.dependency_proof,
                })
            })
    }

    pub fn load_config_strict_signed_with_proof_under_project_authority<T: DeserializeOwned>(
        &self,
        config_id: &str,
        project_content: &dyn ryeos_engine::project_content::AuthoritativeProjectContent,
    ) -> std::result::Result<Option<VerifiedConfigSnapshot<T>>, ConfigLoadError> {
        self.load_optional_config_strict_signed_with_proof_from_authority(
            config_id,
            Some(project_content),
        )
        .map(|snapshot| {
            snapshot.value.map(|value| VerifiedConfigSnapshot {
                value,
                dependency_proof: snapshot.dependency_proof,
            })
        })
    }

    /// Signed config resolution with a proof even when every candidate is
    /// absent. Absence is static authority too: a cache may reuse a default
    /// only while no higher-precedence contributor has appeared.
    pub fn load_optional_config_strict_signed_with_proof<T: DeserializeOwned>(
        &self,
        config_id: &str,
    ) -> std::result::Result<VerifiedOptionalConfigSnapshot<T>, ConfigLoadError> {
        self.load_optional_config_strict_signed_with_proof_from_authority(config_id, None)
    }

    pub fn load_optional_config_strict_signed_with_proof_under_project_authority<
        T: DeserializeOwned,
    >(
        &self,
        config_id: &str,
        project_content: &dyn ryeos_engine::project_content::AuthoritativeProjectContent,
    ) -> std::result::Result<VerifiedOptionalConfigSnapshot<T>, ConfigLoadError> {
        self.load_optional_config_strict_signed_with_proof_from_authority(
            config_id,
            Some(project_content),
        )
    }

    fn load_optional_config_strict_signed_with_proof_from_authority<T: DeserializeOwned>(
        &self,
        config_id: &str,
        project_content: Option<&dyn ryeos_engine::project_content::AuthoritativeProjectContent>,
    ) -> std::result::Result<VerifiedOptionalConfigSnapshot<T>, ConfigLoadError> {
        let item_path = PathBuf::from(format!("{}{config_id}.yaml", Self::kind_subdir("config")));
        let mut candidates = Vec::with_capacity(
            self.bundle_roots.len() + 1 + usize::from(self.node_config_root.is_some()),
        );
        let mut verified_present = Vec::new();

        for (root_index, bundle_root) in self.bundle_roots.iter().enumerate() {
            self.capture_config_candidate(
                bundle_root.join(&item_path),
                item_path.clone(),
                ConfigCandidateRootClass::Bundle,
                root_index,
                &mut candidates,
                &mut verified_present,
            )?;
        }
        if let Some(node_config_root) = &self.node_config_root {
            self.capture_config_candidate(
                node_config_root.join(&item_path),
                item_path.clone(),
                ConfigCandidateRootClass::Node,
                0,
                &mut candidates,
                &mut verified_present,
            )?;
        }
        let below_project_count = verified_present.len();
        if self.project_config_enabled {
            match project_content {
                Some(content) => self.capture_project_config_candidate(
                    self.project_root.join(&item_path),
                    item_path.clone(),
                    content,
                    &mut candidates,
                    &mut verified_present,
                )?,
                None => self.capture_config_candidate(
                    self.project_root.join(&item_path),
                    item_path.clone(),
                    ConfigCandidateRootClass::Project,
                    0,
                    &mut candidates,
                    &mut verified_present,
                )?,
            }
        }

        let dependency_proof = ConfigDependencyProof {
            config_id: config_id.to_string(),
            trusted_signers_digest: self.trusted_signers_digest.clone(),
            candidates,
        };
        if !self.config_dependency_proof_is_current(&dependency_proof, project_content) {
            return Err(ConfigLoadError::VerifyFailed {
                path: item_path.clone(),
                source: anyhow::anyhow!(
                    "config candidates changed while the verified snapshot was being captured"
                ),
            });
        }
        if verified_present.is_empty() {
            return Ok(VerifiedOptionalConfigSnapshot {
                value: None,
                below_project: None,
                dependency_proof,
            });
        }

        // The project candidate, when present, is the last entry; everything
        // before `below_project_count` comes from a bundle or the node config.
        let mut merged = serde_yaml::Value::Null;
        let mut below_project_merge = None;
        let mut last_path = item_path;
        for (index, verified) in verified_present.into_iter().enumerate() {
            if index == below_project_count && index > 0 {
                below_project_merge = Some((merged.clone(), last_path.clone()));
            }
            last_path = verified.path.clone();
            let value =
                serde_yaml::from_str::<serde_yaml::Value>(&verified.content).map_err(|source| {
                    ConfigLoadError::RawYamlParseFailed {
                        path: verified.path,
                        source,
                    }
                })?;
            merged = deep_merge_yaml(merged, value);
        }
        if below_project_merge.is_none() && below_project_count > 0 {
            below_project_merge = Some((merged.clone(), last_path.clone()));
        }
        let below_project = below_project_merge
            .map(|(value, path)| {
                serde_yaml::from_value::<T>(value)
                    .map_err(|source| ConfigLoadError::TypedParseFailed { path, source })
            })
            .transpose()?;
        let value = serde_yaml::from_value::<T>(merged).map_err(|source| {
            ConfigLoadError::TypedParseFailed {
                path: last_path.clone(),
                source,
            }
        })?;
        if !self.config_dependency_proof_is_current(&dependency_proof, project_content) {
            return Err(ConfigLoadError::VerifyFailed {
                path: last_path,
                source: anyhow::anyhow!(
                    "config candidates changed while the verified snapshot was being captured"
                ),
            });
        }
        Ok(VerifiedOptionalConfigSnapshot {
            value: Some(value),
            below_project,
            dependency_proof,
        })
    }

    fn config_dependency_proof_is_current(
        &self,
        proof: &ConfigDependencyProof,
        project_content: Option<&dyn ryeos_engine::project_content::AuthoritativeProjectContent>,
    ) -> bool {
        match project_content {
            Some(content) => proof.revalidate_under_project_authority(
                Some(&self.project_root),
                self.node_config_root.as_deref(),
                Some(content),
            ),
            None => proof.revalidate_current(),
        }
    }

    fn capture_project_config_candidate(
        &self,
        path: PathBuf,
        logical_path: PathBuf,
        project_content: &dyn ryeos_engine::project_content::AuthoritativeProjectContent,
        candidates: &mut Vec<ConfigCandidateDependency>,
        verified_present: &mut Vec<VerifiedContent>,
    ) -> std::result::Result<(), ConfigLoadError> {
        let source = project_content
            .read_file(&logical_path, MAX_CONFIG_SOURCE_BYTES)
            .map_err(|source| ConfigLoadError::VerifyFailed {
                path: path.clone(),
                source: anyhow::anyhow!(source),
            })?;
        match source {
            Some(source) => {
                let raw =
                    String::from_utf8(source).map_err(|source| ConfigLoadError::VerifyFailed {
                        path: path.clone(),
                        source: anyhow::anyhow!(source),
                    })?;
                let verified = self
                    .load_verified_content_from_root(
                        "config",
                        &path,
                        raw,
                        ConfigCandidateRootClass::Project,
                    )
                    .map_err(|source| config_verify_error(&path, source))?;
                candidates.push(ConfigCandidateDependency {
                    root_class: ConfigCandidateRootClass::Project,
                    root_index: 0,
                    logical_path,
                    path,
                    state: ConfigCandidateState::Present {
                        source_hash: verified.source_hash.clone(),
                        content_hash: verified.hash.clone(),
                        signer_fingerprint: verified.signer_fingerprint.clone(),
                    },
                });
                verified_present.push(verified);
            }
            None => candidates.push(ConfigCandidateDependency {
                root_class: ConfigCandidateRootClass::Project,
                root_index: 0,
                logical_path,
                path,
                state: ConfigCandidateState::Absent,
            }),
        }
        Ok(())
    }

    fn capture_config_candidate(
        &self,
        path: PathBuf,
        logical_path: PathBuf,
        root_class: ConfigCandidateRootClass,
        root_index: usize,
        candidates: &mut Vec<ConfigCandidateDependency>,
        verified_present: &mut Vec<VerifiedContent>,
    ) -> std::result::Result<(), ConfigLoadError> {
        match lillux::inspect_optional_entry_no_follow(&path) {
            Ok(Some(lillux::secure_fs::PinnedEntryType::Regular)) => {
                let verified = self
                    .load_verified_from_root("config", &path, root_class)
                    .map_err(|source| config_verify_error(&path, source))?;
                candidates.push(ConfigCandidateDependency {
                    root_class,
                    root_index,
                    logical_path,
                    path,
                    state: ConfigCandidateState::Present {
                        source_hash: verified.source_hash.clone(),
                        content_hash: verified.hash.clone(),
                        signer_fingerprint: verified.signer_fingerprint.clone(),
                    },
                });
                verified_present.push(verified);
                Ok(())
            }
            Ok(None) => {
                candidates.push(ConfigCandidateDependency {
                    root_class,
                    root_index,
                    logical_path,
                    path,
                    state: ConfigCandidateState::Absent,
                });
                Ok(())
            }
            Ok(Some(_)) => Err(ConfigLoadError::VerifyFailed {
                path: path.clone(),
                source: anyhow::anyhow!(
                    "config candidate is not a regular non-symlink file: {}",
                    path.display()
                ),
            }),
            Err(error) => Err(ConfigLoadError::VerifyFailed {
                path: path.clone(),
                source: error.context(format!(
                    "securely inspect config candidate {}",
                    path.display()
                )),
            }),
        }
    }

    /// Load a privileged config exclusively from signed bundle roots. Project
    /// overlays are deliberately excluded so they cannot claim a system-owned
    /// provenance layer inside the config payload.
    pub fn load_bundle_config_strict_signed<T: DeserializeOwned>(
        &self,
        config_id: &str,
    ) -> std::result::Result<Option<T>, ConfigLoadError> {
        self.load_config_from_roots(config_id, false)
            .map(|value| value.map(|(config, _)| config))
    }

    fn load_config_from_roots<T: DeserializeOwned>(
        &self,
        config_id: &str,
        include_project: bool,
    ) -> std::result::Result<Option<(T, Vec<String>)>, ConfigLoadError> {
        let subdir = Self::kind_subdir("config");
        let item_path = PathBuf::from(format!("{subdir}{config_id}.yaml"));

        // Collect (path, root_label) pairs least-specific first (bundle →
        // node → project), so later overlays yield
        // `project > node > bundle` precedence.
        let mut candidate_paths: Vec<(PathBuf, &'static str, ConfigCandidateRootClass)> =
            Vec::new();

        for bundle_root in &self.bundle_roots {
            let p = bundle_root.join(&item_path);
            if p.exists() {
                candidate_paths.push((p, "bundle", ConfigCandidateRootClass::Bundle));
            }
        }

        if include_project && let Some(node_config_root) = &self.node_config_root {
            let path = node_config_root.join(&item_path);
            if path.exists() {
                candidate_paths.push((path, "node", ConfigCandidateRootClass::Node));
            }
        }

        if include_project && self.project_config_enabled {
            let p = self.project_root.join(&item_path);
            if p.exists() {
                candidate_paths.push((p, "project", ConfigCandidateRootClass::Project));
            }
        }

        if candidate_paths.is_empty() {
            return Ok(None);
        }

        let contributors: Vec<String> = candidate_paths
            .iter()
            .map(|(_, label, _)| label.to_string())
            .collect();

        if candidate_paths.len() == 1 {
            let (path, _, root_class) = &candidate_paths[0];
            let verified = self
                .load_verified_from_root("config", path, *root_class)
                .map_err(|e| config_verify_error(path, e))?;
            let raw_value: serde_yaml::Value =
                serde_yaml::from_str(&verified.content).map_err(|e| {
                    ConfigLoadError::RawYamlParseFailed {
                        path: path.clone(),
                        source: e,
                    }
                })?;
            let value = serde_yaml::from_value(raw_value).map_err(|e| {
                ConfigLoadError::TypedParseFailed {
                    path: path.clone(),
                    source: e,
                }
            })?;
            return Ok(Some((value, contributors)));
        }

        // Multi-root merge path — preserve existing merge logic but return
        // all contributors so callers can apply trust policy.
        let mut merged = serde_yaml::Value::Null;
        for (path, _, root_class) in &candidate_paths {
            let verified = self
                .load_verified_from_root("config", path, *root_class)
                .map_err(|e| config_verify_error(path, e))?;
            let value =
                serde_yaml::from_str::<serde_yaml::Value>(&verified.content).map_err(|e| {
                    ConfigLoadError::RawYamlParseFailed {
                        path: path.clone(),
                        source: e,
                    }
                })?;
            merged = deep_merge_yaml(merged, value);
        }

        let last_path = candidate_paths
            .last()
            .map(|(p, _, _)| p.clone())
            .unwrap_or_else(|| item_path.clone());
        let value =
            serde_yaml::from_value::<T>(merged).map_err(|e| ConfigLoadError::TypedParseFailed {
                path: last_path,
                source: e,
            })?;
        Ok(Some((value, contributors)))
    }

    pub fn scan_kind(&self, kind: &str) -> Result<Vec<ScannedItem>> {
        let subdir = Self::kind_subdir(kind);
        let mut seen_names: HashSet<String> = HashSet::new();
        let mut results = Vec::new();

        let roots_to_scan: Vec<(&Path, &str)> = {
            let mut v = Vec::new();
            v.push((self.project_root.as_path(), "project"));
            for sr in &self.bundle_roots {
                v.push((sr.as_path(), "bundle"));
            }
            v
        };

        for (root, _space) in &roots_to_scan {
            if root.as_os_str().is_empty() {
                continue;
            }
            let dir = root.join(subdir);
            if !dir.is_dir() {
                continue;
            }

            let entries =
                fs::read_dir(&dir).with_context(|| format!("scanning {}", dir.display()))?;

            for entry in entries {
                let entry = entry?;
                let path = entry.path();
                if !path.is_file() {
                    continue;
                }

                let name = match path.file_stem().and_then(|s| s.to_str()) {
                    Some(n) => n.to_string(),
                    None => continue,
                };

                if !seen_names.contains(&name) {
                    seen_names.insert(name.clone());
                    results.push(ScannedItem {
                        name,
                        path: path.clone(),
                        root: root.to_path_buf(),
                    });
                }
            }
        }

        Ok(results)
    }
}

/// Surface a trust refusal (unsigned, untrusted signer) as its own typed
/// variant; any other verification failure stays a `VerifyFailed` for `path`.
fn config_verify_error(path: &Path, error: anyhow::Error) -> ConfigLoadError {
    match error.downcast::<ConfigLoadError>() {
        Ok(typed) => typed,
        Err(source) => ConfigLoadError::VerifyFailed {
            path: path.to_path_buf(),
            source,
        },
    }
}

fn deep_merge_yaml(base: serde_yaml::Value, overlay: serde_yaml::Value) -> serde_yaml::Value {
    use serde_yaml::Value as Yv;
    match (base, overlay) {
        (Yv::Mapping(mut base_map), Yv::Mapping(overlay_map)) => {
            for (key, value) in overlay_map {
                let merged = match base_map.remove(&key) {
                    Some(base_val) => deep_merge_yaml(base_val, value),
                    None => value,
                };
                base_map.insert(key, merged);
            }
            Yv::Mapping(base_map)
        }
        (_, overlay) => overlay,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use lillux::crypto::Ed25519SigningKey;
    use ryeos_engine::project_content::{AuthoritativeProjectContent, ProjectContentEntry};
    use ryeos_engine::trust::{SignerScope, SignerSpace};
    use std::collections::BTreeMap;
    use std::fs;

    #[derive(Default)]
    struct TestProjectContent {
        files: BTreeMap<PathBuf, Vec<u8>>,
    }

    impl TestProjectContent {
        fn with_file(mut self, path: &str, bytes: &[u8]) -> Self {
            self.files.insert(PathBuf::from(path), bytes.to_vec());
            self
        }
    }

    impl AuthoritativeProjectContent for TestProjectContent {
        fn list_files(
            &self,
            prefix: &Path,
            recursive: bool,
            max_entries: usize,
        ) -> Result<Vec<ProjectContentEntry>, ryeos_engine::error::EngineError> {
            let mut entries = Vec::new();
            for (path, bytes) in &self.files {
                let Ok(relative) = path.strip_prefix(prefix) else {
                    continue;
                };
                if relative.as_os_str().is_empty()
                    || (!recursive && relative.components().count() != 1)
                {
                    continue;
                }
                if entries.len() >= max_entries {
                    return Err(ryeos_engine::error::EngineError::Internal(
                        "test project content entry bound exceeded".to_string(),
                    ));
                }
                entries.push(ProjectContentEntry {
                    relative_path: relative.to_path_buf(),
                    content_hash: lillux::sha256_hex(bytes),
                    size: bytes.len() as u64,
                    normalized_mode: 0o644,
                });
            }
            entries.sort_by(|left, right| left.relative_path.cmp(&right.relative_path));
            Ok(entries)
        }

        fn read_file(
            &self,
            relative_path: &Path,
            max_bytes: u64,
        ) -> Result<Option<Vec<u8>>, ryeos_engine::error::EngineError> {
            Ok(self
                .files
                .get(relative_path)
                .filter(|bytes| bytes.len() as u64 <= max_bytes)
                .cloned())
        }

        fn validates_file(
            &self,
            relative_path: &Path,
            content_hash: &str,
        ) -> Result<bool, ryeos_engine::error::EngineError> {
            Ok(self
                .files
                .get(relative_path)
                .is_some_and(|bytes| lillux::sha256_hex(bytes) == content_hash))
        }

        fn validates_absence(
            &self,
            relative_path: &Path,
        ) -> Result<bool, ryeos_engine::error::EngineError> {
            Ok(!self.files.contains_key(relative_path))
        }
    }

    fn create_file(dir: &Path, relative: &str, content: &str) -> PathBuf {
        let p = dir.join(relative);
        if let Some(d) = p.parent() {
            fs::create_dir_all(d).unwrap()
        }
        fs::write(&p, content).unwrap();
        p
    }

    /// Signer list for tests that trust nobody.
    fn no_signers() -> Vec<TrustedSignerEntry> {
        Vec::new()
    }

    fn signer_entry(signing_key: &Ed25519SigningKey, scope: SignerScope) -> TrustedSignerEntry {
        let verifying_key = signing_key.verifying_key();
        TrustedSignerEntry {
            fingerprint: lillux::signature::compute_fingerprint(&verifying_key),
            public_key: format!(
                "ed25519:{}",
                base64::engine::general_purpose::STANDARD.encode(verifying_key.to_bytes())
            ),
            label: "test".to_string(),
            scope,
            endorsements: None,
            retired: None,
        }
    }

    /// One signer trusted in every space for every kind.
    fn trusted_everywhere(signing_key: &Ed25519SigningKey) -> Vec<TrustedSignerEntry> {
        vec![signer_entry(signing_key, SignerScope::everywhere())]
    }

    fn sign_md(body: &str, signing_key: &Ed25519SigningKey) -> String {
        lillux::signature::sign_content(body, signing_key, "<!--", Some("-->"))
    }

    fn sign_yaml(body: &str, signing_key: &Ed25519SigningKey) -> String {
        lillux::signature::sign_content(body, signing_key, "#", None)
    }

    #[test]
    fn load_config_project_overrides_bundle() {
        let sk = Ed25519SigningKey::from_seed(&[42u8; 32]);
        let tmp = tempfile::tempdir().unwrap();
        let project = tmp.path().join("project");
        let bundle = tmp.path().join("bundle");

        create_file(
            &bundle,
            ".ryeos/config/test.yaml",
            &sign_yaml("name: bundle\n", &sk),
        );
        create_file(
            &project,
            ".ryeos/config/test.yaml",
            &sign_yaml("name: project\n", &sk),
        );

        let loader = VerifiedLoader::new(project, vec![bundle], &trusted_everywhere(&sk)).unwrap();
        let config: serde_yaml::Value = loader.load_config_strict_signed("test").unwrap().unwrap();

        assert_eq!(config["name"], "project");
    }

    #[test]
    fn load_config_missing_returns_none() {
        let tmp = tempfile::tempdir().unwrap();
        let project = tmp.path().join("project");

        let loader = VerifiedLoader::new(project, vec![], &no_signers()).unwrap();
        let config = loader
            .load_config_strict_signed::<serde_yaml::Value>("nonexistent")
            .unwrap();

        assert!(config.is_none());
    }

    #[test]
    fn load_config_bad_yaml_returns_err() {
        let sk = Ed25519SigningKey::from_seed(&[42u8; 32]);
        let tmp = tempfile::tempdir().unwrap();
        let project = tmp.path().join("project");

        create_file(
            &project,
            ".ryeos/config/bad.yaml",
            &sign_yaml("not valid yaml: [", &sk),
        );

        let loader = VerifiedLoader::new(project, vec![], &trusted_everywhere(&sk)).unwrap();
        let result = loader.load_config_strict_signed::<serde_yaml::Value>("bad");

        assert!(
            matches!(result, Err(ConfigLoadError::RawYamlParseFailed { .. })),
            "bad YAML should fail, not silently return None"
        );
    }

    #[test]
    fn load_config_bundle_only() {
        let sk = Ed25519SigningKey::from_seed(&[42u8; 32]);
        let tmp = tempfile::tempdir().unwrap();
        let project = tmp.path().join("project");
        let bundle = tmp.path().join("bundle");

        create_file(
            &bundle,
            ".ryeos/config/defaults.yaml",
            &sign_yaml("key: from_bundle\n", &sk),
        );

        let loader = VerifiedLoader::new(project, vec![bundle], &trusted_everywhere(&sk)).unwrap();
        let config: serde_yaml::Value = loader
            .load_config_strict_signed("defaults")
            .unwrap()
            .unwrap();

        assert_eq!(config["key"], "from_bundle");
    }

    #[test]
    fn load_config_refuses_unsigned_file_in_every_space() {
        let sk = Ed25519SigningKey::from_seed(&[42u8; 32]);
        let tmp = tempfile::tempdir().unwrap();
        let project = tmp.path().join("project");
        let bundle = tmp.path().join("bundle");
        create_file(&bundle, ".ryeos/config/x.yaml", &sign_yaml("a: 1\n", &sk));
        create_file(&project, ".ryeos/config/x.yaml", "a: 2\n");

        let loader = VerifiedLoader::new(project, vec![bundle], &trusted_everywhere(&sk)).unwrap();
        let error = loader
            .load_config_strict_signed::<serde_yaml::Value>("x")
            .unwrap_err();
        match error {
            ConfigLoadError::Unsigned { path } => {
                assert!(path.ends_with(".ryeos/config/x.yaml"));
                assert!(path.starts_with(tmp.path().join("project")));
            }
            other => panic!("expected Unsigned, got {other:?}"),
        }
    }

    #[test]
    fn load_config_refuses_untrusted_signer_naming_it() {
        let trusted = Ed25519SigningKey::from_seed(&[42u8; 32]);
        let stranger = Ed25519SigningKey::from_seed(&[43u8; 32]);
        let tmp = tempfile::tempdir().unwrap();
        let project = tmp.path().join("project");
        create_file(
            &project,
            ".ryeos/config/x.yaml",
            &sign_yaml("a: 2\n", &stranger),
        );

        let loader = VerifiedLoader::new(project, vec![], &trusted_everywhere(&trusted)).unwrap();
        let error = loader
            .load_config_strict_signed::<serde_yaml::Value>("x")
            .unwrap_err();
        let fingerprint = lillux::signature::compute_fingerprint(&stranger.verifying_key());
        match &error {
            ConfigLoadError::UntrustedSigner {
                signer_fingerprint, ..
            } => assert_eq!(signer_fingerprint, &fingerprint),
            other => panic!("expected UntrustedSigner, got {other:?}"),
        }
        assert!(error.to_string().contains(&fingerprint));
        assert!(error.to_string().contains("Cure:"));
    }

    #[test]
    fn signed_config_proof_detects_new_project_shadow() {
        let signing_key = Ed25519SigningKey::from_seed(&[42u8; 32]);
        let tmp = tempfile::tempdir().unwrap();
        let project = tmp.path().join("project");
        let bundle = tmp.path().join("bundle");
        let bundle_body = "name: bundle\n";
        create_file(
            &bundle,
            ".ryeos/config/test.yaml",
            &lillux::signature::sign_content(bundle_body, &signing_key, "#", None),
        );
        let loader = VerifiedLoader::new(
            project.clone(),
            vec![bundle],
            &trusted_everywhere(&signing_key),
        )
        .unwrap();
        let first = loader
            .load_config_strict_signed_with_proof::<serde_yaml::Value>("test")
            .unwrap()
            .unwrap();
        assert_eq!(first.value["name"], "bundle");
        assert!(first.dependency_proof.revalidate_current());
        create_file(
            &project,
            ".ryeos/config/test.yaml",
            &lillux::signature::sign_content("name: project\n", &signing_key, "#", None),
        );
        assert!(!first.dependency_proof.revalidate_current());
        let second = loader
            .load_config_strict_signed_with_proof::<serde_yaml::Value>("test")
            .unwrap()
            .unwrap();
        assert_eq!(second.value["name"], "project");
        assert_ne!(
            first.dependency_proof.identity_digest().unwrap(),
            second.dependency_proof.identity_digest().unwrap()
        );
    }

    #[test]
    fn signed_config_proof_revalidates_project_config_from_admitted_content() {
        let config_bytes = b"# signed fixture\nname: project\n";
        let proof = ConfigDependencyProof {
            config_id: "test".to_string(),
            trusted_signers_digest: "signers".to_string(),
            candidates: vec![ConfigCandidateDependency {
                root_class: ConfigCandidateRootClass::Project,
                root_index: 0,
                logical_path: PathBuf::from(".ryeos/config/test.yaml"),
                path: PathBuf::from("/must/not/be/opened/test.yaml"),
                state: ConfigCandidateState::Present {
                    source_hash: lillux::sha256_hex(config_bytes),
                    content_hash: "content".to_string(),
                    signer_fingerprint: Some("publisher".to_string()),
                },
            }],
        };
        let project_root = PathBuf::from("/not-opened/project");
        let exact =
            TestProjectContent::default().with_file(".ryeos/config/test.yaml", config_bytes);
        assert!(proof.revalidate_under_project_authority(Some(&project_root), None, Some(&exact)));

        let removed = TestProjectContent::default();
        assert!(!proof.revalidate_under_project_authority(
            Some(&project_root),
            None,
            Some(&removed),
        ));
        assert_eq!(
            proof.revalidate_under_project_authority_status(
                Some(&project_root),
                None,
                Some(&removed),
            ),
            ConfigDependencyProofStatus::ImmutableAuthorityMismatch
        );

        let replaced =
            TestProjectContent::default().with_file(".ryeos/config/test.yaml", b"# changed\n");
        assert!(!proof.revalidate_under_project_authority(
            Some(&project_root),
            None,
            Some(&replaced),
        ));
    }

    #[test]
    fn signed_config_proof_matches_only_its_signer_digest() {
        let proof = ConfigDependencyProof {
            config_id: "test".to_string(),
            trusted_signers_digest: "signers".to_string(),
            candidates: Vec::new(),
        };
        assert!(proof.trusted_signers_match("signers"));
        assert!(!proof.trusted_signers_match("other"));
    }

    #[test]
    fn signed_config_proof_classifies_node_change_as_mutable() {
        let tmp = tempfile::tempdir().unwrap();
        let node_root = tmp.path().join("node");
        create_file(&node_root, "test.yaml", "name: original\n");
        let original = b"name: original\n";
        let proof = ConfigDependencyProof {
            config_id: "test".to_string(),
            trusted_signers_digest: "signers".to_string(),
            candidates: vec![ConfigCandidateDependency {
                root_class: ConfigCandidateRootClass::Node,
                root_index: 0,
                logical_path: PathBuf::from("test.yaml"),
                path: node_root.join("test.yaml"),
                state: ConfigCandidateState::Present {
                    source_hash: lillux::sha256_hex(original),
                    content_hash: "content".to_string(),
                    signer_fingerprint: Some("publisher".to_string()),
                },
            }],
        };
        assert_eq!(
            proof.revalidate_under_project_authority_status(None, Some(&node_root), None),
            ConfigDependencyProofStatus::Current
        );
        create_file(&node_root, "test.yaml", "name: changed\n");
        assert_eq!(
            proof.revalidate_under_project_authority_status(None, Some(&node_root), None),
            ConfigDependencyProofStatus::MutableAuthorityChanged
        );
    }

    #[test]
    fn project_scoped_signer_cannot_admit_bundle_or_node_config() {
        let project_key = Ed25519SigningKey::from_seed(&[51u8; 32]);
        let tmp = tempfile::tempdir().unwrap();
        let project = tmp.path().join("project");
        let node_config = tmp.path().join("node-config");
        let bundle = tmp.path().join("bundle");
        create_file(
            &bundle,
            ".ryeos/config/test.yaml",
            &lillux::signature::sign_content("name: bundle\n", &project_key, "#", None),
        );
        let signers = vec![signer_entry(
            &project_key,
            SignerScope {
                spaces: vec![SignerSpace::Project],
                kinds: vec!["*".to_string()],
                projects: Vec::new(),
            },
        )];
        let loader = VerifiedLoader::new_with_node_config(
            project.clone(),
            Some(node_config.clone()),
            vec![bundle],
            &signers,
        )
        .unwrap();
        let error = loader
            .load_config_strict_signed_with_proof::<serde_yaml::Value>("test")
            .unwrap_err();
        assert!(error.to_string().contains("signer_out_of_scope"));

        create_file(
            &node_config,
            ".ryeos/config/node-only.yaml",
            &lillux::signature::sign_content("name: node\n", &project_key, "#", None),
        );
        let error = loader
            .load_config_strict_signed_with_proof::<serde_yaml::Value>("node-only")
            .unwrap_err();
        assert!(error.to_string().contains("signer_out_of_scope"));

        create_file(
            &project,
            ".ryeos/config/project-only.yaml",
            &lillux::signature::sign_content("name: project\n", &project_key, "#", None),
        );
        let project_config = loader
            .load_config_strict_signed_with_proof::<serde_yaml::Value>("project-only")
            .unwrap()
            .unwrap();
        assert_eq!(project_config.value["name"], "project");
    }

    #[test]
    fn project_scope_matches_the_stated_identity_never_the_checkout() {
        let key = Ed25519SigningKey::from_seed(&[53u8; 32]);
        let tmp = tempfile::tempdir().unwrap();
        let checkout = tmp.path().join("checkout");
        create_file(
            &checkout,
            ".ryeos/config/scoped.yaml",
            &lillux::signature::sign_content("name: scoped\n", &key, "#", None),
        );
        let owner = format!("pid:v1:{}", "c".repeat(64));
        let signers = vec![signer_entry(
            &key,
            SignerScope {
                spaces: vec![SignerSpace::Project],
                kinds: vec!["*".to_string()],
                projects: vec![format!("{owner}/demo").parse().unwrap()],
            },
        )];

        // Without a stated identity the checkout is never judged as one.
        let by_checkout = VerifiedLoader::new(checkout.clone(), vec![], &signers).unwrap();
        assert!(
            by_checkout
                .load_config_strict_signed_with_proof::<serde_yaml::Value>("scoped")
                .is_err()
        );

        // Stating the scoped identity admits the signer.
        let by_identity = VerifiedLoader::new(checkout.clone(), vec![], &signers)
            .unwrap()
            .with_logical_project(ryeos_engine::contracts::LogicalProject::Stated(
                format!("{owner}/demo").parse().unwrap(),
            ));
        let loaded = by_identity
            .load_config_strict_signed_with_proof::<serde_yaml::Value>("scoped")
            .unwrap()
            .unwrap();
        assert_eq!(loaded.value["name"], "scoped");

        // Another owner's project of the same name admits nothing.
        let other = VerifiedLoader::new(checkout, vec![], &signers)
            .unwrap()
            .with_logical_project(ryeos_engine::contracts::LogicalProject::Stated(
                format!("pid:v1:{}/demo", "d".repeat(64)).parse().unwrap(),
            ));
        assert!(
            other
                .load_config_strict_signed_with_proof::<serde_yaml::Value>("scoped")
                .is_err()
        );
    }

    #[test]
    fn signer_entry_fingerprint_must_match_its_key() {
        let signing_key = Ed25519SigningKey::from_seed(&[52u8; 32]);
        let mut entry = signer_entry(&signing_key, SignerScope::everywhere());
        entry.fingerprint = "f".repeat(64);

        let error = VerifiedLoader::new(PathBuf::from("/project"), vec![], &[entry])
            .err()
            .expect("a mismatched fingerprint must be refused");
        assert!(format!("{error:#}").contains("fingerprint"));
    }

    #[test]
    fn runtime_trust_comes_from_envelope_signers() {
        let signing_key = Ed25519SigningKey::from_seed(&[99u8; 32]);
        let tmp = tempfile::tempdir().unwrap();
        let project = tmp.path().join("project");
        let system = tmp.path().join("system");
        let config_id = "ryeos-runtime/model-providers/test";
        create_file(
            &system,
            &format!(".ryeos/config/{config_id}.yaml"),
            &lillux::signature::sign_content(
                "base_url: https://example.com/v1\n",
                &signing_key,
                "#",
                None,
            ),
        );

        let nobody =
            VerifiedLoader::new(project.clone(), vec![system.clone()], &no_signers()).unwrap();
        assert!(nobody.trust_store().is_empty());
        assert!(
            nobody
                .load_config_strict_signed::<serde_yaml::Value>(config_id)
                .is_err()
        );

        let signers = trusted_everywhere(&signing_key);
        let trusting = VerifiedLoader::new(project, vec![system], &signers).unwrap();
        assert_eq!(
            trusting.trusted_signers_digest(),
            trusted_signers_digest(&signers)
        );
        assert_eq!(trusting.trust_store().len(), 1);
        let value = trusting
            .load_config_strict_signed::<serde_yaml::Value>(config_id)
            .unwrap()
            .unwrap();
        assert_eq!(value["base_url"].as_str(), Some("https://example.com/v1"));
    }

    #[test]
    fn runtime_never_reads_trust_directories() {
        let signing_key = Ed25519SigningKey::from_seed(&[98u8; 32]);
        let tmp = tempfile::tempdir().unwrap();
        let project = tmp.path().join("project");
        let fingerprint = lillux::signature::compute_fingerprint(&signing_key.verifying_key());
        let planted = format!(
            "fingerprint = \"{fingerprint}\"\npem = \"ed25519:{}\"\nowner = \"planted\"\n",
            base64::engine::general_purpose::STANDARD
                .encode(signing_key.verifying_key().to_bytes())
        );
        create_file(&project, ".ryeos/config/keys/trusted/x.toml", &planted);
        create_file(
            &project,
            ".ryeos/config/test.yaml",
            &lillux::signature::sign_content("name: project\n", &signing_key, "#", None),
        );

        let loader = VerifiedLoader::new(project, vec![], &no_signers()).unwrap();
        assert!(loader.trust_store().is_empty());
        assert_eq!(
            loader.trusted_signers_digest(),
            trusted_signers_digest(&no_signers())
        );
        let error = loader
            .load_config_strict_signed::<serde_yaml::Value>("test")
            .unwrap_err();
        assert!(matches!(error, ConfigLoadError::UntrustedSigner { .. }));
    }

    #[test]
    fn load_verified_strips_signature_and_hashes() {
        let sk = Ed25519SigningKey::from_seed(&[42u8; 32]);
        let tmp = tempfile::tempdir().unwrap();

        let body = "# Hello\n\nBody text.\n";
        let signed = sign_md(body, &sk);
        let path = tmp.path().join("test.md");
        fs::write(&path, &signed).unwrap();

        let loader =
            VerifiedLoader::new(tmp.path().to_path_buf(), vec![], &trusted_everywhere(&sk))
                .unwrap();
        let verified = loader.load_verified("directive", &path).unwrap();

        assert!(!verified.content.contains("ryeos:signed:"));
        assert!(verified.content.contains("# Hello"));
        assert_eq!(verified.hash.len(), 64);
    }

    #[test]
    fn load_verified_rejects_unsigned_file() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("plain.md");
        let content = "# Plain Directive\n\nSome content here.\n";
        fs::write(&path, content).unwrap();

        let loader = VerifiedLoader::new(tmp.path().to_path_buf(), vec![], &no_signers()).unwrap();
        let error = loader.load_verified("directive", &path).unwrap_err();

        assert!(matches!(
            error.downcast_ref::<ConfigLoadError>(),
            Some(ConfigLoadError::Unsigned { .. })
        ));
    }

    #[test]
    fn load_verified_rejects_tampered_content() {
        let sk = Ed25519SigningKey::from_seed(&[42u8; 32]);
        let tmp = tempfile::tempdir().unwrap();

        let body = "# Original\n";
        let signed = sign_md(body, &sk);
        let tampered = signed.replace("# Original", "# Tampered");
        let path = tmp.path().join("tampered.md");
        fs::write(&path, &tampered).unwrap();

        let loader =
            VerifiedLoader::new(tmp.path().to_path_buf(), vec![], &trusted_everywhere(&sk))
                .unwrap();
        let result = loader.load_verified("directive", &path);

        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("content hash mismatch")
        );
    }

    #[test]
    fn load_verified_rejects_bad_signature() {
        let sk = Ed25519SigningKey::from_seed(&[42u8; 32]);
        let other_sk = Ed25519SigningKey::from_seed(&[99u8; 32]);
        let tmp = tempfile::tempdir().unwrap();

        let body = "# Test\n";
        let signed = sign_md(body, &sk);
        let sk_fp = lillux::signature::compute_fingerprint(&sk.verifying_key());
        let other_fp = lillux::signature::compute_fingerprint(&other_sk.verifying_key());
        let forged = signed.replace(&sk_fp, &other_fp);
        let path = tmp.path().join("bad_sig.md");
        fs::write(&path, &forged).unwrap();

        let loader = VerifiedLoader::new(
            tmp.path().to_path_buf(),
            vec![],
            &trusted_everywhere(&other_sk),
        )
        .unwrap();
        let result = loader.load_verified("directive", &path);

        assert!(result.is_err());
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("signature verification failed")
        );
    }

    #[test]
    fn load_verified_rejects_unknown_signer() {
        let sk = Ed25519SigningKey::from_seed(&[42u8; 32]);
        let tmp = tempfile::tempdir().unwrap();
        let body = "# Test\n";
        let signed = sign_md(body, &sk);
        let path = tmp.path().join("unknown_signer.md");
        fs::write(&path, &signed).unwrap();

        let loader = VerifiedLoader::new(tmp.path().to_path_buf(), vec![], &no_signers()).unwrap();
        let error = loader.load_verified("directive", &path).unwrap_err();

        assert!(matches!(
            error.downcast_ref::<ConfigLoadError>(),
            Some(ConfigLoadError::UntrustedSigner { .. })
        ));
    }

    #[test]
    fn load_verified_hash_is_deterministic() {
        let sk = Ed25519SigningKey::from_seed(&[42u8; 32]);
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("det.md");
        fs::write(&path, sign_md("deterministic content", &sk)).unwrap();

        let loader =
            VerifiedLoader::new(tmp.path().to_path_buf(), vec![], &trusted_everywhere(&sk))
                .unwrap();
        let v1 = loader.load_verified("directive", &path).unwrap();
        let v2 = loader.load_verified("directive", &path).unwrap();

        assert_eq!(v1.hash, v2.hash);
    }

    #[test]
    fn scan_kind_finds_across_roots() {
        let tmp = tempfile::tempdir().unwrap();
        let project = tmp.path().join("project");
        let bundle = tmp.path().join("bundle");

        create_file(&bundle, ".ryeos/tools/bundle_tool.md", "# Bundle Tool\n");
        create_file(&bundle, ".ryeos/tools/shared.md", "# Bundle Shared\n");
        create_file(&project, ".ryeos/tools/proj_tool.md", "# Project Tool\n");
        create_file(&project, ".ryeos/tools/shared.md", "# Project Shared\n");

        let project_clone = project.clone();
        let loader = VerifiedLoader::new(project, vec![bundle], &no_signers()).unwrap();
        let items = loader.scan_kind("tool").unwrap();
        let names: Vec<&str> = items.iter().map(|i| i.name.as_str()).collect();

        assert!(names.contains(&"bundle_tool"));
        assert!(names.contains(&"proj_tool"));
        assert!(names.contains(&"shared"));

        // Project is scanned first, so a name present in both roots is
        // attributed to the project root (first-found-wins for enumeration).
        let shared = items.iter().find(|i| i.name == "shared").unwrap();
        assert_eq!(shared.root, project_clone);
    }

    #[test]
    fn scan_kind_empty_when_no_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        let project = tmp.path().join("project");

        let loader = VerifiedLoader::new(project, vec![], &no_signers()).unwrap();
        let items = loader.scan_kind("directive").unwrap();

        assert!(items.is_empty());
    }

    // ── Strict mode tests ──────────────────────────────────────────────

    /// Signing key used by the strict-mode tests.
    fn strict_test_key() -> Ed25519SigningKey {
        Ed25519SigningKey::from_seed(&[99u8; 32])
    }

    /// Helper: sign YAML with the strict-mode test key.
    fn sign_with_test_key(yaml_body: &str) -> String {
        lillux::signature::sign_content_at(
            yaml_body,
            &strict_test_key(),
            "#",
            None,
            "2026-01-01T00:00:00Z",
        )
    }

    #[test]
    fn strict_load_rejects_unsigned_config() {
        let tmp = tempfile::tempdir().unwrap();
        let system = tmp.path().join("system");
        let cfg_subpath = ".ryeos/config/ryeos-runtime/model-providers/test.yaml";
        std::fs::create_dir_all(system.join(cfg_subpath).parent().unwrap()).unwrap();
        // NO signature header.
        std::fs::write(
            system.join(cfg_subpath),
            "base_url: https://example.com/v1\n",
        )
        .unwrap();

        let loader =
            VerifiedLoader::new(tmp.path().join("project"), vec![system], &no_signers()).unwrap();
        let res = loader
            .load_config_strict_signed::<serde_yaml::Value>("ryeos-runtime/model-providers/test");
        assert!(res.is_err(), "strict mode must reject unsigned config");
        let msg = format!("{:#}", res.unwrap_err());
        assert!(
            msg.contains("is unsigned"),
            "error must explain unsigned rejection: {msg}"
        );
    }

    #[test]
    fn strict_load_rejects_unknown_signer() {
        let tmp = tempfile::tempdir().unwrap();
        let system = tmp.path().join("system");
        let cfg_subpath = ".ryeos/config/ryeos-runtime/model-providers/test.yaml";
        std::fs::create_dir_all(system.join(cfg_subpath).parent().unwrap()).unwrap();

        // Sign with a throwaway key that is NOT in the trust store.
        let yaml_body = "base_url: https://example.com/v1\n";
        let sk = ed25519_dalek::SigningKey::from_bytes(&[77u8; 32]);
        let signed =
            lillux::signature::sign_content_at(yaml_body, &sk, "#", None, "2026-01-01T00:00:00Z");
        std::fs::write(system.join(cfg_subpath), signed).unwrap();

        let loader =
            VerifiedLoader::new(tmp.path().join("project"), vec![system], &no_signers()).unwrap();
        let res = loader
            .load_config_strict_signed::<serde_yaml::Value>("ryeos-runtime/model-providers/test");
        assert!(res.is_err(), "strict mode must reject unknown signer");
        let msg = format!("{:#}", res.unwrap_err());
        assert!(
            msg.contains("not trusted"),
            "error must explain unknown-signer rejection: {msg}"
        );
    }

    /// A daemon store with a retired publisher that held `held_body`'s
    /// signed config, a retired authoring-role key, and the project launch
    /// list it sends a runtime.
    fn retired_launch(
        held_body: &str,
        retired_publisher: &Ed25519SigningKey,
        retired_author: &Ed25519SigningKey,
    ) -> Vec<TrustedSignerEntry> {
        use ryeos_engine::contracts::SignatureEnvelope;
        use ryeos_engine::trust::{
            RetiredHoldings, SignerRecord, SignerRole, SignerStatus, TrustStore,
            held_content_digests,
        };
        let node = Ed25519SigningKey::from_seed(&[1u8; 32]);
        let record = |key: &Ed25519SigningKey, role: SignerRole, label: &str| {
            let mut record = SignerRecord::new(
                &key.verifying_key(),
                label,
                role,
                SignerScope::everywhere(),
                SignerStatus::Retired,
            );
            record.event = "e".repeat(64);
            record
        };
        let envelope = SignatureEnvelope {
            prefix: "#".to_string(),
            suffix: None,
            after_shebang: false,
        };
        let held = sign_yaml(held_body, retired_publisher);
        let publisher_fp =
            lillux::signature::compute_fingerprint(&retired_publisher.verifying_key());
        let trust = TrustStore::from_registry(
            node.verifying_key(),
            vec![
                record(
                    retired_publisher,
                    SignerRole::Publisher,
                    "retired publisher",
                ),
                record(retired_author, SignerRole::ProjectAuthor, "retired author"),
            ],
        )
        .unwrap()
        .with_retired_holdings(RetiredHoldings::new(
            &publisher_fp,
            held_content_digests(&held, &envelope),
        ));
        trust.launch_signer_entries(&trust, &ryeos_engine::trust::NO_PROJECT)
    }

    #[test]
    fn a_launched_runtime_judges_retired_signers_as_the_daemon_does() {
        let tmp = tempfile::tempdir().unwrap();
        let publisher = Ed25519SigningKey::from_seed(&[5u8; 32]);
        let author = Ed25519SigningKey::from_seed(&[6u8; 32]);
        let held_body = "base_url: https://example.com/v1\n";
        let entries = retired_launch(held_body, &publisher, &author);

        let bundle = tmp.path().join("bundle");
        create_file(
            &bundle,
            ".ryeos/config/ryeos-runtime/held.yaml",
            &sign_yaml(held_body, &publisher),
        );
        create_file(
            &bundle,
            ".ryeos/config/ryeos-runtime/unheld.yaml",
            &sign_yaml("base_url: https://example.com/v2\n", &publisher),
        );
        create_file(
            &bundle,
            ".ryeos/config/ryeos-runtime/authored.yaml",
            &sign_yaml("base_url: https://example.com/v3\n", &author),
        );
        let loader =
            VerifiedLoader::new(tmp.path().join("project"), vec![bundle], &entries).unwrap();

        assert!(
            loader
                .load_config_strict_signed::<serde_yaml::Value>("ryeos-runtime/held")
                .unwrap()
                .is_some(),
            "content the retired publisher held still loads"
        );
        let refused = loader
            .load_config_strict_signed::<serde_yaml::Value>("ryeos-runtime/unheld")
            .expect_err("content the retired publisher did not hold is refused");
        let msg = format!("{refused:#}");
        assert!(
            msg.contains("trust_signer_retired_unheld")
                || msg.contains(&lillux::signature::compute_fingerprint(
                    &publisher.verifying_key()
                )),
            "{msg}"
        );
        assert!(
            loader
                .load_config_strict_signed::<serde_yaml::Value>("ryeos-runtime/authored")
                .unwrap()
                .is_some(),
            "a retired key whose retirement binds no holdings still loads what it signed"
        );
    }

    #[test]
    fn a_signer_list_whose_holdings_were_changed_after_sealing_is_refused() {
        let publisher = Ed25519SigningKey::from_seed(&[5u8; 32]);
        let author = Ed25519SigningKey::from_seed(&[6u8; 32]);
        let entries = retired_launch("base_url: https://example.com/v1\n", &publisher, &author);
        let mut roots = ryeos_engine::launch_envelope_types::EnvelopeRoots::new(
            PathBuf::from("/p"),
            vec![],
            entries,
        );
        roots.validate_trusted_signers().unwrap();
        let tampered = roots
            .trusted_signers
            .iter_mut()
            .filter_map(|entry| entry.retired.as_mut())
            .find(|retired| retired.binds_holdings)
            .expect("a binding retired entry");
        tampered.holdings.insert("f".repeat(64));
        let err = roots.validate_trusted_signers().unwrap_err();
        assert!(err.contains("sealed digest"), "{err}");
    }

    #[test]
    fn strict_load_accepts_envelope_trusted_signed_config() {
        let tmp = tempfile::tempdir().unwrap();
        let system = tmp.path().join("system");
        let cfg_subpath = ".ryeos/config/ryeos-runtime/model-providers/test.yaml";
        std::fs::create_dir_all(system.join(cfg_subpath).parent().unwrap()).unwrap();

        let yaml_body = "base_url: https://example.com/v1\n";
        let signed = sign_with_test_key(yaml_body);
        std::fs::write(system.join(cfg_subpath), signed).unwrap();

        let loader = VerifiedLoader::new(
            tmp.path().join("project"),
            vec![system],
            &trusted_everywhere(&strict_test_key()),
        )
        .unwrap();
        let res = loader
            .load_config_strict_signed::<serde_yaml::Value>("ryeos-runtime/model-providers/test");
        assert!(
            res.is_ok(),
            "strict mode must accept config signed by an envelope-trusted key"
        );
        let val = res.unwrap().expect("should have a value");
        assert_eq!(val["base_url"].as_str(), Some("https://example.com/v1"));
    }

    #[test]
    fn strict_load_rejects_bundle_planted_key_document() {
        // A key document planted inside the bundle vouches for nothing.
        // Strict verification must treat the signer as unknown.
        let tmp = tempfile::tempdir().unwrap();
        let system = tmp.path().join("system");
        let cfg_subpath = ".ryeos/config/ryeos-runtime/model-providers/test.yaml";
        std::fs::create_dir_all(system.join(cfg_subpath).parent().unwrap()).unwrap();

        let yaml_body = "base_url: https://example.com/v1\n";
        let signed = sign_with_test_key(yaml_body);
        std::fs::write(system.join(cfg_subpath), signed).unwrap();
        create_file(
            &system,
            ".ryeos/config/keys/trusted/test.toml",
            "owner = \"planted\"\n",
        );

        let loader =
            VerifiedLoader::new(tmp.path().join("project"), vec![system], &no_signers()).unwrap();
        let res = loader
            .load_config_strict_signed::<serde_yaml::Value>("ryeos-runtime/model-providers/test");
        assert!(
            res.is_err(),
            "bundle-pinned signer must be rejected as unknown"
        );
        let msg = format!("{:#}", res.unwrap_err());
        assert!(
            msg.contains("not trusted"),
            "error must explain unknown-signer rejection: {msg}"
        );
    }

    /// A node with an operator and an authoring key, an authoring-signed
    /// project config, and the means to endorse and revoke it.
    struct Endorsed {
        _tmp: tempfile::TempDir,
        /// A checkout of it, the runtime's process path.
        checkout: PathBuf,
        node: Ed25519SigningKey,
        operator: Ed25519SigningKey,
        trust: ryeos_engine::trust::TrustStore,
        app_root: PathBuf,
        digest: String,
    }

    const CONFIG_ID: &str = "ryeos-runtime/authored";

    impl Endorsed {
        fn new() -> Self {
            use ryeos_engine::trust::{
                SignerRecord, SignerRole, SignerScope as Scope, SignerStatus,
            };
            let tmp = tempfile::tempdir().unwrap();
            let checkout = tmp.path().join("checkout");
            let node = Ed25519SigningKey::from_seed(&[1u8; 32]);
            let operator = Ed25519SigningKey::from_seed(&[2u8; 32]);
            let authoring = Ed25519SigningKey::from_seed(&[3u8; 32]);
            let trust = ryeos_engine::trust::TrustStore::from_registry(
                node.verifying_key(),
                vec![
                    SignerRecord::new(
                        &operator.verifying_key(),
                        "operator",
                        SignerRole::Operator,
                        Scope::operator_default(),
                        SignerStatus::Active,
                    ),
                    SignerRecord::new(
                        &authoring.verifying_key(),
                        "authoring",
                        SignerRole::Authoring,
                        Scope::authoring_default(),
                        SignerStatus::Active,
                    ),
                ],
            )
            .unwrap()
            .with_succession_chain(&[]);
            let content =
                lillux::signature::sign_content("name: authored\n", &authoring, "#", None);
            create_file(
                &checkout,
                &format!(".ryeos/config/{CONFIG_ID}.yaml"),
                &content,
            );
            let envelope = ryeos_engine::contracts::SignatureEnvelope {
                prefix: "#".to_string(),
                suffix: None,
                after_shebang: false,
            };
            let digest = ryeos_engine::item_resolution::parse_signature_header(&content, &envelope)
                .unwrap()
                .content_hash;
            let app_root = tmp.path().join("node");
            Self {
                _tmp: tmp,
                checkout,
                node,
                operator,
                trust,
                app_root,
                digest,
            }
        }

        /// The operator's project named `demo`: an endorser endorses only
        /// projects it owns.
        fn project(&self) -> ryeos_state::project_identity::ProjectIdentity {
            self.named_project("demo")
        }

        fn named_project(&self, name: &str) -> ryeos_state::project_identity::ProjectIdentity {
            let owner = ryeos_engine::trust::SuccessionGraph::default()
                .ownership_of(&lillux::signature::compute_fingerprint(
                    &self.operator.verifying_key(),
                ))
                .unwrap()
                .principal;
            ryeos_state::project_identity::ProjectIdentity::new(
                owner,
                ryeos_state::project_identity::ProjectName::new(name).unwrap(),
            )
        }

        fn stated_project(&self) -> ryeos_engine::contracts::LogicalProject {
            ryeos_engine::contracts::LogicalProject::Stated(self.project())
        }

        fn endorse(
            &self,
            project: &ryeos_state::project_identity::ProjectIdentity,
            items: bool,
        ) -> String {
            use ryeos_engine::trust::{
                EndorsedItem, EndorsementBody, EndorsementLedger, SignedEndorsement,
                record_endorsement,
            };
            let node_vk = self.node.verifying_key();
            let head = EndorsementLedger::load(&self.app_root, &node_vk)
                .unwrap()
                .head(&node_vk);
            let endorser = format!(
                "fp:{}",
                lillux::signature::compute_fingerprint(&self.operator.verifying_key())
            );
            let at = lillux::time::iso8601_now();
            static NEXT_NONCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
            let nonce = format!(
                "{:032x}",
                NEXT_NONCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            );
            let body = if items {
                EndorsementBody::for_items(
                    project,
                    &endorser,
                    vec![EndorsedItem {
                        item_ref: format!("config:{CONFIG_ID}"),
                        kind: "config".to_string(),
                        digest: self.digest.clone(),
                    }],
                    &at,
                    &nonce,
                    &head,
                )
            } else {
                EndorsementBody::standing(
                    project,
                    &endorser,
                    vec!["config".to_string()],
                    Some(lillux::time::iso8601_from_unix_secs(
                        lillux::time::unix_secs_now() + 3600,
                    )),
                    &at,
                    &nonce,
                    &head,
                )
            };
            let recorded = record_endorsement(
                &self.app_root,
                &self.node,
                // The test judges the loader, not the kind registry: allow the
                // kind the standing endorsement names.
                &self
                    .trust
                    .clone()
                    .with_standing_kinds(["config".to_string()]),
                SignedEndorsement::sign(body, &self.operator).unwrap(),
                lillux::time::unix_secs_now(),
            )
            .unwrap();
            recorded.digest
        }

        fn revoke(&self, digest: &str) {
            ryeos_engine::trust::revoke_endorsement(
                &self.app_root,
                &self.node,
                &self.trust,
                digest,
                &lillux::signature::compute_fingerprint(&self.operator.verifying_key()),
                "withdrawn",
                lillux::time::unix_secs_now(),
            )
            .unwrap();
        }

        /// The signer list a launch of `logical_project` would carry right
        /// now: the node's entries with the request's frozen endorsements
        /// attached to the authoring signers.
        fn entries(
            &self,
            logical_project: &ryeos_engine::contracts::LogicalProject,
        ) -> Vec<TrustedSignerEntry> {
            let ledger = ryeos_engine::trust::EndorsementLedger::load(
                &self.app_root,
                &self.node.verifying_key(),
            )
            .unwrap();
            let index = ryeos_engine::trust::EndorsementIndex::build(&ledger, &self.trust).unwrap();
            let frozen = self.trust.clone().with_endorsement_index(index);
            self.trust.launch_signer_entries(&frozen, logical_project)
        }

        fn snapshot(
            &self,
            entries: &[TrustedSignerEntry],
        ) -> Option<ryeos_engine::trust::EndorsementSnapshot> {
            entries.iter().find_map(|entry| entry.endorsements.clone())
        }

        /// The loader a launch carrying `entries` builds, for a runtime whose
        /// process path is a checkout of the project. It states no project of
        /// its own: it judges endorsements by the launch's snapshot.
        fn runtime(&self, entries: &[TrustedSignerEntry]) -> Result<VerifiedLoader> {
            VerifiedLoader::new(self.checkout.clone(), vec![], entries)
        }

        fn loads(&self, loader: &VerifiedLoader) -> bool {
            loader
                .load_config_strict_signed::<serde_yaml::Value>(CONFIG_ID)
                .is_ok()
        }
    }

    #[test]
    fn an_endorsed_authoring_item_is_trusted_in_the_runtime_and_not_before() {
        let node = Endorsed::new();
        assert!(
            !node.loads(&node.runtime(&node.entries(&node.stated_project())).unwrap()),
            "unendorsed"
        );

        let project = node.project();
        node.endorse(&project, true);
        let entries = node.entries(&node.stated_project());
        let snapshot = node.snapshot(&entries).expect("snapshot");
        assert_eq!(snapshot.project, project);
        // The runtime process path is a checkout of the project, yet the
        // launch's own project identity decides.
        assert!(node.loads(&node.runtime(&entries).unwrap()));
    }

    #[test]
    fn a_revocation_mid_launch_leaves_that_launch_unchanged_and_the_next_sees_it() {
        let node = Endorsed::new();
        let project = node.project();
        let endorsement = node.endorse(&project, true);
        let frozen = node.entries(&node.stated_project());
        let running = node.runtime(&frozen).unwrap();
        assert!(node.loads(&running));

        node.revoke(&endorsement);
        assert!(
            node.loads(&running),
            "the launch that already froze its endorsements keeps its view"
        );
        let next = node.entries(&node.stated_project());
        assert_eq!(
            node.snapshot(&next),
            None,
            "the next launch freezes nothing"
        );
        assert!(!node.loads(&node.runtime(&next).unwrap()));
    }

    #[test]
    fn a_config_proof_made_under_an_endorsement_no_longer_matches_after_revocation() {
        let node = Endorsed::new();
        let project = node.project();
        let endorsement = node.endorse(&project, true);
        let entries = node.entries(&node.stated_project());
        let loader = node.runtime(&entries).unwrap();
        let snapshot = loader
            .load_config_strict_signed_with_proof::<serde_yaml::Value>(CONFIG_ID)
            .unwrap()
            .expect("the endorsed config loads");
        let proof = snapshot.dependency_proof;
        assert!(proof.trusted_signers_match(&trusted_signers_digest(&entries)));
        assert_ne!(
            trusted_signers_digest(&entries),
            trusted_signers_digest(&node.trust.signer_entries()),
            "the endorsements are part of the trust the proof records"
        );

        node.revoke(&endorsement);
        let after = node.entries(&node.stated_project());
        assert!(
            !proof.trusted_signers_match(&trusted_signers_digest(&after)),
            "the proof is frozen to the trust it was made under"
        );
        assert_ne!(
            proof.identity_digest().unwrap(),
            node.runtime(&after)
                .unwrap()
                .load_config_strict_signed_with_proof::<serde_yaml::Value>(CONFIG_ID)
                .map(|snapshot| snapshot.map(|s| s.dependency_proof.identity_digest().unwrap()))
                .ok()
                .flatten()
                .unwrap_or_default()
        );
    }

    #[test]
    fn a_standing_endorsement_covers_the_kind_and_changed_bytes_are_refused_per_change() {
        let node = Endorsed::new();
        let project = node.project();
        node.endorse(&project, false);
        let entries = node.entries(&node.stated_project());
        assert!(node.loads(&node.runtime(&entries).unwrap()));

        let other = Endorsed::new();
        let project = other.project();
        other.endorse(&project, true);
        let entries = other.entries(&other.stated_project());
        create_file(
            &other.checkout,
            &format!(".ryeos/config/{CONFIG_ID}.yaml"),
            &lillux::signature::sign_content(
                "name: changed\n",
                &Ed25519SigningKey::from_seed(&[3u8; 32]),
                "#",
                None,
            ),
        );
        assert!(!other.loads(&other.runtime(&entries).unwrap()));
    }

    #[test]
    fn a_launch_freezes_endorsements_only_for_its_stated_identity() {
        let node = Endorsed::new();
        let project = node.project();
        node.endorse(&project, true);
        let entries = node.entries(&node.stated_project());
        let snapshot = node.snapshot(&entries).expect("snapshot");
        assert_eq!(snapshot.project, project);
        assert!(node.loads(&node.runtime(&entries).unwrap()));
        // Another name under the same owner freezes nothing.
        let other = ryeos_engine::contracts::LogicalProject::Stated(node.named_project("other"));
        assert_eq!(node.snapshot(&node.entries(&other)), None);
        // A launch that states no project freezes nothing.
        let unstated = ryeos_engine::contracts::LogicalProject::Absent(
            ryeos_engine::contracts::LogicalProjectAbsence::NotStated,
        );
        assert_eq!(node.snapshot(&node.entries(&unstated)), None);
    }

    #[test]
    fn a_snapshot_for_another_project_or_with_a_forged_signature_is_refused() {
        let node = Endorsed::new();
        let project = node.project();
        node.endorse(&project, true);
        let entries = node.entries(&node.stated_project());

        let mut moved = entries.clone();
        for entry in &mut moved {
            if let Some(snapshot) = &mut entry.endorsements {
                snapshot.project = node.named_project("other");
            }
        }
        assert!(node.runtime(&moved).is_err());

        let mut forged = entries;
        for entry in &mut forged {
            if let Some(snapshot) = &mut entry.endorsements {
                snapshot.endorsements[0].endorsement.signature = "AAAA".to_string();
            }
        }
        assert!(node.runtime(&forged).is_err());
    }
}
