//! Handler registry — loads handler descriptors from base roots,
//! verifies signatures, validates invariants, and provides lookup.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::AI_DIR;
use crate::binary_resolver::resolve_bundle_binary_ref;
use crate::error::EngineError;
use crate::handlers::SUPPORTED_HANDLER_ABI_VERSION;
use crate::handlers::descriptor::{HandlerDescriptor, HandlerServes};
use crate::resolution::TrustClass;
use crate::trust::TrustStore;

/// A handler descriptor that has been loaded, signature-verified, and
/// validated. Binary resolution is **optional** — user-tier handler
/// descriptors referencing binaries not installed on this node are
/// registered as [`VerifiedHandler::Unresolved`] with a warn-level
/// log. Invoking an unresolved handler returns a structured error at
/// runtime rather than failing engine build.
#[derive(Debug, Clone)]
pub enum VerifiedHandler {
    /// Binary resolved successfully — handler is ready to invoke.
    Resolved {
        canonical_ref: String,
        descriptor: HandlerDescriptor,
        trust_class: TrustClass,
        bundle_root: PathBuf,
        descriptor_path: PathBuf,
        descriptor_content_digest: String,
        descriptor_signer_fingerprint: String,
        resolved_binary_path: PathBuf,
        /// Raw SHA-256 of the exact executable bytes authorized by the
        /// bundle's signed executor manifest.
        resolved_binary_hash: String,
        resolved_binary_manifest_hash: String,
        resolved_binary_signer_fingerprint: String,
    },
    /// Binary not found on this node. Registered but not invocable.
    /// This is expected for user-tier handler descriptors pushed from
    /// a remote that doesn't have the corresponding bundle installed.
    Unresolved {
        canonical_ref: String,
        descriptor: HandlerDescriptor,
        trust_class: TrustClass,
        bundle_root: PathBuf,
        descriptor_path: PathBuf,
        descriptor_content_digest: String,
        descriptor_signer_fingerprint: String,
        reason: String,
    },
}

/// Compact exact identity of one signed and executable handler. Paths are
/// deliberately absent: they are installation coordinates, not retained
/// execution evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedExecutionEvidenceProjectorIdentity {
    pub canonical_ref: String,
    pub descriptor_content_digest: String,
    pub descriptor_signer_fingerprint: String,
    pub binary_content_digest: String,
    pub binary_manifest_digest: String,
    pub binary_signer_fingerprint: String,
}

impl VerifiedHandler {
    pub fn canonical_ref(&self) -> &str {
        match self {
            Self::Resolved { canonical_ref, .. } => canonical_ref,
            Self::Unresolved { canonical_ref, .. } => canonical_ref,
        }
    }

    pub fn descriptor(&self) -> &HandlerDescriptor {
        match self {
            Self::Resolved { descriptor, .. } => descriptor,
            Self::Unresolved { descriptor, .. } => descriptor,
        }
    }

    pub fn trust_class(&self) -> TrustClass {
        match self {
            Self::Resolved { trust_class, .. } => *trust_class,
            Self::Unresolved { trust_class, .. } => *trust_class,
        }
    }

    pub fn descriptor_path(&self) -> &Path {
        match self {
            Self::Resolved {
                descriptor_path, ..
            } => descriptor_path,
            Self::Unresolved {
                descriptor_path, ..
            } => descriptor_path,
        }
    }

    pub fn execution_evidence_projector_identity(
        &self,
    ) -> Result<VerifiedExecutionEvidenceProjectorIdentity, HandlerError> {
        match self {
            Self::Resolved {
                canonical_ref,
                descriptor_content_digest,
                descriptor_signer_fingerprint,
                resolved_binary_hash,
                resolved_binary_manifest_hash,
                resolved_binary_signer_fingerprint,
                ..
            } => Ok(VerifiedExecutionEvidenceProjectorIdentity {
                canonical_ref: canonical_ref.clone(),
                descriptor_content_digest: descriptor_content_digest.clone(),
                descriptor_signer_fingerprint: descriptor_signer_fingerprint.clone(),
                binary_content_digest: resolved_binary_hash.clone(),
                binary_manifest_digest: resolved_binary_manifest_hash.clone(),
                binary_signer_fingerprint: resolved_binary_signer_fingerprint.clone(),
            }),
            Self::Unresolved { canonical_ref, .. } => Err(HandlerError::NotExecutable {
                canonical_ref: canonical_ref.clone(),
            }),
        }
    }
}

/// Registry of handler descriptors loaded from base roots (system +
/// optional user). NO project overlay.
#[derive(Debug, Clone)]
pub struct HandlerRegistry {
    /// canonical_ref → entry
    entries: HashMap<String, VerifiedHandler>,
    /// SHA-256 of (sorted canonical refs ++ binary content hashes ++
    /// abi_versions); contributes to engine composite fingerprint.
    fingerprint: String,
    /// Immutable node isolation snapshot and read-only bundle launch roots used
    /// by every handler invocation issued through this registry.
    launch_runtime: Arc<super::subprocess::HandlerLaunchRuntime>,
}

#[derive(Debug, thiserror::Error)]
pub enum HandlerError {
    #[error(
        "the `handler` kind schema is not registered; the handler registry cannot find its directory"
    )]
    KindNotRegistered,
    #[error("handler `{path}`: failed to read: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("handler `{path}`: signature verification failed: {detail}")]
    SignatureInvalid { path: PathBuf, detail: String },
    #[error("handler `{path}`: malformed YAML: {detail}")]
    MalformedYaml { path: PathBuf, detail: String },
    #[error("handler `{path}`: kind discriminator must be `handler`, got `{found}`")]
    WrongKindDiscriminator { path: PathBuf, found: String },
    #[error("handler `{name}` declares abi_version `{found}` but engine supports `{expected}`")]
    AbiVersionMismatch {
        name: String,
        expected: String,
        found: String,
    },
    #[error("handler `{name}`: required_caps must be empty (handlers are pure functions)")]
    HandlersMustHaveNoCaps { name: String },
    #[error("handler `{name}`: only a composer handler may declare a result cache")]
    ResultCacheNotSupported { name: String },
    #[error("handler `{name}`: binary_ref `{found}` does not match `bin/<triple>/<name>` shape")]
    BadBinaryRefShape { name: String, found: String },
    #[error("handler `{name}`: descriptor file stem must match `name` field")]
    NameFilenameMismatch { name: String, file_stem: String },
    #[error("duplicate handler ref `{canonical_ref}` found in:\n  {paths:?}")]
    DuplicateRef {
        canonical_ref: String,
        paths: Vec<PathBuf>,
    },
    #[error("handler `{name}`: binary resolution failed: {detail}")]
    BinaryResolution { name: String, detail: String },
    #[error("handler `{canonical_ref}`: serves `{actual:?}` but caller expected `{expected:?}`")]
    ServesMismatch {
        canonical_ref: String,
        actual: HandlerServes,
        expected: HandlerServes,
    },
    #[error("handler `{canonical_ref}` not registered")]
    NotRegistered { canonical_ref: String },
    #[error("handler `{canonical_ref}` has no verified executable identity")]
    NotExecutable { canonical_ref: String },
}

impl HandlerRegistry {
    /// Load handler descriptors from the given base roots (system
    /// bundles + optional user root). NO project overlay.
    ///
    /// Each root is scanned for `<root>/<AI_DIR>/<handler kind directory>/**/*.yaml`.
    /// Descriptors must be signed; the signature is verified against
    /// the trust store.
    pub fn load_base(
        roots: &[(PathBuf, TrustClass)],
        trust_store: &TrustStore,
        isolation: Arc<crate::isolation::IsolationRuntime>,
        kinds: &crate::kind_registry::KindRegistry,
    ) -> Result<Self, HandlerError> {
        let mut entries: HashMap<String, VerifiedHandler> = HashMap::new();
        let mut fingerprint_parts: Vec<String> = Vec::new();
        let directory = kinds
            .boot_directory("handler")
            .ok_or(HandlerError::KindNotRegistered)?;

        for (root, root_trust) in roots {
            let handlers_dir = root.join(AI_DIR).join(directory);
            if !handlers_dir.is_dir() {
                continue;
            }
            let mut yaml_paths = Vec::new();
            collect_yaml_paths(&handlers_dir, &mut yaml_paths)?;
            yaml_paths.sort();

            for path in &yaml_paths {
                let verified = load_and_verify_handler(path, root, *root_trust, trust_store)?;

                // Check for duplicates across roots.
                let cref = verified.canonical_ref().to_owned();
                if let Some(existing) = entries.get(&cref) {
                    return Err(HandlerError::DuplicateRef {
                        canonical_ref: cref,
                        paths: vec![existing.descriptor_path().to_owned(), path.clone()],
                    });
                }

                let source_identity = match &verified {
                    VerifiedHandler::Resolved {
                        descriptor_content_digest,
                        descriptor_signer_fingerprint,
                        resolved_binary_hash,
                        resolved_binary_manifest_hash,
                        resolved_binary_signer_fingerprint,
                        ..
                    } => format!(
                        "{descriptor_content_digest}|{descriptor_signer_fingerprint}|{resolved_binary_hash}|{resolved_binary_manifest_hash}|{resolved_binary_signer_fingerprint}"
                    ),
                    VerifiedHandler::Unresolved {
                        descriptor,
                        descriptor_content_digest,
                        descriptor_signer_fingerprint,
                        ..
                    } => format!(
                        "{descriptor_content_digest}|{descriptor_signer_fingerprint}|unresolved:{}",
                        descriptor.binary_ref
                    ),
                };
                fingerprint_parts.push(format!(
                    "{}|{}|{}",
                    verified.canonical_ref(),
                    verified.descriptor().abi_version,
                    source_identity,
                ));
                entries.insert(verified.canonical_ref().to_owned(), verified);
            }
        }

        fingerprint_parts.sort();
        let fingerprint = lillux::cas::sha256_hex(fingerprint_parts.join(",").as_bytes());

        Ok(Self {
            entries,
            fingerprint,
            launch_runtime: Arc::new(super::subprocess::HandlerLaunchRuntime::new(
                isolation,
                roots.iter().map(|(root, _)| root.clone()).collect(),
            )),
        })
    }

    /// Load handlers for maintainer-only bundle authoring outside a running
    /// node. The boundary is explicit: there is no node policy to inherit, so
    /// the compiled disabled runtime still supplies output limits but does not
    /// claim OS confinement.
    pub fn load_base_for_authoring(
        roots: &[(PathBuf, TrustClass)],
        trust_store: &TrustStore,
        kinds: &crate::kind_registry::KindRegistry,
    ) -> Result<Self, HandlerError> {
        Self::load_base(
            roots,
            trust_store,
            Arc::new(crate::isolation::IsolationRuntime::disabled_for_authoring()),
            kinds,
        )
    }

    /// Build an empty registry (for testing).
    pub fn empty() -> Self {
        Self {
            entries: HashMap::new(),
            fingerprint: "empty".to_owned(),
            launch_runtime: Arc::new(super::subprocess::HandlerLaunchRuntime::disabled()),
        }
    }

    pub(crate) fn launch_runtime(&self) -> &Arc<super::subprocess::HandlerLaunchRuntime> {
        &self.launch_runtime
    }

    /// Look up a handler by canonical ref.
    pub fn get(&self, canonical_ref: &str) -> Option<&VerifiedHandler> {
        self.entries.get(canonical_ref)
    }

    /// Iterate all registered handlers.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &VerifiedHandler)> {
        self.entries.iter().map(|(k, v)| (k.as_str(), v))
    }

    /// The registry's contribution to the engine composite fingerprint.
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// Look up a handler and verify it serves the expected role.
    pub fn ensure_serves(
        &self,
        canonical_ref: &str,
        expected: HandlerServes,
    ) -> Result<&VerifiedHandler, HandlerError> {
        let handler =
            self.entries
                .get(canonical_ref)
                .ok_or_else(|| HandlerError::NotRegistered {
                    canonical_ref: canonical_ref.to_owned(),
                })?;
        if handler.descriptor().serves != expected {
            return Err(HandlerError::ServesMismatch {
                canonical_ref: canonical_ref.to_owned(),
                actual: handler.descriptor().serves,
                expected,
            });
        }
        Ok(handler)
    }
}

/// Recursively collect `.yaml`/`.yml` file paths.
fn collect_yaml_paths(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), HandlerError> {
    let entries = std::fs::read_dir(dir).map_err(|e| HandlerError::Io {
        path: dir.to_owned(),
        source: e,
    })?;
    for entry in entries {
        let entry = entry.map_err(|e| HandlerError::Io {
            path: dir.to_owned(),
            source: e,
        })?;
        let path = entry.path();
        let ft = entry.file_type().map_err(|e| HandlerError::Io {
            path: path.clone(),
            source: e,
        })?;
        if ft.is_dir() {
            collect_yaml_paths(&path, out)?;
        } else if ft.is_file() {
            let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
            if matches!(ext, "yaml" | "yml") {
                out.push(path);
            }
        }
    }
    Ok(())
}

/// Load a handler descriptor from a YAML file: verify signature,
/// parse, validate invariants, resolve binary.
fn load_and_verify_handler(
    yaml_path: &Path,
    bundle_root: &Path,
    trust_class: TrustClass,
    trust_store: &TrustStore,
) -> Result<VerifiedHandler, HandlerError> {
    let content = std::fs::read_to_string(yaml_path).map_err(|e| HandlerError::Io {
        path: yaml_path.to_owned(),
        source: e,
    })?;

    // Verify signature envelope.
    let sig_header =
        lillux::signature::parse_signature_line(content.lines().next().unwrap_or(""), "#", None)
            .ok_or_else(|| HandlerError::SignatureInvalid {
                path: yaml_path.to_owned(),
                detail: "missing or malformed signature line".to_owned(),
            })?;

    let body = lillux::signature::strip_signature_lines(&content);
    let actual_hash = lillux::signature::content_hash(&body);
    if actual_hash != sig_header.content_hash {
        return Err(HandlerError::SignatureInvalid {
            path: yaml_path.to_owned(),
            detail: format!(
                "content hash mismatch: signed {} but file hashes to {}",
                sig_header.content_hash, actual_hash
            ),
        });
    }

    let signer = trust_store
        .get(&sig_header.signer_fingerprint)
        .ok_or_else(|| HandlerError::SignatureInvalid {
            path: yaml_path.to_owned(),
            detail: format!(
                "untrusted signer fingerprint {}",
                sig_header.signer_fingerprint
            ),
        })?;

    if !lillux::signature::verify_line_signature(
        lillux::signature::envelope::LineDomain::Item,
        &sig_header.timestamp,
        &sig_header.content_hash,
        &sig_header.signer_fingerprint,
        &sig_header.signature_b64,
        &signer.verifying_key,
    ) {
        return Err(HandlerError::SignatureInvalid {
            path: yaml_path.to_owned(),
            detail: "Ed25519 signature verification failed".to_owned(),
        });
    }

    // Parse the descriptor.
    let descriptor: HandlerDescriptor =
        serde_yaml::from_str(&body).map_err(|e| HandlerError::MalformedYaml {
            path: yaml_path.to_owned(),
            detail: format!("YAML parse error: {e}"),
        })?;

    // Validate invariants.
    validate_handler_descriptor(yaml_path, &descriptor)?;

    // Derive canonical ref from category + name.
    let canonical_ref = format!("handler:{}/{}", descriptor.category, descriptor.name);

    // Resolve binary. User-tier handlers may be unresolved only when the binary
    // is genuinely absent on this node; integrity, hash, sidecar, trust, and
    // containment failures always fail engine build instead of degrading to an
    // uninvokable handler.
    let resolved = resolve_bundle_binary_ref(
        &descriptor.binary_ref,
        bundle_root,
        |fp| {
            trust_store
                .get(fp)
                .map(|signer| signer.verifying_key.clone())
        },
        trust_class,
    );

    match resolved {
        Ok(res) => Ok(VerifiedHandler::Resolved {
            canonical_ref,
            descriptor,
            trust_class,
            bundle_root: bundle_root.to_owned(),
            descriptor_path: yaml_path.to_owned(),
            descriptor_content_digest: actual_hash,
            descriptor_signer_fingerprint: sig_header.signer_fingerprint.clone(),
            resolved_binary_path: res.absolute_path,
            resolved_binary_hash: res.content_hash,
            resolved_binary_manifest_hash: res.manifest_hash,
            resolved_binary_signer_fingerprint: res.signer_fingerprint,
        }),
        Err(e)
            if trust_class == TrustClass::TrustedProject && is_unresolved_handler_absence(&e) =>
        {
            let reason = format!("{e}");
            tracing::warn!(
                handler = %canonical_ref,
                reason = %reason,
                "user-tier handler references unresolvable binary; \
                 will hard-error if invoked"
            );
            Ok(VerifiedHandler::Unresolved {
                canonical_ref,
                descriptor,
                trust_class,
                bundle_root: bundle_root.to_owned(),
                descriptor_path: yaml_path.to_owned(),
                descriptor_content_digest: actual_hash,
                descriptor_signer_fingerprint: sig_header.signer_fingerprint.clone(),
                reason,
            })
        }
        Err(e) => Err(HandlerError::BinaryResolution {
            name: descriptor.name,
            detail: e.to_string(),
        }),
    }
}

fn is_unresolved_handler_absence(error: &EngineError) -> bool {
    matches!(
        error,
        EngineError::BinNotFound { .. }
            | EngineError::BinManifestMissing { .. }
            | EngineError::BinNotInManifest { .. }
    )
}

/// Validate all invariants on a handler descriptor.
fn validate_handler_descriptor(path: &Path, desc: &HandlerDescriptor) -> Result<(), HandlerError> {
    // 1. kind == "handler"
    if desc.kind != "handler" {
        return Err(HandlerError::WrongKindDiscriminator {
            path: path.to_owned(),
            found: desc.kind.clone(),
        });
    }

    // 2. abi_version match
    if desc.abi_version != SUPPORTED_HANDLER_ABI_VERSION {
        return Err(HandlerError::AbiVersionMismatch {
            name: desc.name.clone(),
            expected: SUPPORTED_HANDLER_ABI_VERSION.to_owned(),
            found: desc.abi_version.clone(),
        });
    }

    // 3. required_caps empty
    if !desc.required_caps.is_empty() {
        return Err(HandlerError::HandlersMustHaveNoCaps {
            name: desc.name.clone(),
        });
    }

    // A cached response is only ever consulted for compose requests.
    if !desc.cache.is_disabled() && desc.serves != HandlerServes::Composer {
        return Err(HandlerError::ResultCacheNotSupported {
            name: desc.name.clone(),
        });
    }

    // 4. binary_ref matches bin/<triple>/<name> shape
    let triple = env!("RYEOS_ENGINE_HOST_TRIPLE");
    let expected_prefix = format!("bin/{triple}/");
    if !desc.binary_ref.starts_with(&expected_prefix) {
        return Err(HandlerError::BadBinaryRefShape {
            name: desc.name.clone(),
            found: desc.binary_ref.clone(),
        });
    }

    // 5. name matches filename stem
    let file_stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    if desc.name != file_stem {
        return Err(HandlerError::NameFilenameMismatch {
            name: desc.name.clone(),
            file_stem: file_stem.to_owned(),
        });
    }

    // 6. category non-empty
    if desc.category.is_empty() {
        return Err(HandlerError::MalformedYaml {
            path: path.to_owned(),
            detail: "category must be non-empty".to_owned(),
        });
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn descriptor_with_abi(abi_version: &str) -> (PathBuf, HandlerDescriptor) {
        let name = "test-handler";
        (
            PathBuf::from(format!("/bundle/.ryeos/handlers/test/{name}.yaml")),
            HandlerDescriptor {
                kind: "handler".to_owned(),
                name: name.to_owned(),
                category: "test".to_owned(),
                abi_version: abi_version.to_owned(),
                binary_ref: format!("bin/{}/{name}", env!("RYEOS_ENGINE_HOST_TRIPLE")),
                serves: HandlerServes::Parser,
                required_caps: Vec::new(),
                cache: Default::default(),
                description: String::new(),
            },
        )
    }

    #[test]
    fn accepts_handler_with_supported_abi_version() {
        let (path, descriptor) = descriptor_with_abi(SUPPORTED_HANDLER_ABI_VERSION);
        validate_handler_descriptor(&path, &descriptor).unwrap();
    }

    #[test]
    fn refuses_handler_with_unsupported_abi_version() {
        let (path, descriptor) = descriptor_with_abi("v1");
        let error = validate_handler_descriptor(&path, &descriptor).unwrap_err();
        assert!(matches!(
            error,
            HandlerError::AbiVersionMismatch {
                ref expected,
                ref found,
                ..
            } if expected == SUPPORTED_HANDLER_ABI_VERSION && found == "v1"
        ));
    }

    #[test]
    fn only_a_composer_may_declare_a_result_cache() {
        use crate::handlers::descriptor::HandlerResultCachePolicy;

        let (path, mut descriptor) = descriptor_with_abi(SUPPORTED_HANDLER_ABI_VERSION);
        descriptor.cache = HandlerResultCachePolicy::ContentAddressed;
        for serves in [
            HandlerServes::Parser,
            HandlerServes::LaunchPreparer,
            HandlerServes::EffectiveValidator,
            HandlerServes::ExecutionEvidenceProjector,
        ] {
            descriptor.serves = serves;
            assert!(matches!(
                validate_handler_descriptor(&path, &descriptor).unwrap_err(),
                HandlerError::ResultCacheNotSupported { .. }
            ));
        }
        descriptor.serves = HandlerServes::Composer;
        validate_handler_descriptor(&path, &descriptor).unwrap();
    }

    #[test]
    fn result_cache_is_disabled_unless_the_signed_descriptor_declares_it() {
        use crate::handlers::descriptor::HandlerResultCachePolicy;

        let body = format!(
            "category: test\nname: test-handler\nkind: handler\nserves: composer\n\
             binary_ref: bin/{}/test-handler\nabi_version: \"{SUPPORTED_HANDLER_ABI_VERSION}\"\n",
            env!("RYEOS_ENGINE_HOST_TRIPLE")
        );
        let silent: HandlerDescriptor = serde_yaml::from_str(&body).unwrap();
        assert_eq!(silent.cache, HandlerResultCachePolicy::Disabled);

        let declared: HandlerDescriptor =
            serde_yaml::from_str(&format!("{body}cache:\n  mode: content_addressed\n")).unwrap();
        assert_eq!(declared.cache, HandlerResultCachePolicy::ContentAddressed);

        assert!(
            serde_yaml::from_str::<HandlerDescriptor>(&format!("{body}cache:\n  mode: always\n"))
                .is_err()
        );
    }

    #[test]
    fn empty_registry_has_fingerprint() {
        let reg = HandlerRegistry::empty();
        assert_eq!(reg.fingerprint(), "empty");
        assert_eq!(reg.iter().count(), 0);
    }

    #[test]
    fn ensure_serves_returns_not_registered_for_missing() {
        let reg = HandlerRegistry::empty();
        let result = reg.ensure_serves("handler:foo/bar", HandlerServes::Parser);
        assert!(result.is_err());
        match result.unwrap_err() {
            HandlerError::NotRegistered { .. } => {}
            other => panic!("wrong error: {other:?}"),
        }
    }

    #[test]
    fn verified_handler_resolved_accessors() {
        let handler = VerifiedHandler::Resolved {
            canonical_ref: "handler:test/my_handler".to_owned(),
            descriptor: HandlerDescriptor {
                kind: "handler".to_owned(),
                name: "my_handler".to_owned(),
                category: "test".to_owned(),
                abi_version: "0.1.0".to_owned(),
                binary_ref: "bin/x86_64-unknown-linux-gnu/my_handler".to_owned(),
                serves: HandlerServes::Parser,
                required_caps: vec![],
                cache: Default::default(),
                description: String::new(),
            },
            trust_class: TrustClass::TrustedBundle,
            bundle_root: PathBuf::from("/tmp/bundle"),
            descriptor_path: PathBuf::from("/tmp/bundle/.ryeos/handlers/test/my_handler.yaml"),
            descriptor_content_digest: "11".repeat(32),
            descriptor_signer_fingerprint: "22".repeat(32),
            resolved_binary_path: PathBuf::from(
                "/tmp/bundle/.ryeos/bin/x86_64-unknown-linux-gnu/my_handler",
            ),
            resolved_binary_hash: "00".repeat(32),
            resolved_binary_manifest_hash: "33".repeat(32),
            resolved_binary_signer_fingerprint: "44".repeat(32),
        };

        assert_eq!(handler.canonical_ref(), "handler:test/my_handler");
        assert_eq!(handler.descriptor().name, "my_handler");
        assert_eq!(handler.trust_class(), TrustClass::TrustedBundle);
        assert!(handler.descriptor_path().ends_with("my_handler.yaml"));
        assert_eq!(
            handler.execution_evidence_projector_identity().unwrap(),
            VerifiedExecutionEvidenceProjectorIdentity {
                canonical_ref: "handler:test/my_handler".to_owned(),
                descriptor_content_digest: "11".repeat(32),
                descriptor_signer_fingerprint: "22".repeat(32),
                binary_content_digest: "00".repeat(32),
                binary_manifest_digest: "33".repeat(32),
                binary_signer_fingerprint: "44".repeat(32),
            }
        );
    }

    #[test]
    fn verified_handler_unresolved_accessors() {
        let handler = VerifiedHandler::Unresolved {
            canonical_ref: "handler:test/missing".to_owned(),
            descriptor: HandlerDescriptor {
                kind: "handler".to_owned(),
                name: "missing".to_owned(),
                category: "test".to_owned(),
                abi_version: "0.1.0".to_owned(),
                binary_ref: "bin/x86_64-unknown-linux-gnu/missing".to_owned(),
                serves: HandlerServes::Composer,
                required_caps: vec![],
                cache: Default::default(),
                description: String::new(),
            },
            trust_class: TrustClass::TrustedProject,
            bundle_root: PathBuf::from("/tmp/bundle"),
            descriptor_path: PathBuf::from("/tmp/bundle/.ryeos/handlers/test/missing.yaml"),
            descriptor_content_digest: "11".repeat(32),
            descriptor_signer_fingerprint: "22".repeat(32),
            reason: "binary not found".to_owned(),
        };

        assert_eq!(handler.canonical_ref(), "handler:test/missing");
        assert_eq!(handler.descriptor().name, "missing");
        assert_eq!(handler.trust_class(), TrustClass::TrustedProject);
        assert!(handler.descriptor_path().ends_with("missing.yaml"));

        let mut registry = HandlerRegistry::empty();
        registry
            .entries
            .insert(handler.canonical_ref().to_owned(), handler);
        assert!(matches!(
            registry.ensure_serves(
                "handler:test/missing",
                HandlerServes::ExecutionEvidenceProjector
            ),
            Err(HandlerError::ServesMismatch { .. })
        ));
    }
}
