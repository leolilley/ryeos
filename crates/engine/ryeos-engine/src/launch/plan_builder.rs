//! Chain builder — turns a `VerifiedItem` into an `ExecutionPlan`.
//!
//! The builder follows the executor chain: starting from the root item's
//! `executor_id`, it walks through tool items on disk until hitting one
//! with `executor_id: null` (the terminal). Every chain element is a real
//! tool resolved from the filesystem. The terminal tool's `config` block
//! (if it has one) provides the runtime config describing how to spawn
//! the subprocess.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};

use crate::canonical_ref::CanonicalRef;
use crate::contracts::TrustClass as ContractTrustClass;
use crate::contracts::{
    ExecutionHints, ExecutionPlan, PlanCapabilities, PlanContext, PlanNode, PlanNodeId,
    PlanRuntimeIdentity, SignatureEnvelope, VerifiedItem,
};
use crate::error::EngineError;
use crate::item_resolution::ResolutionRoots;
use crate::kind_registry::KindRegistry;
use crate::parsers::ParserDispatcher;
use crate::resolution::TrustClass;
use crate::runtime::{ChainIntermediate, HostEnvBindings, RuntimeHandlerRegistry};
use crate::trust::TrustStore;

/// Maximum executor chain depth before we assume a cycle or misconfiguration.
const MAX_CHAIN_DEPTH: usize = 16;

/// Closed projection of the current signed bundle-manifest schema used when
/// sealing a runtime's source-bundle generation. This deliberately mirrors the
/// publisher's v1 document instead of accepting a lenient `name` projection:
/// generation identity must not be supplied by a replayed or structurally
/// obsolete trusted document.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RuntimeSourceBundleManifest {
    name: String,
    version: String,
    #[serde(default, rename = "description")]
    _description: String,
    provides_kinds: Vec<String>,
    #[serde(default)]
    requires_kinds: Vec<String>,
    #[serde(default)]
    uses_kinds: Vec<String>,
    #[serde(default)]
    requires_bundles: Vec<crate::bundle_requirement::BundleRequirement>,
    #[serde(default)]
    runtime_authority: RuntimeSourceAuthorityDecls,
    #[serde(default, rename = "smoke")]
    _smoke: Vec<RuntimeSourceSmokeDecl>,
    #[serde(default, rename = "shadows")]
    _shadows: Vec<String>,
    #[serde(default)]
    owns_namespaces: Vec<String>,
    #[serde(default, rename = "sync_include")]
    _sync_include: Vec<ryeos_state::project_sync::SyncIncludeDecl>,
    #[serde(default)]
    isolation_backends: Vec<ryeos_isolation_protocol::IsolationBackendDeclaration>,
    #[serde(default)]
    external_providers: Vec<ryeos_external_execution_contract::ExternalProviderDeclaration>,
    #[serde(default)]
    external_lifecycle_adapters:
        Vec<ryeos_external_execution_contract::ExternalLifecycleAdapterDeclaration>,
}

#[derive(Default, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RuntimeSourceAuthorityDecls {
    #[serde(default)]
    bundle_events: Vec<RuntimeSourceBundleEventDecl>,
    #[serde(default)]
    runtime_vault: Vec<RuntimeSourceVaultDecl>,
    #[serde(default)]
    item_authoring: Vec<RuntimeSourceItemAuthorDecl>,
    #[serde(default, rename = "project_snapshots")]
    _project_snapshots: Vec<RuntimeSourceProjectSnapshotOperation>,
    /// Node-owned bundle state home; judged by the launch that opens it.
    #[serde(default, rename = "state_home")]
    _state_home: Option<RuntimeSourceStateHomeDecl>,
    /// Handler-route operator-vault bound; judged by route dispatch, not here.
    #[serde(default, rename = "operator_vault")]
    _operator_vault: bool,
    /// Route-principal authority bound; judged by route dispatch, not here.
    #[serde(default, rename = "route_capabilities")]
    _route_capabilities: Vec<String>,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RuntimeSourceStateHomeDecl {
    #[serde(rename = "namespaces")]
    _namespaces: RuntimeSourceStateHomeNamespaces,
}

#[derive(serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum RuntimeSourceStateHomeNamespaces {
    Fixed {
        #[serde(rename = "names")]
        _names: Vec<String>,
    },
    LaunchParam,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RuntimeSourceBundleEventDecl {
    event_kind: String,
    operations: Vec<RuntimeSourceBundleEventOperation>,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum RuntimeSourceBundleEventOperation {
    Append,
    Scan,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RuntimeSourceVaultDecl {
    namespace: String,
    operations: Vec<RuntimeSourceVaultOperation>,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum RuntimeSourceVaultOperation {
    Put,
    Get,
    Delete,
    List,
}

#[derive(serde::Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum RuntimeSourceProjectSnapshotOperation {
    Status,
    Log,
    Show,
    Create,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RuntimeSourceItemAuthorDecl {
    kind: String,
    namespace: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RuntimeSourceSmokeDecl {
    #[serde(rename = "ref")]
    _item_ref: String,
    #[serde(rename = "ref_bindings")]
    _ref_bindings: std::collections::BTreeMap<String, String>,
    #[serde(default, rename = "name")]
    _name: Option<String>,
    #[serde(default, rename = "inputs")]
    _inputs: serde_json::Value,
    #[serde(default, rename = "timeout_secs")]
    _timeout_secs: Option<u64>,
}

impl RuntimeSourceAuthorityDecls {
    fn validate(&self) -> Result<(), String> {
        for declaration in &self.bundle_events {
            if declaration.event_kind.trim().is_empty() {
                return Err("bundle_events declaration has an empty event_kind".into());
            }
            if declaration.operations.is_empty() {
                return Err(format!(
                    "bundle_events declaration for {:?} has no operations",
                    declaration.event_kind
                ));
            }
            if declaration.event_kind.contains('*') || declaration.event_kind.contains('?') {
                return Err(format!(
                    "bundle_events event_kind contains a wildcard: {:?}",
                    declaration.event_kind
                ));
            }
        }
        for declaration in &self.runtime_vault {
            if declaration.namespace.trim().is_empty() {
                return Err("runtime_vault declaration has an empty namespace".into());
            }
            if declaration.operations.is_empty() {
                return Err(format!(
                    "runtime_vault declaration for {:?} has no operations",
                    declaration.namespace
                ));
            }
            if declaration.namespace.contains('*') || declaration.namespace.contains('?') {
                return Err(format!(
                    "runtime_vault namespace contains a wildcard: {:?}",
                    declaration.namespace
                ));
            }
        }
        for declaration in &self.item_authoring {
            validate_runtime_source_item_author_pattern(&declaration.kind, &declaration.namespace)?;
        }
        Ok(())
    }
}

fn validate_runtime_source_item_author_pattern(kind: &str, namespace: &str) -> Result<(), String> {
    if kind.is_empty()
        || !kind.chars().all(|character| {
            character.is_ascii_lowercase()
                || character.is_ascii_digit()
                || matches!(character, '_' | '-')
        })
    {
        return Err(format!("item_authoring kind is not canonical: {kind:?}"));
    }
    if namespace.trim() != namespace
        || namespace.is_empty()
        || namespace.starts_with('/')
        || namespace.ends_with('/')
        || namespace.contains('\\')
    {
        return Err(format!(
            "item_authoring namespace is not a relative bare-id pattern: {namespace:?}"
        ));
    }
    for segment in namespace.split('/') {
        if segment.is_empty()
            || matches!(segment, "." | "..")
            || !segment.chars().all(|character| {
                character.is_ascii_alphanumeric()
                    || matches!(character, '-' | '_' | '.' | '*' | '?')
            })
        {
            return Err(format!(
                "item_authoring namespace contains an invalid segment: {namespace:?}"
            ));
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedBundleManifestIdentity {
    pub name: String,
    /// The version the signed manifest declares, as written.
    pub version: String,
    pub body_digest: String,
    pub signer_fingerprint: String,
    pub provides_kinds: Vec<String>,
    pub requires_kinds: Vec<String>,
    pub uses_kinds: Vec<String>,
    /// Namespaces the signed manifest declares the bundle owns.
    pub owns_namespaces: Vec<String>,
}

/// Exact signed installed Bundle manifest captured for historical source
/// testimony. The identity alone cannot preserve its signature envelope after
/// the installed generation is replaced.
#[derive(Debug, Clone)]
pub struct CapturedSignedBundleManifest {
    pub identity: SignedBundleManifestIdentity,
    pub signed_bytes: Vec<u8>,
}

pub fn verify_bundle_source_manifest_identity(
    bundle_root: &Path,
    expected_name: &str,
    node_trust_store: &TrustStore,
) -> Result<SignedBundleManifestIdentity, EngineError> {
    Ok(
        capture_signed_bundle_source_manifest(bundle_root, expected_name, node_trust_store)?
            .identity,
    )
}

/// Capture the same verified source-manifest authority used by normal Bundle
/// admission, without resolving a diagnostic path after the check.
pub fn capture_signed_bundle_source_manifest(
    bundle_root: &Path,
    expected_name: &str,
    node_trust_store: &TrustStore,
) -> Result<CapturedSignedBundleManifest, EngineError> {
    let manifest_path = bundle_root.join(crate::AI_DIR).join("manifest.yaml");
    let signed_bytes = lillux::read_regular_file_bounded_no_follow(
        &manifest_path,
        crate::config_loading::MAX_BUNDLE_MANIFEST_BYTES,
    )
    .map_err(|error| {
        EngineError::Internal(format!(
            "read runtime source-bundle manifest {}: {error}",
            manifest_path.display()
        ))
    })?;
    let raw = std::str::from_utf8(&signed_bytes).map_err(|error| {
        EngineError::Internal(format!(
            "runtime source-bundle manifest is not UTF-8 at {}: {error}",
            manifest_path.display()
        ))
    })?;
    let envelope = SignatureEnvelope {
        prefix: "#".to_string(),
        suffix: None,
        after_shebang: false,
    };
    let signature =
        crate::item_resolution::parse_signature_header(raw, &envelope).ok_or_else(|| {
            EngineError::Internal(format!(
                "runtime source-bundle manifest is unsigned: {}",
                manifest_path.display()
            ))
        })?;
    let (trust_class, _) = crate::trust::verify_item_signature(
        raw,
        &signature,
        &envelope,
        node_trust_store,
        &crate::trust::SignerContext::bundle("runtime_source_bundle_manifest"),
    )
    .map_err(|error| {
        EngineError::Internal(format!(
            "verify runtime source-bundle manifest {}: {error}",
            manifest_path.display()
        ))
    })?;
    if trust_class != ContractTrustClass::Trusted {
        return Err(EngineError::Internal(format!(
            "runtime source-bundle manifest signer {} is not node-trusted",
            signature.signer_fingerprint
        )));
    }
    let (body, canonical_header) = lillux::signature::strip_canonical_signature_with_envelope(
        raw, "#", None, false,
    )
    .map_err(|error| {
        EngineError::Internal(format!(
            "runtime source-bundle manifest has a noncanonical signature envelope: {error}"
        ))
    })?;
    if canonical_header
        .as_ref()
        .map(|header| header.signer_fingerprint.as_str())
        != Some(signature.signer_fingerprint.as_str())
    {
        return Err(EngineError::Internal(
            "runtime source-bundle manifest signature changed during canonical recheck".into(),
        ));
    }
    let identity = validate_runtime_source_bundle_manifest_body(
        &body,
        expected_name,
        &signature.signer_fingerprint,
        &manifest_path.display().to_string(),
    )?;
    Ok(CapturedSignedBundleManifest {
        identity,
        signed_bytes,
    })
}

/// Recheck historical signed Bundle bytes without consulting the current
/// installed Bundle or treating the supplied key as fresh publisher authority.
/// The caller must authenticate node testimony that this exact key was
/// admitted under the checked generation named by that testimony.
pub fn verify_retained_signed_bundle_manifest_bytes(
    signed_bytes: &[u8],
    expected_name: &str,
    expected_signer: &str,
    verifier: &lillux::crypto::PublicKey,
) -> Result<SignedBundleManifestIdentity, EngineError> {
    if signed_bytes.len() as u64 > crate::config_loading::MAX_BUNDLE_MANIFEST_BYTES {
        return Err(EngineError::Internal(
            "retained signed Bundle manifest exceeds its byte limit".into(),
        ));
    }
    let signed = std::str::from_utf8(signed_bytes).map_err(|error| {
        EngineError::Internal(format!("retained Bundle manifest is not UTF-8: {error}"))
    })?;
    let (body, header) =
        lillux::signature::strip_canonical_signature_with_envelope(signed, "#", None, false)
            .map_err(|error| {
                EngineError::Internal(format!("retained Bundle signature envelope: {error}"))
            })?;
    let header = header.ok_or_else(|| {
        EngineError::Internal("retained Bundle manifest has no canonical signature".into())
    })?;
    if lillux::crypto::fingerprint(verifier) != expected_signer
        || !lillux::signature::is_valid_signature_for(
            lillux::signature::envelope::LineDomain::Item,
            &header.timestamp,
            &header.content_hash,
            &header.signature_b64,
            &header.signer_fingerprint,
            &body,
            verifier,
            expected_signer,
        )
    {
        return Err(EngineError::Internal(
            "retained Bundle manifest signature differs from historical verifier".into(),
        ));
    }
    validate_runtime_source_bundle_manifest_body(
        &body,
        expected_name,
        expected_signer,
        "retained CAS",
    )
}

fn validate_runtime_source_bundle_manifest_body(
    body: &str,
    expected_name: &str,
    signer_fingerprint: &str,
    source_description: &str,
) -> Result<SignedBundleManifestIdentity, EngineError> {
    let manifest_value: serde_yaml::Value = serde_yaml::from_str(body).map_err(|error| {
        EngineError::Internal(format!(
            "parse runtime source-bundle manifest {}: {error}",
            source_description
        ))
    })?;
    let manifest_mapping = manifest_value.as_mapping().ok_or_else(|| {
        EngineError::Internal(format!(
            "runtime source-bundle manifest must contain a YAML mapping: {}",
            source_description
        ))
    })?;
    for required in ["name", "version", "provides_kinds", "requires_kinds"] {
        if !manifest_mapping.contains_key(serde_yaml::Value::String(required.to_string())) {
            return Err(EngineError::Internal(format!(
                "runtime source-bundle manifest is not ryeos.bundle-manifest/v1: missing required field {required:?} at {}",
                source_description
            )));
        }
    }
    let manifest: RuntimeSourceBundleManifest =
        serde_yaml::from_value(manifest_value).map_err(|error| {
            EngineError::Internal(format!(
                "runtime source-bundle manifest is not the current closed schema at {}: {error}",
                source_description
            ))
        })?;
    if manifest.name != expected_name {
        return Err(EngineError::Internal(format!(
            "runtime source-bundle manifest identity mismatch: name is {:?}, expected {:?}",
            manifest.name, expected_name
        )));
    }
    crate::bundle_requirement::validate_requirements(&manifest.requires_bundles).map_err(
        |error| {
            EngineError::Internal(format!(
                "runtime source-bundle manifest has invalid requires_bundles at {}: {error}",
                source_description
            ))
        },
    )?;
    crate::bundle_requirement::validate_kind_requirements(
        manifest.requires_kinds.iter().chain(manifest.uses_kinds.iter()),
    )
    .map_err(|error| {
        EngineError::Internal(format!(
            "runtime source-bundle manifest has invalid requires_kinds or uses_kinds at {}: {error}",
            source_description
        ))
    })?;
    manifest.runtime_authority.validate().map_err(|error| {
        EngineError::Internal(format!(
            "runtime source-bundle manifest has invalid runtime_authority at {}: {error}",
            source_description
        ))
    })?;
    crate::item_resolution::validate_owned_namespaces(&manifest.owns_namespaces).map_err(
        |error| {
            EngineError::Internal(format!(
                "runtime source-bundle manifest has invalid owns_namespaces at {}: {error}",
                source_description
            ))
        },
    )?;
    let mut backend_ids = std::collections::BTreeSet::new();
    for backend in &manifest.isolation_backends {
        backend.validate().map_err(|error| {
            EngineError::Internal(format!(
                "runtime source-bundle manifest has invalid isolation backend {:?}: {error}",
                backend.id
            ))
        })?;
        if !backend_ids.insert(backend.id.as_str()) {
            return Err(EngineError::Internal(format!(
                "runtime source-bundle manifest has duplicate isolation backend id {:?}",
                backend.id
            )));
        }
    }
    let mut provider_ids = std::collections::BTreeSet::new();
    for provider in &manifest.external_providers {
        provider.validate().map_err(|error| {
            EngineError::Internal(format!(
                "runtime source-bundle manifest has invalid external provider {:?}: {error}",
                provider.id
            ))
        })?;
        if !provider_ids.insert(provider.id.as_str()) {
            return Err(EngineError::Internal(format!(
                "runtime source-bundle manifest has duplicate external provider id {:?}",
                provider.id
            )));
        }
    }
    let mut adapter_ids = std::collections::BTreeSet::new();
    for adapter in &manifest.external_lifecycle_adapters {
        adapter.validate().map_err(|error| {
            EngineError::Internal(format!(
                "runtime source-bundle manifest has invalid external lifecycle adapter {:?}: {error}",
                adapter.id
            ))
        })?;
        if !adapter_ids.insert(adapter.id.as_str()) {
            return Err(EngineError::Internal(format!(
                "runtime source-bundle manifest has duplicate external lifecycle adapter id {:?}",
                adapter.id
            )));
        }
    }
    Ok(SignedBundleManifestIdentity {
        name: manifest.name,
        version: manifest.version,
        body_digest: lillux::sha256_hex(body.as_bytes()),
        signer_fingerprint: signer_fingerprint.to_owned(),
        provides_kinds: manifest.provides_kinds,
        requires_kinds: manifest.requires_kinds,
        uses_kinds: manifest.uses_kinds,
        owns_namespaces: manifest.owns_namespaces,
    })
}

// ── Chain data types ─────────────────────────────────────────────────────

/// Result of resolving the executor chain to a terminal.
/// Contains all resolved intermediates — the plan builder compiles these
/// into a SubprocessSpec.
struct ChainTerminal {
    root_source_path: PathBuf,
    chain: Vec<String>,
    verified_chain: Vec<crate::contracts::PlanTrustAuthority>,
    chain_content_hashes: Vec<String>,
    intermediates: Vec<ChainIntermediate>,
    runtime_identity: Option<PlanRuntimeIdentity>,
}

/// Verified, pre-compilation projection of the exact executor-chain element
/// that owns adjacent-source loading. It can be obtained before source
/// capture and compared with the later compiled plan without reinterpreting a
/// mutable chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecutorSourcePolicyProjection {
    pub policy: crate::source_closure::ExecutorSourcePolicy,
    pub declarer: crate::contracts::PlanTrustAuthority,
    pub chain_authorities: Vec<crate::contracts::PlanTrustAuthority>,
    pub chain_digest: String,
}

impl ExecutorSourcePolicyProjection {
    pub fn assert_matches_plan(&self, plan: &ExecutionPlan) -> Result<(), EngineError> {
        if plan.executor_authorities != self.chain_authorities {
            return Err(EngineError::MutableEffectiveProgramAuthorityChanged);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct ExecutorChainResolutionContext<'a> {
    kinds: &'a KindRegistry,
    parsers: &'a ParserDispatcher,
    roots: &'a ResolutionRoots,
    trust_store: &'a TrustStore,
    node_trust_store: Option<&'a TrustStore>,
    project_authority: Option<(
        &'a Path,
        &'a dyn crate::project_content::AuthoritativeProjectContent,
    )>,
}

// ── Chain walker ────────────────────────────────────────────────────────

/// Resolve the executor chain from a starting executor_id to a terminal.
///
/// The chain walks `executor_id` on each resolved tool until hitting one
/// with `executor_id: null` (the terminal). Every element is a real tool
/// resolved from the filesystem. No registry lookup.
///
/// `@`-prefixed executor IDs are resolved as aliases via the kind schema
/// of the *previous* intermediate (or `root_kind` for the first hop).
fn resolve_executor_chain(
    starting_executor_id: &str,
    root_source_path: &Path,
    root_kind: &str,
    context: ExecutorChainResolutionContext<'_>,
) -> Result<ChainTerminal, EngineError> {
    let ExecutorChainResolutionContext {
        kinds,
        parsers,
        roots,
        trust_store,
        node_trust_store,
        project_authority,
    } = context;
    let mut current_id = starting_executor_id.to_owned();
    let mut visited: Vec<String> = Vec::new();
    let mut verified_chain: Vec<crate::contracts::PlanTrustAuthority> = Vec::new();
    let mut chain_content_hashes: Vec<String> = Vec::new();
    let mut intermediates: Vec<ChainIntermediate> = Vec::new();
    let mut runtime_identity = None;

    loop {
        // Cycle detection
        if visited.contains(&current_id) {
            visited.push(current_id.clone());
            return Err(EngineError::CycleDetected { cycle: visited });
        }

        // Depth limit
        if visited.len() >= MAX_CHAIN_DEPTH {
            return Err(EngineError::ChainTooDeep {
                max_depth: MAX_CHAIN_DEPTH,
                chain: visited,
            });
        }

        visited.push(current_id.clone());

        // Resolve @ aliases via kind schema
        let resolved_id = if current_id.starts_with('@') {
            // Determine which kind schema to look up the alias in.
            // The previous intermediate tells us the kind context.
            // For the first hop, use the root item's kind.
            let kind_for_alias = intermediates
                .last()
                .map(|i| i.kind.as_str())
                .unwrap_or(root_kind);
            let kind_schema =
                kinds
                    .get(kind_for_alias)
                    .ok_or_else(|| EngineError::UnsupportedKind {
                        kind: kind_for_alias.to_string(),
                    })?;
            let execution =
                kind_schema
                    .execution()
                    .ok_or_else(|| EngineError::KindNotExecutable {
                        kind: kind_for_alias.to_string(),
                    })?;
            execution
                .aliases
                .get(&current_id)
                .ok_or_else(|| EngineError::UnknownAlias {
                    alias: current_id.clone(),
                    kind: kind_for_alias.to_string(),
                })?
                .clone()
        } else {
            current_id.clone()
        };

        // Resolve as canonical ref → tool on disk
        let ref_ =
            CanonicalRef::parse(&resolved_id).map_err(|e| EngineError::ExecutorNotFound {
                executor_id: format!(
                    "{current_id} → {resolved_id} (not a valid canonical ref: {e})"
                ),
            })?;

        let kind_schema = kinds
            .get(&ref_.kind)
            .ok_or_else(|| EngineError::UnsupportedKind {
                kind: ref_.kind.clone(),
            })?;

        let resolution = match project_authority {
            Some((project_root, project_content)) => {
                crate::item_resolution::resolve_item_full_under_project_authority(
                    roots,
                    kind_schema,
                    &ref_,
                    project_root,
                    project_content,
                )?
            }
            None => crate::item_resolution::resolve_item_full(roots, kind_schema, &ref_)?,
        };
        let content = match project_authority {
            Some((project_root, project_content)) => {
                crate::item_resolution::read_resolved_source_under_project_authority(
                    &resolution,
                    project_root,
                    project_content,
                )?
            }
            None => crate::item_resolution::read_item_source_no_follow(&resolution.winner_path)?,
        };
        let source_path = resolution.winner_path;
        let source_space = resolution.winner_space;
        let source_root = resolution.winner_root_identity;
        let matched_ext = resolution.matched_ext;

        let source_format = kind_schema
            .resolved_format_for(&matched_ext)
            .ok_or_else(|| {
                EngineError::Internal(format!(
                    "matched extension {matched_ext} has no source format in schema"
                ))
            })?;

        // Verify the signature on every executor-chain hop with the same
        // cryptographic path used for requested items. A claimed fingerprint
        // is metadata, not proof of identity.
        let sig_header =
            crate::item_resolution::parse_signature_header(&content, &source_format.signature);
        let (trust_class, signer_fingerprint) = match &sig_header {
            Some(header) => {
                let (trust_class, signer) = crate::trust::verify_item_signature(
                    &content,
                    header,
                    &source_format.signature,
                    trust_store,
                    &crate::trust::SignerContext::new(
                        source_space,
                        &ref_.kind,
                        roots.signer_project(),
                    ),
                )
                .map_err(|error| crate::trust::patch_canonical_ref(error, &resolved_id))?;
                (trust_class, signer.map(|signer| signer.0))
            }
            None => (ContractTrustClass::Unsigned, None),
        };

        let content_hash = crate::item_resolution::content_hash(&content);
        let raw_content = lillux::signature::strip_signature_lines_with_envelope(
            &content,
            &source_format.signature.prefix,
            source_format.signature.suffix.as_deref(),
        );
        let raw_content_digest = crate::item_resolution::content_hash(&raw_content);
        chain_content_hashes.push(content_hash.clone());
        let plan_trust_class = match (trust_class, source_space) {
            (ContractTrustClass::Trusted, crate::contracts::ItemSpace::Bundle) => {
                crate::resolution::TrustClass::TrustedBundle
            }
            (ContractTrustClass::Trusted, crate::contracts::ItemSpace::Project) => {
                crate::resolution::TrustClass::TrustedProject
            }
            (ContractTrustClass::Trusted, crate::contracts::ItemSpace::Node) => {
                crate::resolution::TrustClass::TrustedNode
            }
            (ContractTrustClass::Untrusted, _) => crate::resolution::TrustClass::UntrustedProject,
            (ContractTrustClass::Unsigned, _) => crate::resolution::TrustClass::Unsigned,
        };
        verified_chain.push(crate::contracts::PlanTrustAuthority {
            requested_id: current_id.clone(),
            canonical_ref: resolved_id.clone(),
            source_space,
            trust_class: plan_trust_class,
            signer_fingerprint,
            content_hash: content_hash.clone(),
            raw_content_digest,
        });

        if runtime_identity.is_none() {
            let bundle_identity = if source_space == crate::contracts::ItemSpace::Bundle {
                let registered =
                    roots.authoritative_root(&source_root, source_space, Some(&source_path))?;
                let bundle_root = registered.content_root.as_deref().ok_or_else(|| {
                    EngineError::Internal("typed bundle root lost content authority".to_owned())
                })?;
                let crate::contracts::ItemSourceRoot::Bundle {
                    name: expected_name,
                } = &source_root
                else {
                    return Err(EngineError::Internal(
                        "bundle runtime source lacks typed bundle identity".to_owned(),
                    ));
                };
                node_trust_store
                    .map(|trust| {
                        verify_bundle_source_manifest_identity(bundle_root, expected_name, trust)
                    })
                    .transpose()?
            } else {
                None
            };
            runtime_identity = Some(PlanRuntimeIdentity {
                runtime_ref: resolved_id.clone(),
                runtime_source_space: source_space,
                runtime_content_hash: content_hash,
                runtime_signer_fingerprint: sig_header
                    .as_ref()
                    .map(|header| header.signer_fingerprint.clone()),
                runtime_bundle_manifest_hash: bundle_identity
                    .as_ref()
                    .map(|identity| identity.body_digest.clone()),
                runtime_bundle_signer_fingerprint: bundle_identity
                    .as_ref()
                    .map(|identity| identity.signer_fingerprint.clone()),
            });
        }

        let parsed = parsers.dispatch(
            &source_format.parser,
            &content,
            Some(&source_path),
            &source_format.signature,
        )?;
        let metadata = crate::kind_registry::apply_extraction_rules(
            &parsed,
            &kind_schema.extraction_rules,
            &source_path,
            &kind_schema.directory,
        );

        // Accumulate this intermediate
        intermediates.push(ChainIntermediate {
            executor_id: current_id.clone(),
            resolved_ref: resolved_id.clone(),
            kind: ref_.kind.clone(),
            source_path: source_path.clone(),
            source_space,
            source_root,
            parsed: parsed.clone(),
        });

        // Terminal check: no executor_id → stop
        let next_id = metadata.executor_id.as_deref();
        match next_id {
            None => break, // terminal
            Some(id) => current_id = id.to_owned(),
        }
    }

    Ok(ChainTerminal {
        root_source_path: root_source_path.to_path_buf(),
        chain: visited,
        verified_chain,
        chain_content_hashes,
        intermediates,
        runtime_identity,
    })
}

pub fn resolve_executor_source_policy(
    starting_executor_id: &str,
    root_source_path: &Path,
    root_kind: &str,
    kinds: &KindRegistry,
    parsers: &ParserDispatcher,
    roots: &ResolutionRoots,
    trust_store: &TrustStore,
    node_trust_store: &TrustStore,
    project_authority: Option<(
        &Path,
        &dyn crate::project_content::AuthoritativeProjectContent,
    )>,
) -> Result<Option<ExecutorSourcePolicyProjection>, EngineError> {
    let terminal = resolve_executor_chain(
        starting_executor_id,
        root_source_path,
        root_kind,
        ExecutorChainResolutionContext {
            kinds,
            parsers,
            roots,
            trust_store,
            node_trust_store: Some(node_trust_store),
            project_authority,
        },
    )?;
    let mut selected = None;
    for (intermediate, authority) in terminal
        .intermediates
        .iter()
        .zip(terminal.verified_chain.iter())
    {
        let Some(value) = intermediate.parsed.get("source_scope") else {
            continue;
        };
        if selected.is_some() {
            return Err(EngineError::InvalidRuntimeConfig {
                path: intermediate.resolved_ref.clone(),
                reason: "executor chain declares more than one source_scope owner".to_owned(),
            });
        }
        let policy =
            crate::source_closure::ExecutorSourcePolicy::from_value(value).map_err(|error| {
                EngineError::InvalidRuntimeConfig {
                    path: intermediate.resolved_ref.clone(),
                    reason: format!("invalid source_scope declaration: {error}"),
                }
            })?;
        if !matches!(
            authority.trust_class,
            crate::resolution::TrustClass::TrustedBundle
                | crate::resolution::TrustClass::TrustedNode
                | crate::resolution::TrustClass::TrustedProject
        ) || authority.signer_fingerprint.is_none()
        {
            return Err(EngineError::InvalidRuntimeConfig {
                path: intermediate.resolved_ref.clone(),
                reason: "source_scope owner is not signed by an admitted trusted principal"
                    .to_owned(),
            });
        }
        selected = Some((policy, authority.clone()));
    }
    let Some((policy, declarer)) = selected else {
        return Ok(None);
    };
    let value = serde_json::json!({
        "schema": "ryeos.executor_source_chain.v1",
        "authorities": &terminal.verified_chain,
    });
    let chain_digest = lillux::sha256_hex(
        lillux::canonical_json(&value)
            .map_err(|error| EngineError::Internal(error.to_string()))?
            .as_bytes(),
    );
    Ok(Some(ExecutorSourcePolicyProjection {
        policy,
        declarer,
        chain_authorities: terminal.verified_chain,
        chain_digest,
    }))
}

// ── Terminal executor descriptor ─────────────────────────────────────────

/// Execution routine a terminal executor tool selects, declared in DATA via a
/// top-level `terminal_executor:` block on the terminal (`executor_id: null`)
/// tool. The dispatcher branches on this — never on the alias name or the
/// terminal's canonical ref.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TerminalExecutorKind {
    /// Spawn the compiled subprocess.
    Subprocess,
    /// Re-dispatch a param-named ref as a runtime method call. The wrapper's
    /// `method_dispatch:` block supplies the method + optional ref kind.
    MethodDispatch,
}

/// Typed `terminal_executor:` block on a terminal executor tool.
#[derive(Debug, Clone, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TerminalExecutorDecl {
    pub kind: TerminalExecutorKind,
}

/// The resolved chain terminal: which real tool it landed on, and the typed
/// execution routine that terminal selects.
#[derive(Debug, Clone)]
pub struct ResolvedTerminalExecutor {
    pub terminal_ref: String,
    pub kind: TerminalExecutorKind,
    /// The signed source authority of every executor-chain hop walked to
    /// the terminal, in order, so a launch can judge each hop's space and
    /// trust class before anything runs.
    pub chain_authorities: Vec<crate::contracts::PlanTrustAuthority>,
}

/// Walk the executor chain from `starting_executor_id` to its terminal and
/// return the terminal's declared execution routine.
///
/// Reuses the same chain walker as `build_plan` (alias/cycle/depth/trust
/// behavior identical), but stops at the terminal and reads its typed
/// `terminal_executor:` descriptor. It deliberately does NOT compile a
/// subprocess spec — a `method_dispatch` terminal has no `config:`, so
/// `compile_with_handlers` would fail with `NoRuntimeConfig`.
///
/// Every resolved terminal MUST declare a `terminal_executor:` block — a
/// missing or invalid descriptor is a hard error (no silent fallback), so a
/// mistyped or absent descriptor can never be silently treated as a subprocess.
pub fn resolve_terminal_executor(
    starting_executor_id: &str,
    root_source_path: &Path,
    root_kind: &str,
    kinds: &KindRegistry,
    parsers: &ParserDispatcher,
    roots: &ResolutionRoots,
    trust_store: &TrustStore,
) -> Result<ResolvedTerminalExecutor, EngineError> {
    resolve_terminal_executor_with_project_authority(
        starting_executor_id,
        root_source_path,
        root_kind,
        kinds,
        parsers,
        roots,
        trust_store,
        None,
    )
}

/// Resolve an executor terminal with every project hop and precedence probe
/// sourced from admitted project content.
pub fn resolve_terminal_executor_under_project_authority(
    starting_executor_id: &str,
    root_source_path: &Path,
    root_kind: &str,
    kinds: &KindRegistry,
    parsers: &ParserDispatcher,
    roots: &ResolutionRoots,
    trust_store: &TrustStore,
    project_root: &Path,
    project_content: &dyn crate::project_content::AuthoritativeProjectContent,
) -> Result<ResolvedTerminalExecutor, EngineError> {
    resolve_terminal_executor_with_project_authority(
        starting_executor_id,
        root_source_path,
        root_kind,
        kinds,
        parsers,
        roots,
        trust_store,
        Some((project_root, project_content)),
    )
}

fn resolve_terminal_executor_with_project_authority(
    starting_executor_id: &str,
    root_source_path: &Path,
    root_kind: &str,
    kinds: &KindRegistry,
    parsers: &ParserDispatcher,
    roots: &ResolutionRoots,
    trust_store: &TrustStore,
    project_authority: Option<(
        &Path,
        &dyn crate::project_content::AuthoritativeProjectContent,
    )>,
) -> Result<ResolvedTerminalExecutor, EngineError> {
    let terminal = resolve_executor_chain(
        starting_executor_id,
        root_source_path,
        root_kind,
        ExecutorChainResolutionContext {
            kinds,
            parsers,
            roots,
            trust_store,
            node_trust_store: None,
            project_authority,
        },
    )?;
    let last = terminal.intermediates.last().ok_or_else(|| {
        EngineError::Internal("executor chain resolved to an empty intermediate list".to_string())
    })?;
    let decl: TerminalExecutorDecl = match last.parsed.get("terminal_executor") {
        Some(v) => {
            serde_json::from_value(v.clone()).map_err(|e| EngineError::SchemaLoaderError {
                reason: format!(
                    "terminal executor `{}` has an invalid `terminal_executor:` block: {e}",
                    last.resolved_ref
                ),
            })?
        }
        None => {
            return Err(EngineError::SchemaLoaderError {
                reason: format!(
                    "terminal executor `{}` declares no `terminal_executor:` block; every \
                     executor-chain terminal must declare its execution routine \
                     (`terminal_executor: {{ kind: subprocess | method_dispatch }}`)",
                    last.resolved_ref
                ),
            });
        }
    };
    Ok(ResolvedTerminalExecutor {
        terminal_ref: last.resolved_ref.clone(),
        kind: decl.kind,
        chain_authorities: terminal.verified_chain.clone(),
    })
}

// ── Plan builder ────────────────────────────────────────────────────────

/// Build an execution plan from a verified item.
///
/// This is the core chain builder logic. It:
/// 1. Resolves the effective executor ID (metadata → kind default)
/// 2. Follows the executor chain to a terminal (executor_id: null)
/// 3. Compiles intermediates into a SubprocessSpec
/// 4. Emits the DispatchSubprocess plan node
/// 5. Computes a cache key
pub struct BuildPlanInput<'a> {
    pub item: &'a VerifiedItem,
    /// Exact signature-stripped root bytes captured at admission. When
    /// present, root parsing uses only these bytes and never reopens the audit
    /// pathname carried by `item`.
    pub root_source: Option<&'a str>,
    pub parameters: &'a serde_json::Value,
    pub hints: &'a ExecutionHints,
    pub ctx: &'a PlanContext,
    pub kinds: &'a KindRegistry,
    pub parsers: &'a ParserDispatcher,
    pub roots: &'a ResolutionRoots,
    pub registry_fingerprint: &'a str,
    pub trust_store: &'a TrustStore,
    pub node_trust_store: &'a TrustStore,
    pub host_env: &'a HostEnvBindings,
    /// Already admitted composed/parent filesystem ceiling. It is consumed
    /// before runtime templates can read host bindings, not just at spawn.
    pub filesystem_authority_ceiling: crate::isolation::IsolationFilesystemAuthorityCeiling,
    /// The protocol this node selected for the root's subprocess terminator,
    /// a node-local launch fact. It supplies the filesystem ceiling of an item
    /// that lists several admissible protocols and keys the plan cache; it is
    /// never part of the item's resolution or definition digest.
    pub selected_protocol: Option<crate::protocols::SelectedProtocol<'a>>,
    pub project_authority: Option<(
        &'a Path,
        &'a dyn crate::project_content::AuthoritativeProjectContent,
    )>,
    /// Sealed bytes for dependencies covered by an admitted realization
    /// mount; `None` when the launch realizes nothing.
    pub sealed_content: Option<&'a dyn crate::project_content::SealedDependencyBytes>,
}

#[tracing::instrument(
    name = "engine:build_plan",
    skip(input),
    fields(canonical_ref = %input.item.resolved.canonical_ref)
)]
pub fn build_plan(input: BuildPlanInput<'_>) -> Result<ExecutionPlan, EngineError> {
    build_plan_with_execution_root(input, None)
}

/// Reconstruct a current Bundle program at its already-admitted logical
/// execution root, without granting that root any source lookup authority.
/// This does not create a project binding, materialization, or process.
pub fn build_bundle_plan_with_logical_project_root(
    input: BuildPlanInput<'_>,
    logical_project_root: Option<&Path>,
) -> Result<ExecutionPlan, EngineError> {
    validate_logical_project_root_input(&input, logical_project_root)?;
    build_plan_with_execution_root(input, Some(logical_project_root))
}

fn validate_logical_project_root_input(
    input: &BuildPlanInput<'_>,
    logical_project_root: Option<&Path>,
) -> Result<(), EngineError> {
    if logical_project_root.is_some_and(|root| {
        root.as_os_str() != std::ffi::OsStr::new(ryeos_state::objects::ADMITTED_DIRECT_PROJECT_ROOT)
    }) || input.item.resolved.source_space != crate::contracts::ItemSpace::Bundle
        || !matches!(
            input.item.resolved.source_root,
            crate::contracts::ItemSourceRoot::Bundle { .. }
        )
        || input.item.trust_class != ContractTrustClass::Trusted
        || input.item.resolved.materialized_project_root.is_some()
        || input.ctx.project_context != crate::contracts::ProjectContext::None
        || input.ctx.subject_resolution_authority
            != crate::contracts::SubjectResolutionAuthority::Projectless
        || input.item.resolved.subject_resolution_authority
            != crate::contracts::SubjectResolutionAuthority::Projectless
        || input.project_authority.is_some()
        || input
            .roots
            .ordered
            .iter()
            .any(|root| root.space == crate::contracts::ItemSpace::Project)
        || input.root_source.is_none()
    {
        return Err(EngineError::Internal(
            "logical project-root compilation requires exact captured Bundle source and projectless lookup authority".into(),
        ));
    }
    Ok(())
}

fn build_plan_with_execution_root(
    input: BuildPlanInput<'_>,
    // Outer None preserves ordinary context-derived behavior; Some(None)
    // explicitly retains an admitted projectless execution context.
    logical_project_root: Option<Option<&Path>>,
) -> Result<ExecutionPlan, EngineError> {
    let BuildPlanInput {
        item,
        root_source,
        parameters,
        hints,
        ctx,
        kinds,
        parsers,
        roots,
        registry_fingerprint,
        trust_store,
        node_trust_store,
        host_env,
        filesystem_authority_ceiling: admitted_filesystem_ceiling,
        selected_protocol,
        project_authority,
        sealed_content,
    } = input;
    let resolved = &item.resolved;
    let canonical_ref = resolved.canonical_ref.to_string();

    // Step 1: Parse the root tool's content. Used for caller-param
    // validation (config_schema) AND for constructing the root chain
    // intermediate (Step 2a below). Kept outside the inner scope so
    // `root_parsed` is available after validation.
    let root_parsed = {
        if let Some(content) = root_source {
            let actual = crate::item_resolution::content_hash(content);
            if actual != resolved.raw_content_digest {
                return Err(EngineError::ContentHashMismatch {
                    canonical_ref: canonical_ref.clone(),
                    expected: resolved.raw_content_digest.clone(),
                    actual,
                });
            }
            parsers.dispatch(
                &resolved.source_format.parser,
                content,
                Some(&resolved.source_path),
                &resolved.source_format.signature,
            )?
        } else {
            let content = match project_authority {
            Some((project_root, project_content))
                if resolved.source_space == crate::contracts::ItemSpace::Project =>
            {
                let relative = resolved
                    .source_path
                    .strip_prefix(project_root)
                    .map_err(|_| {
                        EngineError::Internal(format!(
                            "project root source {} is outside admitted root {}",
                            resolved.source_path.display(),
                            project_root.display()
                        ))
                    })?;
                let bytes = project_content
                    .read_file(relative, crate::item_resolution::MAX_ITEM_SOURCE_BYTES)?
                    .ok_or_else(|| {
                        EngineError::Internal(format!(
                            "project root source disappeared from admitted content: {}",
                            relative.display()
                        ))
                    })?;
                String::from_utf8(bytes).map_err(|error| {
                    EngineError::Internal(format!(
                        "project root source {} is not UTF-8: {error}",
                        resolved.source_path.display()
                    ))
                })?
            }
            _ => String::from_utf8(
                lillux::read_regular_file_bounded_no_follow(
                    &resolved.source_path,
                    crate::item_resolution::MAX_ITEM_SOURCE_BYTES,
                )
                .map_err(|error| {
                    EngineError::Internal(format!(
                        "failed to securely read tool source for schema validation {}: {error:#}",
                        resolved.source_path.display()
                    ))
                })?,
            )
            .map_err(|error| {
                EngineError::Internal(format!(
                    "tool source for schema validation {} is not UTF-8: {error}",
                    resolved.source_path.display()
                ))
            })?,
        };
            let actual = crate::item_resolution::content_hash(&content);
            if actual != resolved.content_hash {
                return Err(EngineError::ContentHashMismatch {
                    canonical_ref: canonical_ref.clone(),
                    expected: resolved.content_hash.clone(),
                    actual,
                });
            }
            parsers.dispatch(
                &resolved.source_format.parser,
                &content,
                Some(&resolved.source_path),
                &resolved.source_format.signature,
            )?
        }
    };

    // Step 1a: Requested/root items MUST declare a non-null executor_id —
    // no default, no fallback. `executor_id: null` is valid only for
    // terminal executor-chain hops such as `tool:ryeos/core/subprocess/execute`;
    // it is not directly invokable as the requested item. Reject before
    // validating root config_schema so terminal primitives don't look like
    // public parameterized command runners.
    let executor_id = resolved
        .metadata
        .executor_id
        .as_deref()
        .ok_or_else(|| EngineError::RootExecutorMissingOrTerminal {
            item_ref: canonical_ref.clone(),
        })?
        .to_owned();

    // Validate AND coerce caller params against the root config_schema.
    // Coercion turns CLI string flags (`"60"`) into their declared scalar
    // type before the cache key (Step 6) and chain compilation (Step 5)
    // read `parameters`, so `60` and `"60"` share a plan cache entry and
    // the runtime receives a typed value.
    let coerced_parameters = crate::runtime::config_schema::validate_caller_params(
        &root_parsed,
        parameters,
        &canonical_ref,
    )?;
    let parameters = &coerced_parameters;

    // Step 2: Follow the executor chain to a terminal
    let mut terminal = resolve_executor_chain(
        &executor_id,
        &resolved.source_path,
        &resolved.kind,
        ExecutorChainResolutionContext {
            kinds,
            parsers,
            roots,
            trust_store,
            node_trust_store: Some(node_trust_store),
            project_authority,
        },
    )?;

    // Step 2a: Prepend the root item as the first chain intermediate.
    // `resolve_executor_chain` starts from the root's executor_id, so
    // the root item itself is NOT included. But the root may declare
    // runtime blocks (`config:`, `env_config:`, etc.) that handlers
    // must process. Prepending ensures the root participates in the
    // same handler dispatch loop as the rest of the chain.
    let root_intermediate = ChainIntermediate {
        executor_id: executor_id.clone(),
        resolved_ref: canonical_ref.clone(),
        kind: resolved.kind.clone(),
        source_path: resolved.source_path.clone(),
        source_space: resolved.source_space,
        source_root: resolved.source_root.clone(),
        parsed: root_parsed,
    };
    terminal.intermediates.insert(0, root_intermediate);
    terminal.chain.insert(0, canonical_ref.clone());

    // Log chain trust status
    for authority in &terminal.verified_chain {
        tracing::debug!(
            executor_id = %authority.canonical_ref,
            trust = ?authority.trust_class,
            "chain hop trust"
        );
    }

    // Step 3: Build plan environment
    let mut plan_env = HashMap::new();
    plan_env.insert(
        "RYEOS_ITEM_PATH".to_owned(),
        resolved.source_path.to_string_lossy().to_string(),
    );
    plan_env.insert("RYEOS_ITEM_KIND".to_owned(), resolved.kind.clone());
    plan_env.insert("RYEOS_ITEM_REF".to_owned(), canonical_ref.clone());
    let execution_project_root = logical_project_root.unwrap_or(match &ctx.project_context {
        crate::contracts::ProjectContext::LocalPath { path } => Some(path.as_path()),
        crate::contracts::ProjectContext::None
        | crate::contracts::ProjectContext::SnapshotHash { .. }
        | crate::contracts::ProjectContext::ProjectRef { .. } => {
            resolved.materialized_project_root.as_deref()
        }
    });
    if let Some(root) = execution_project_root {
        plan_env.insert(
            "RYEOS_PROJECT_ROOT".to_owned(),
            root.to_string_lossy().to_string(),
        );
    }
    plan_env.insert("RYEOS_SITE_ID".to_owned(), ctx.current_site_id.clone());
    plan_env.insert(
        "RYEOS_ORIGIN_SITE_ID".to_owned(),
        ctx.origin_site_id.clone(),
    );
    plan_env.insert(
        "RYEOS_EXECUTION_CONTEXT".to_owned(),
        crate::scheduled_fire_context::execution_context_value(ctx.scheduled_fire.as_ref())
            .to_string(),
    );

    // Step 4: Compile intermediates into SubprocessSpec via the
    // runtime-handler registry. The root item's kind schema declares
    // (a) which handlers claim which top-level YAML blocks and
    // (b) which keys are deliberately ignored (metadata, header).
    let project_root = match &ctx.project_context {
        crate::contracts::ProjectContext::LocalPath { path } => Some(path.clone()),
        _ => None,
    };
    let root_kind_schema =
        kinds
            .get(&resolved.kind)
            .ok_or_else(|| EngineError::UnsupportedKind {
                kind: resolved.kind.clone(),
            })?;
    // The chain compiler owns the signed root carrier. Daemon admission
    // subsequently freezes projections from its fully composed subject, but
    // standalone/offline plan execution must also honor this root's declared
    // restrictions instead of silently substituting node-policy authority.
    let execution =
        root_kind_schema
            .execution
            .as_ref()
            .ok_or_else(|| EngineError::SchemaLoaderError {
                reason: format!("kind `{}` has no execution schema", resolved.kind),
            })?;
    let root_value = &terminal.intermediates[0].parsed;
    let filesystem_authority_ceiling = execution
        .project_filesystem_authority_ceiling_selected(
            root_value,
            selected_protocol.and_then(|selected| selected.holding),
        )?
        .intersect(admitted_filesystem_ceiling);
    let network_authority_ceiling = execution.project_network_authority_ceiling(root_value)?;
    let execution_posture = execution.project_execution_posture(root_value)?;
    let (target_requirement, current_target_request) = execution.project_target_data(root_value)?;
    let endpoint_requirement = execution.project_endpoint_requirement(root_value)?;
    let resource_authority_ceiling = execution.project_resource_authority_ceiling(root_value)?;
    let subprocess_limits = execution.project_subprocess_limits(root_value)?;
    resource_authority_ceiling
        .admits(target_requirement.as_ref())
        .map_err(|error| EngineError::SchemaLoaderError {
            reason: error.to_string(),
        })?;
    let no_host_environment = HostEnvBindings::default();
    let host_env = match filesystem_authority_ceiling {
        crate::isolation::IsolationFilesystemAuthorityCeiling::CapturedExecution
        | crate::isolation::IsolationFilesystemAuthorityCeiling::CapturedInputs => {
            &no_host_environment
        }
        crate::isolation::IsolationFilesystemAuthorityCeiling::NodePolicy => host_env,
    };
    let runtime_spec =
        root_kind_schema
            .runtime()
            .ok_or_else(|| EngineError::SchemaLoaderError {
                reason: format!(
                    "kind `{}` has no `runtime` block in its kind schema — \
                 cannot dispatch runtime handlers for executable items",
                    resolved.kind,
                ),
            })?;
    // A chain may cross kinds. `compile_with_handlers` applies each
    // intermediate's own signed runtime policy, while this registry supplies
    // the complete meaning-blind implementation set those policies may name.
    let registry = RuntimeHandlerRegistry::with_builtins();
    let root_trust_class = widen_root_trust_class(item.trust_class, item.resolved.source_space);
    let mut authenticated_chain_authorities = vec![root_plan_trust_authority(item, &canonical_ref)];
    authenticated_chain_authorities.extend(terminal.verified_chain.iter().cloned());
    // A pinned snapshot has a materialized execution root even though source
    // lookup remains under its separate admitted project authority. Give the
    // runtime compiler the same root already exposed in RYEOS_PROJECT_ROOT so
    // cwd and typed project-path inputs can be relocated with the direct plan.
    let runtime_execution_root = logical_project_root.unwrap_or({
        if matches!(
            &ctx.project_context,
            crate::contracts::ProjectContext::SnapshotHash { .. }
        ) {
            execution_project_root
        } else {
            project_root.as_deref()
        }
    });
    let spec = crate::runtime::compile_with_handlers_and_execution_root(
        &terminal.intermediates,
        &terminal.root_source_path,
        &terminal.chain,
        &runtime_spec.ignored_keys,
        &registry,
        parameters,
        &plan_env,
        host_env,
        project_root.as_deref(),
        parsers,
        kinds,
        trust_store,
        node_trust_store,
        roots,
        root_trust_class,
        project_authority,
        sealed_content,
        runtime_execution_root,
        Some(&authenticated_chain_authorities),
    )?;

    // Step 5: Build plan node
    let entrypoint_id = PlanNodeId(format!("entry:{canonical_ref}"));

    let entry_node = PlanNode::DispatchSubprocess {
        id: entrypoint_id.clone(),
        spec: Box::new(spec),
        tool_path: Some(resolved.source_path.clone()),
        executor_chain: terminal.chain.clone(),
    };

    let capabilities = PlanCapabilities {
        requires_subprocess: true,
        ..Default::default()
    };

    // Complete node
    let complete_id = PlanNodeId(format!("complete:{canonical_ref}"));
    let complete_node = PlanNode::Complete { id: complete_id };

    // Step 6: Compute cache key
    let cache_key = compute_cache_key(
        &canonical_ref,
        &resolved.content_hash,
        &terminal.chain_content_hashes,
        registry_fingerprint,
        parameters,
        hints,
        selected_protocol.map(|selected| selected.protocol.canonical_ref.as_str()),
    );

    // Step 7: Build plan ID
    let plan_id = format!("plan:{cache_key}");

    Ok(ExecutionPlan {
        plan_id,
        root_executor_id: terminal.chain.last().cloned().unwrap_or_default(),
        root_ref: canonical_ref,
        item_kind: resolved.kind.clone(),
        nodes: vec![entry_node, complete_node],
        entrypoint: entrypoint_id,
        capabilities,
        materialization_requirements: Vec::new(),
        network_authority_ceiling,
        filesystem_authority_ceiling,
        execution_posture,
        target_requirement,
        current_target_request,
        endpoint_requirement,
        external_endpoint_binding: None,
        resource_authority_ceiling,
        subprocess_limits,
        cache_key,
        thread_kind: Some(resolved.kind.clone()),
        executor_chain: terminal.chain,
        executor_authorities: terminal.verified_chain,
        runtime_identity: terminal.runtime_identity,
        debug_raw: input
            .hints
            .values
            .get("debug_raw")
            .and_then(|v| v.as_bool())
            .unwrap_or(false),
    })
}

/// Compute a deterministic cache key for a plan.
fn compute_cache_key(
    canonical_ref: &str,
    content_hash: &str,
    chain_content_hashes: &[String],
    registry_fingerprint: &str,
    parameters: &serde_json::Value,
    hints: &ExecutionHints,
    selected_protocol_ref: Option<&str>,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"ryeos:plan:v1:");
    hasher.update(canonical_ref.as_bytes());
    hasher.update(b":");
    hasher.update(content_hash.as_bytes());
    hasher.update(b":");
    hasher.update(registry_fingerprint.as_bytes());
    hasher.update(b":");
    hasher.update(parameters.to_string().as_bytes());
    hasher.update(b":");
    hasher.update(serde_json::to_string(&hints).unwrap_or_default().as_bytes());
    // The protocol this node selected changes the plan's filesystem ceiling, so
    // plans built under different selections must never share an identity.
    hasher.update(b":protocol=");
    hasher.update(selected_protocol_ref.unwrap_or("").as_bytes());
    for h in chain_content_hashes {
        hasher.update(b":");
        hasher.update(h.as_bytes());
    }
    let result = hasher.finalize();
    format!("{result:x}")
}

/// Widen the contract-side 3-variant trust class into the resolution-side
/// 4-variant tier, preserving the source-space distinction.
///
/// The source space MUST be carried through: a project item whose signer
/// happens to be in the trust store is still project-tier, so the
/// `binary_resolver`'s `min(raw_binary_trust, root_trust_class)` caps it
/// below system tier on the runtime command resolution path.
///
/// The mapping is:
/// - `Trusted` from `System` → `TrustedBundle`
/// - `Trusted` from `Project` → `TrustedProject` (any binary it
///   reaches is dispatched below system tier even if the signer is a system
///   author — the descriptor's space is the cap)
/// - `Untrusted` (any space) → `UntrustedProject`
/// - `Unsigned` (any space) → `Unsigned`
fn widen_root_trust_class(
    trust_class: ContractTrustClass,
    source_space: crate::contracts::ItemSpace,
) -> TrustClass {
    use crate::contracts::ItemSpace;
    match (trust_class, source_space) {
        (ContractTrustClass::Trusted, ItemSpace::Bundle) => TrustClass::TrustedBundle,
        (ContractTrustClass::Trusted, ItemSpace::Project) => TrustClass::TrustedProject,
        (ContractTrustClass::Trusted, ItemSpace::Node) => TrustClass::TrustedNode,
        (ContractTrustClass::Untrusted, _) => TrustClass::UntrustedProject,
        (ContractTrustClass::Unsigned, _) => TrustClass::Unsigned,
    }
}

fn root_plan_trust_authority(
    item: &VerifiedItem,
    canonical_ref: &str,
) -> crate::contracts::PlanTrustAuthority {
    let resolved = &item.resolved;
    let trust_class = match (item.trust_class, resolved.source_space) {
        (ContractTrustClass::Trusted, crate::contracts::ItemSpace::Bundle) => {
            crate::resolution::TrustClass::TrustedBundle
        }
        (ContractTrustClass::Trusted, crate::contracts::ItemSpace::Project) => {
            crate::resolution::TrustClass::TrustedProject
        }
        (ContractTrustClass::Trusted, crate::contracts::ItemSpace::Node) => {
            crate::resolution::TrustClass::TrustedNode
        }
        (ContractTrustClass::Untrusted, _) => crate::resolution::TrustClass::UntrustedProject,
        (ContractTrustClass::Unsigned, _) => crate::resolution::TrustClass::Unsigned,
    };
    crate::contracts::PlanTrustAuthority {
        requested_id: canonical_ref.to_owned(),
        canonical_ref: canonical_ref.to_owned(),
        source_space: resolved.source_space,
        trust_class,
        signer_fingerprint: resolved
            .signature_header
            .as_ref()
            .map(|header| header.signer_fingerprint.clone()),
        content_hash: resolved.content_hash.clone(),
        raw_content_digest: resolved.raw_content_digest.clone(),
    }
}

// ── Tests ───────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contracts::*;
    use crate::kind_registry::KindRegistry;
    use crate::resolution::TrustClass as ResolutionTrustClass;
    use crate::trust::{TrustStore, TrustedSigner};
    use lillux::crypto::Ed25519SigningKey;
    use serde_json::json;
    use std::fs;
    use std::path::Path;

    #[test]
    fn retained_bundle_bytes_receive_full_current_manifest_validation() {
        let key = test_signing_key();
        let fingerprint = lillux::crypto::fingerprint(&key.public_key());
        let valid = lillux::signature::sign_content_at(
            "name: codex\nversion: 1.0.0\nprovides_kinds: []\nrequires_kinds: []\n",
            &key,
            "#",
            None,
            "2026-09-29T00:00:00Z",
        );
        let identity = verify_retained_signed_bundle_manifest_bytes(
            valid.as_bytes(),
            "codex",
            &fingerprint,
            &key.public_key(),
        )
        .unwrap();
        assert_eq!(identity.name, "codex");

        let incomplete = lillux::signature::sign_content_at(
            "name: codex\nversion: 1.0.0\n",
            &key,
            "#",
            None,
            "2026-09-29T00:00:00Z",
        );
        assert!(
            verify_retained_signed_bundle_manifest_bytes(
                incomplete.as_bytes(),
                "codex",
                &fingerprint,
                &key.public_key(),
            )
            .is_err()
        );
    }

    #[test]
    fn runtime_bundle_manifest_reads_declared_bundle_requirements() {
        let key = test_signing_key();
        let fingerprint = lillux::crypto::fingerprint(&key.public_key());
        let declared = lillux::signature::sign_content_at(
            "name: needy\nversion: 1.0.0\nprovides_kinds: []\nrequires_kinds: []\nrequires_bundles:\n  - name: alpha\n    version: ^1.2\n  - name: beta\n    version: 2.0.0\n",
            &key,
            "#",
            None,
            "2026-09-29T00:00:00Z",
        );
        let identity = verify_retained_signed_bundle_manifest_bytes(
            declared.as_bytes(),
            "needy",
            &fingerprint,
            &key.public_key(),
        )
        .unwrap();
        assert_eq!(identity.name, "needy");

        let unsorted = lillux::signature::sign_content_at(
            "name: needy\nversion: 1.0.0\nprovides_kinds: []\nrequires_kinds: []\nrequires_bundles:\n  - name: beta\n    version: 2.0.0\n  - name: alpha\n    version: ^1.2\n",
            &key,
            "#",
            None,
            "2026-09-29T00:00:00Z",
        );
        let error = verify_retained_signed_bundle_manifest_bytes(
            unsorted.as_bytes(),
            "needy",
            &fingerprint,
            &key.public_key(),
        )
        .unwrap_err();
        assert!(
            error.to_string().contains("invalid requires_bundles"),
            "{error}"
        );
    }

    #[test]
    fn widen_trusted_bundle_stays_trusted_bundle() {
        assert_eq!(
            widen_root_trust_class(ContractTrustClass::Trusted, ItemSpace::Bundle),
            ResolutionTrustClass::TrustedBundle
        );
    }

    #[test]
    fn widen_trusted_project_demotes_to_trusted_project() {
        assert_eq!(
            widen_root_trust_class(ContractTrustClass::Trusted, ItemSpace::Project),
            ResolutionTrustClass::TrustedProject
        );
    }

    #[test]
    fn widen_untrusted_any_space_is_untrusted_projectspace() {
        for space in [ItemSpace::Bundle, ItemSpace::Project] {
            assert_eq!(
                widen_root_trust_class(ContractTrustClass::Untrusted, space),
                ResolutionTrustClass::UntrustedProject,
                "untrusted in {space:?} should widen to UntrustedProject"
            );
        }
    }

    #[test]
    fn widen_unsigned_any_space_is_unsigned() {
        for space in [ItemSpace::Bundle, ItemSpace::Project] {
            assert_eq!(
                widen_root_trust_class(ContractTrustClass::Unsigned, space),
                ResolutionTrustClass::Unsigned,
                "unsigned in {space:?} should widen to Unsigned"
            );
        }
    }

    #[test]
    fn runtime_bundle_generation_rejects_a_replayed_manifest_name() {
        let parent = tempdir();
        let bundle_root = parent.join("runtime-bundle");
        fs::create_dir_all(bundle_root.join(crate::AI_DIR)).unwrap();
        let body = "name: other-bundle\nversion: 1.0.0\nprovides_kinds: []\nrequires_kinds: []\n";
        let signed = lillux::signature::sign_content(body, &test_signing_key(), "#", None);
        fs::write(
            bundle_root.join(crate::AI_DIR).join("manifest.yaml"),
            signed,
        )
        .unwrap();

        let error =
            verify_bundle_source_manifest_identity(&bundle_root, "runtime-bundle", &test_ts())
                .unwrap_err();
        assert!(error.to_string().contains("manifest identity mismatch"));
    }

    #[test]
    fn runtime_bundle_generation_rejects_invalid_runtime_authority() {
        let parent = tempdir();
        let bundle_root = parent.join("runtime-bundle");
        fs::create_dir_all(bundle_root.join(crate::AI_DIR)).unwrap();
        let body = "name: runtime-bundle\nversion: 1.0.0\nprovides_kinds: []\nrequires_kinds: []\nruntime_authority:\n  bundle_events:\n    - event_kind: events\n      operations: []\n";
        let signed = lillux::signature::sign_content(body, &test_signing_key(), "#", None);
        fs::write(
            bundle_root.join(crate::AI_DIR).join("manifest.yaml"),
            signed,
        )
        .unwrap();

        let error =
            verify_bundle_source_manifest_identity(&bundle_root, "runtime-bundle", &test_ts())
                .unwrap_err();
        assert!(error.to_string().contains("invalid runtime_authority"));
    }

    #[test]
    fn runtime_bundle_generation_accepts_project_snapshot_authority() {
        let parent = tempdir();
        let bundle_root = parent.join("runtime-bundle");
        fs::create_dir_all(bundle_root.join(crate::AI_DIR)).unwrap();
        let body = "name: runtime-bundle\nversion: 1.0.0\nprovides_kinds: []\nrequires_kinds: []\nruntime_authority:\n  project_snapshots: [status, create]\n";
        let signed = lillux::signature::sign_content(body, &test_signing_key(), "#", None);
        fs::write(
            bundle_root.join(crate::AI_DIR).join("manifest.yaml"),
            &signed,
        )
        .unwrap();

        verify_bundle_source_manifest_identity(&bundle_root, "runtime-bundle", &test_ts()).unwrap();
        let captured =
            capture_signed_bundle_source_manifest(&bundle_root, "runtime-bundle", &test_ts())
                .unwrap();
        assert_eq!(captured.identity.name, "runtime-bundle");
        assert_eq!(
            captured.identity.body_digest,
            lillux::sha256_hex(body.as_bytes())
        );
        assert_eq!(captured.signed_bytes, signed.as_bytes());
    }

    #[test]
    fn runtime_bundle_manifest_capture_refuses_oversize_signed_source() {
        let parent = tempdir();
        let bundle_root = parent.join("runtime-bundle");
        fs::create_dir_all(bundle_root.join(crate::AI_DIR)).unwrap();
        let body = format!(
            "name: runtime-bundle\nversion: 1.0.0\nprovides_kinds: []\nrequires_kinds: []\ndescription: {}\n",
            "x".repeat(crate::config_loading::MAX_BUNDLE_MANIFEST_BYTES as usize)
        );
        let signed = lillux::signature::sign_content(&body, &test_signing_key(), "#", None);
        fs::write(
            bundle_root.join(crate::AI_DIR).join("manifest.yaml"),
            signed,
        )
        .unwrap();
        let error =
            capture_signed_bundle_source_manifest(&bundle_root, "runtime-bundle", &test_ts())
                .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("read runtime source-bundle manifest"),
            "unexpected oversized-manifest error: {error}"
        );
    }

    #[test]
    fn runtime_bundle_generation_rejects_duplicate_isolation_backend_ids() {
        let parent = tempdir();
        let bundle_root = parent.join("runtime-bundle");
        fs::create_dir_all(bundle_root.join(crate::AI_DIR)).unwrap();
        let backend = format!(
            "  - id: linux\n    protocol: {}\n    targets: [x86_64-unknown-linux-gnu]\n    adapter: adapter\n    artifacts: {{}}\n    capabilities: [filesystem.private_root]\n",
            ryeos_isolation_protocol::ISOLATION_ADAPTER_PROTOCOL
        );
        let body = format!(
            "name: runtime-bundle\nversion: 1.0.0\nprovides_kinds: []\nrequires_kinds: []\nisolation_backends:\n{backend}{backend}"
        );
        let signed = lillux::signature::sign_content(&body, &test_signing_key(), "#", None);
        fs::write(
            bundle_root.join(crate::AI_DIR).join("manifest.yaml"),
            signed,
        )
        .unwrap();

        let error =
            verify_bundle_source_manifest_identity(&bundle_root, "runtime-bundle", &test_ts())
                .unwrap_err();
        assert!(error.to_string().contains("duplicate isolation backend id"));
    }

    #[test]
    fn runtime_bundle_generation_accepts_closed_external_execution_declarations() {
        let parent = tempdir();
        let bundle_root = parent.join("runtime-bundle");
        fs::create_dir_all(bundle_root.join(crate::AI_DIR)).unwrap();
        let target = lillux::platform::current_binary_target().unwrap();
        let body = format!(
            "name: runtime-bundle\nversion: 1.0.0\nprovides_kinds: []\nrequires_kinds: []\nuses_kinds: []\nexternal_lifecycle_adapters:\n  - id: synthetic-local\n    protocol: ryeos.external-execution.lifecycle-adapter.v4\n    targets: [{target}]\n    adapter: adapter\n    supervisor: supervisor\n    launcher: launcher\n    provider_spec:\n      path: lifecycle/provider.json\n      sha256: '{}'\n    settings_schema_digest: '{}'\n    capabilities: [exact_allocation_reconciliation, authoritative_no_occurrence, exact_activation_reconciliation, idempotent_termination, exact_terminal_observation]\nexternal_providers:\n  - id: codex-hosted\n    protocol: ryeos.external-execution.provider-declaration.v2\n    qualification_request_binding_protocol: null\n    targets: [{target}]\n    connector: connector\n    connector_descendants: contained\n    configuration_adapter: configuration\n    configuration_destination: environments.toml\n",
            "f".repeat(64),
            "9".repeat(64)
        );
        let signed = lillux::signature::sign_content(&body, &test_signing_key(), "#", None);
        fs::write(
            bundle_root.join(crate::AI_DIR).join("manifest.yaml"),
            signed,
        )
        .unwrap();

        verify_bundle_source_manifest_identity(&bundle_root, "runtime-bundle", &test_ts()).unwrap();
    }

    #[test]
    fn runtime_bundle_generation_rejects_duplicate_external_provider_ids() {
        let parent = tempdir();
        let bundle_root = parent.join("runtime-bundle");
        fs::create_dir_all(bundle_root.join(crate::AI_DIR)).unwrap();
        let target = lillux::platform::current_binary_target().unwrap();
        let provider = format!(
            "  - id: codex-hosted\n    protocol: ryeos.external-execution.provider-declaration.v2\n    qualification_request_binding_protocol: null\n    targets: [{target}]\n    connector: connector\n    connector_descendants: contained\n    configuration_adapter: configuration\n    configuration_destination: environments.toml\n"
        );
        let body = format!(
            "name: runtime-bundle\nversion: 1.0.0\nprovides_kinds: []\nrequires_kinds: []\nexternal_providers:\n{provider}{provider}"
        );
        let signed = lillux::signature::sign_content(&body, &test_signing_key(), "#", None);
        fs::write(
            bundle_root.join(crate::AI_DIR).join("manifest.yaml"),
            signed,
        )
        .unwrap();

        let error =
            verify_bundle_source_manifest_identity(&bundle_root, "runtime-bundle", &test_ts())
                .unwrap_err();
        assert!(error.to_string().contains("duplicate external provider id"));
    }

    const AI_DIR: &str = crate::AI_DIR;

    fn tempdir() -> PathBuf {
        use std::time::SystemTime;
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .subsec_nanos() as u64;
        let dir =
            std::env::temp_dir().join(format!("rye_plan_test_{}_{}", std::process::id(), nanos));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn test_ts() -> TrustStore {
        let sk = test_signing_key();
        let vk = sk.public_key();
        let fp = crate::trust::compute_fingerprint(&vk);
        TrustStore::from_signers(vec![crate::trust::TrustedSigner {
            fingerprint: fp,
            verifying_key: vk,
            label: None,
        }])
    }

    fn test_signing_key() -> Ed25519SigningKey {
        Ed25519SigningKey::from_seed(&[42u8; 32])
    }

    fn sign_yaml(yaml: &str) -> String {
        let yaml_owned = if yaml.contains("composed_value_contract") {
            yaml.to_string()
        } else {
            {
                let with_contract = format!(
                    "{yaml}composed_value_contract:\n  root_type: mapping\n  required: {{}}\n"
                );
                if with_contract.contains("composer:") {
                    with_contract
                } else {
                    format!("{with_contract}composer: handler:ryeos/core/identity\n")
                }
            }
        };
        let yaml_owned = if yaml_owned.contains("effective_trust:") {
            yaml_owned
        } else {
            format!("{yaml_owned}effective_trust:\n  include_references: false\n")
        };
        let yaml_owned = if yaml_owned.contains("resolution:") {
            yaml_owned
        } else {
            format!("{yaml_owned}resolution: []\n")
        };
        lillux::signature::sign_content(&yaml_owned, &test_signing_key(), "#", None)
    }

    const TOOL_SCHEMA_YAML: &str = "\
location:
  directory: tools
execution:
  aliases:
    \"@subprocess\": \"tool:ryeos/core/subprocess/execute\"
formats:
  - extensions: [\".py\"]
    parser: parser:ryeos/core/python/tool-header
    signature:
      prefix: \"#\"
      after_shebang: true
  - extensions: [\".yaml\", \".yml\"]
    parser: parser:ryeos/core/yaml/yaml
    signature:
      prefix: \"#\"
runtime:
  handlers:
    - type: config
    - type: env_config
  ignored_keys:
    - version
    - category
    - description
    - required_secrets
    - name
    - executor_id
metadata:
  rules:
    executor_id:
      from: path
      key: executor_id
";

    fn write_tool_schema(kinds_dir: &Path) {
        let dir = kinds_dir.join("tool");
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("tool.kind-schema.yaml"),
            sign_yaml(TOOL_SCHEMA_YAML),
        )
        .unwrap();
    }

    fn make_verified_item(
        canonical_ref: &str,
        kind: &str,
        source_path: PathBuf,
        executor_id: Option<&str>,
        project_dir: Option<PathBuf>,
    ) -> VerifiedItem {
        use crate::contracts::{
            ItemMetadata, ResolvedItem, ResolvedSourceFormat, SignatureEnvelope,
        };

        let metadata = ItemMetadata {
            executor_id: executor_id.map(String::from),
            ..Default::default()
        };
        let content = fs::read_to_string(&source_path).unwrap();
        let content_hash = crate::item_resolution::content_hash(&content);

        let resolved = ResolvedItem {
            logical_project: LogicalProject::Absent(
                crate::contracts::LogicalProjectAbsence::NotRegistered,
            ),
            canonical_ref: CanonicalRef::parse(canonical_ref).unwrap(),
            kind: kind.to_string(),
            source_path,
            source_space: ItemSpace::Project,
            source_root: crate::contracts::ItemSourceRoot::Project,
            resolved_from: "test".to_string(),
            shadowed: vec![],
            probed_absent: vec![],
            materialized_project_root: project_dir,
            subject_resolution_authority: crate::contracts::SubjectResolutionAuthority::LiveFs,
            raw_content_digest: content_hash.clone(),
            content_hash,
            signature_header: None,
            source_format: ResolvedSourceFormat {
                extension: ".py".to_string(),
                parser: "parser:ryeos/core/python/tool-header".to_string(),
                signature: SignatureEnvelope {
                    prefix: "#".to_string(),
                    suffix: None,
                    after_shebang: false,
                },
            },
            metadata,
        };

        VerifiedItem {
            resolved,
            trust_class: ContractTrustClass::Trusted,
            signer: None,
            pinned_version: None,
        }
    }

    fn test_plan_context(project_dir: Option<PathBuf>) -> PlanContext {
        let subject_resolution_authority = if project_dir.is_some() {
            crate::contracts::SubjectResolutionAuthority::LiveFs
        } else {
            crate::contracts::SubjectResolutionAuthority::Projectless
        };
        PlanContext {
            logical_project: crate::contracts::unestablished_project(&subject_resolution_authority),
            requested_by: EffectivePrincipal::Local(Principal {
                fingerprint: "fp:test".into(),
                scopes: vec!["execute".into()],
            }),
            project_context: match project_dir {
                Some(p) => ProjectContext::LocalPath { path: p },
                None => ProjectContext::None,
            },
            subject_resolution_authority,
            current_site_id: "site:test".into(),
            origin_site_id: "site:test".into(),
            execution_hints: ExecutionHints::default(),
            scheduled_fire: None,
            validate_only: false,
        }
    }

    // ── Helper: write a tool with a ryeos-tool header on disk ──────────

    fn write_chain_tool(dir: &Path, name: &str, executor_id: Option<&str>) -> PathBuf {
        let tool_dir = dir.join(AI_DIR).join("tools");
        let parts: Vec<&str> = name.split('/').collect();
        let mut d = tool_dir.clone();
        for part in &parts[..parts.len().saturating_sub(1)] {
            d = d.join(part);
        }
        fs::create_dir_all(&d).unwrap();
        let file_path = d.join(format!("{}.py", parts.last().unwrap()));
        let content = match executor_id {
            Some(id) => format!("# ryeos-tool:\n#   executor_id: \"{id}\"\n"),
            None => "# ryeos-tool:\n#   note: terminal — no executor_id\n".to_string(),
        };
        fs::write(&file_path, &content).unwrap();
        file_path
    }

    // ── Helper: write a terminal tool with config (executor_id: null) ────

    fn write_terminal_with_config(dir: &Path, name: &str) -> PathBuf {
        let tool_dir = dir.join(AI_DIR).join("tools");
        let parts: Vec<&str> = name.split('/').collect();
        let mut d = tool_dir.clone();
        for part in &parts[..parts.len().saturating_sub(1)] {
            d = d.join(part);
        }
        fs::create_dir_all(&d).unwrap();
        let file_path = d.join(format!("{}.yaml", parts.last().unwrap()));
        let content = "\
executor_id: null
config:
  command: /bin/sh
  args: [\"-c\", \"${tool_path}\"]
  timeout_secs: 300
";
        fs::write(&file_path, content).unwrap();
        file_path
    }

    // ── Helper: write a terminal tool (executor_id: null, no config) ────

    fn write_terminal(dir: &Path, name: &str) -> PathBuf {
        let tool_dir = dir.join(AI_DIR).join("tools");
        let parts: Vec<&str> = name.split('/').collect();
        let mut d = tool_dir.clone();
        for part in &parts[..parts.len().saturating_sub(1)] {
            d = d.join(part);
        }
        fs::create_dir_all(&d).unwrap();
        let file_path = d.join(format!("{}.yaml", parts.last().unwrap()));
        let content = "executor_id: null\n";
        fs::write(&file_path, content).unwrap();
        file_path
    }

    #[test]
    fn signed_tool_plan_replaces_spoofed_strict_project_config_and_requires_authority() {
        crate::skip_without_live_bundles!();
        let project = tempfile::tempdir().unwrap();
        let schemas = tempfile::tempdir().unwrap();
        let installed = tempfile::tempdir().unwrap();
        let trust = test_ts();
        let tool_schema = TOOL_SCHEMA_YAML.replace(
            "    - type: env_config",
            "    - type: env_config\n    - type: config_resolve",
        );
        let schema_dir = schemas.path().join("tool");
        fs::create_dir_all(&schema_dir).unwrap();
        fs::write(
            schema_dir.join("tool.kind-schema.yaml"),
            sign_yaml(&tool_schema),
        )
        .unwrap();
        let kinds = KindRegistry::load_base(&[schemas.path().to_path_buf()], &trust).unwrap();
        let parsers = crate::parsers::test_helpers::dispatcher_with_canonical_bundle_descriptors();
        let manifest =
            "name: bundle-release\nversion: 0.1.0\nprovides_kinds: []\nrequires_kinds: []\n";
        let sign =
            |body: &str| lillux::signature::sign_content(body, &test_signing_key(), "#", None);
        let installed_manifest = installed.path().join(".ryeos/manifest.yaml");
        fs::create_dir_all(installed_manifest.parent().unwrap()).unwrap();
        fs::write(&installed_manifest, sign(manifest)).unwrap();
        let source_manifest = project
            .path()
            .join("bundles/bundle-release/.ryeos/manifest.yaml");
        fs::create_dir_all(source_manifest.parent().unwrap()).unwrap();
        fs::write(&source_manifest, sign(manifest)).unwrap();
        let config_path =
            "bundles/bundle-release/.ryeos/config/bundle-release/payload-ownership.yaml";
        let config = project.path().join(config_path);
        fs::create_dir_all(config.parent().unwrap()).unwrap();
        fs::write(config, sign("purpose: authentic\n")).unwrap();

        let terminal = write_terminal(project.path(), "ryeos/core/subprocess/execute");
        fs::write(
            terminal,
            "executor_id: null\nconfig:\n  command: /bin/sh\n  input_data: \"${params_json}\"\n",
        )
        .unwrap();
        let tool = project.path().join(".ryeos/tools/release.yaml");
        fs::create_dir_all(tool.parent().unwrap()).unwrap();
        let body = format!(
            "executor_id: \"@subprocess\"\nconfig_resolve:\n  type: strict_signed_project_bundle\n  bundle_name: bundle-release\n  config_path: {config_path}\n"
        );
        let signed_tool = sign(&body);
        fs::write(&tool, &signed_tool).unwrap();
        let mut resolved = make_verified_item(
            "tool:release",
            "tool",
            tool,
            Some("@subprocess"),
            Some(project.path().to_path_buf()),
        )
        .resolved;
        resolved.raw_content_digest = crate::item_resolution::content_hash(&body);
        resolved.signature_header = crate::item_resolution::parse_signature_header(
            &signed_tool,
            &SignatureEnvelope {
                prefix: "#".into(),
                suffix: None,
                after_shebang: false,
            },
        );
        resolved.source_format = ResolvedSourceFormat {
            extension: ".yaml".into(),
            parser: "parser:ryeos/core/yaml/yaml".into(),
            signature: SignatureEnvelope {
                prefix: "#".into(),
                suffix: None,
                after_shebang: false,
            },
        };
        let item = crate::trust::verify_resolved_item(resolved, &trust).unwrap();
        assert_eq!(item.trust_class, ContractTrustClass::Trusted);
        let roots = ResolutionRoots::from_registered(
            Some(project.path().to_path_buf()),
            &[crate::item_resolution::RegisteredBundleRoot {
                owned_namespaces: Vec::new(),
                name: "bundle-release".into(),
                canonical_root: installed.path().to_path_buf(),
            }],
            LogicalProject::Absent(crate::contracts::LogicalProjectAbsence::NotRegistered),
        );
        let context = test_plan_context(Some(project.path().to_path_buf()));
        let caller = json!({"resolved_config":{"forged":true},"release_input":{}});
        let pinned = lillux::PinnedDirectory::open(project.path())
            .unwrap()
            .unwrap();
        let build = |authority| {
            build_plan(BuildPlanInput {
                item: &item,
                root_source: None,
                parameters: &caller,
                hints: &ExecutionHints::default(),
                ctx: &context,
                kinds: &kinds,
                parsers: &parsers,
                roots: &roots,
                registry_fingerprint: "fp:test",
                trust_store: &trust,
                node_trust_store: &trust,
                host_env: &HostEnvBindings::default(),
                filesystem_authority_ceiling:
                    crate::isolation::IsolationFilesystemAuthorityCeiling::NodePolicy,
                selected_protocol: None,
                project_authority: authority,
                sealed_content: None,
            })
        };
        let denied = build(None).unwrap_err().to_string();
        assert!(
            denied.contains("admitted project-content authority"),
            "{denied}"
        );
        let plan = build(Some((project.path(), &pinned))).unwrap();
        let PlanNode::DispatchSubprocess { spec, .. } = &plan.nodes[0] else {
            panic!("signed Tool did not build a subprocess plan");
        };
        let Some(crate::contracts::PlanStdin::RuntimeParameters { parameters, .. }) = &spec.stdin
        else {
            panic!("signed Tool did not receive typed runtime parameters");
        };
        assert_eq!(
            parameters["resolved_config"]["value"]["purpose"],
            "authentic"
        );
        assert_eq!(
            parameters["resolved_config"]["source"]["bundle_name"],
            "bundle-release"
        );
        assert!(parameters["resolved_config"].get("forged").is_none());
        assert_eq!(parameters["release_input"], json!({}));
    }

    // ── Test: chain walks to terminal with executor_id null ─────────────

    #[test]
    fn bundled_tool_endpoint_is_projected_without_resource_or_routing_hints() {
        crate::skip_without_live_bundles!();
        use crate::contracts::ExecutionEndpointRequirement;

        let project = tempfile::tempdir().unwrap();
        let schemas = tempfile::tempdir().unwrap();
        let ts = test_ts();
        let tool_schema = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../bundles/core/.ryeos/node/engine/kinds/tool/tool.kind-schema.yaml"
        ));
        let tool_schema = tool_schema
            .lines()
            .filter(|line| !line.starts_with("# ryeos:signed:"))
            .collect::<Vec<_>>()
            .join("\n");
        let schema_dir = schemas.path().join("tool");
        fs::create_dir(&schema_dir).unwrap();
        fs::write(
            schema_dir.join("tool.kind-schema.yaml"),
            sign_yaml(&tool_schema),
        )
        .unwrap();
        let kinds = KindRegistry::load_base(&[schemas.path().to_path_buf()], &ts).unwrap();
        let parsers = crate::parsers::test_helpers::dispatcher_with_canonical_bundle_descriptors();
        write_terminal(project.path(), "ryeos/core/subprocess/execute");
        let tool_path = project.path().join(AI_DIR).join("tools/direct.yaml");
        let ctx = test_plan_context(Some(project.path().to_path_buf()));
        let roots = ResolutionRoots::from_flat(
            Some(project.path().join(AI_DIR)),
            vec![],
            LogicalProject::Absent(crate::contracts::LogicalProjectAbsence::NotRegistered),
        );
        for endpoint in [
            None,
            Some(ExecutionEndpointRequirement::Local {}),
            Some(ExecutionEndpointRequirement::External {
                binding_id: "farm-direct".into(),
                stdout_max_bytes: 1024,
                stderr_max_bytes: 2048,
            }),
        ] {
            let mut tool = json!({"executor_id":"@subprocess",
                "config":{"command":"/bin/echo","args":["fixture"]}});
            if let Some(endpoint) = &endpoint {
                tool["execution_endpoint"] = serde_json::to_value(endpoint).unwrap();
            }
            let shape = kinds
                .get("tool")
                .unwrap()
                .composed_value_contract
                .validate_instance(&tool);
            assert!(shape.errors.is_empty(), "{shape:?}");
            fs::write(&tool_path, serde_yaml::to_string(&tool).unwrap()).unwrap();
            let mut item = make_verified_item(
                "tool:direct",
                "tool",
                tool_path.clone(),
                Some("@subprocess"),
                Some(project.path().to_path_buf()),
            );
            item.resolved.source_format = ResolvedSourceFormat {
                extension: ".yaml".into(),
                parser: "parser:ryeos/core/yaml/yaml".into(),
                signature: SignatureEnvelope {
                    prefix: "#".into(),
                    suffix: None,
                    after_shebang: false,
                },
            };
            let plan = build_plan(BuildPlanInput {
                item: &item,
                root_source: None,
                parameters: &json!({}),
                hints: &ExecutionHints::default(),
                ctx: &ctx,
                kinds: &kinds,
                parsers: &parsers,
                roots: &roots,
                registry_fingerprint: "fp:test",
                trust_store: &ts,
                node_trust_store: &ts,
                host_env: &HostEnvBindings::default(),
                filesystem_authority_ceiling:
                    crate::isolation::IsolationFilesystemAuthorityCeiling::NodePolicy,
                selected_protocol: None,
                project_authority: None,
                sealed_content: None,
            })
            .unwrap();
            assert_eq!(
                plan.endpoint_requirement,
                endpoint.unwrap_or(ExecutionEndpointRequirement::Local {})
            );
            assert!(plan.external_endpoint_binding.is_none());
            assert!(plan.target_requirement.is_none());
            plan.validate_endpoint_for_planning().unwrap();
            let retained: ExecutionPlan =
                serde_json::from_value(serde_json::to_value(&plan).unwrap()).unwrap();
            assert_eq!(retained.endpoint_requirement, plan.endpoint_requirement);
            assert!(retained.external_endpoint_binding.is_none());
        }
    }

    #[test]
    fn bundled_worker_filesystem_ceiling_survives_preparation_and_retention() {
        crate::skip_without_live_bundles!();
        use crate::isolation::IsolationFilesystemAuthorityCeiling::{
            CapturedExecution, NodePolicy,
        };

        let project = tempfile::tempdir().unwrap();
        let schemas = tempfile::tempdir().unwrap();
        let ts = test_ts();
        write_tool_schema(schemas.path());
        // Exercise the actual signed kind's parser, composed contract and
        // runtime allowlist, rather than a fixture-only projection declaration.
        let worker_schema = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../bundles/core/.ryeos/node/engine/kinds/worker/worker.kind-schema.yaml"
        ));
        let worker_schema = worker_schema
            .lines()
            .filter(|line| !line.starts_with("# ryeos:signed:"))
            .collect::<Vec<_>>()
            .join("\n");
        let schema_dir = schemas.path().join("worker");
        fs::create_dir(&schema_dir).unwrap();
        fs::write(
            schema_dir.join("worker.kind-schema.yaml"),
            sign_yaml(&worker_schema),
        )
        .unwrap();
        let kinds = KindRegistry::load_base(&[schemas.path().to_path_buf()], &ts).unwrap();
        let parsers = crate::parsers::test_helpers::dispatcher_with_canonical_bundle_descriptors();
        write_terminal(project.path(), "ryeos/core/subprocess/execute");
        let worker_dir = project.path().join(AI_DIR).join("workers/fixture");
        fs::create_dir_all(&worker_dir).unwrap();
        let worker_path = worker_dir.join("session.yaml");
        let ctx = test_plan_context(Some(project.path().to_path_buf()));
        let roots = ResolutionRoots::from_flat(
            Some(project.path().join(AI_DIR)),
            vec![],
            LogicalProject::Absent(crate::contracts::LogicalProjectAbsence::NotRegistered),
        );

        for (authored, expected) in [
            (None, NodePolicy),
            (Some("captured_execution"), CapturedExecution),
        ] {
            let mut worker = json!({
                "category": "fixture",
                "version": "1.0.0",
                "workload_profile": "worker:claude-code/portable",
                "executor_id": "@subprocess",
                "execution_protocol": "protocol:ryeos/core/structured_session",
                "supported_target": {"os": "linux", "arch": "x86_64", "resources": []},
                "source": {"root": "lib/session", "entry": "profile.json", "digest": "a".repeat(64)},
                "external_content": [],
                "external_product_slots": [],
                "config": {"command": "/bin/sh", "args": ["--version"]}
            });
            if let Some(authored) = authored {
                worker["filesystem_authority"] = json!(authored);
            }
            let shape = kinds
                .get("worker")
                .unwrap()
                .composed_value_contract
                .validate_instance(&worker);
            assert!(shape.errors.is_empty(), "{shape:?}");
            fs::write(&worker_path, serde_yaml::to_string(&worker).unwrap()).unwrap();
            let mut item = make_verified_item(
                "worker:fixture/session",
                "worker",
                worker_path.clone(),
                Some("@subprocess"),
                Some(project.path().to_path_buf()),
            );
            item.resolved.source_format = ResolvedSourceFormat {
                extension: ".yaml".to_owned(),
                parser: "parser:ryeos/core/yaml/yaml".to_owned(),
                signature: SignatureEnvelope {
                    prefix: "#".to_owned(),
                    suffix: None,
                    after_shebang: false,
                },
            };
            let plan = build_plan(BuildPlanInput {
                item: &item,
                root_source: None,
                parameters: &json!({}),
                hints: &ExecutionHints::default(),
                ctx: &ctx,
                kinds: &kinds,
                parsers: &parsers,
                roots: &roots,
                registry_fingerprint: "fp:test",
                trust_store: &ts,
                node_trust_store: &ts,
                host_env: &HostEnvBindings::default(),
                // runtime_workspace's protocol ceiling must not widen a
                // narrower ceiling authored by the worker itself.
                filesystem_authority_ceiling: NodePolicy,
                selected_protocol: None,
                project_authority: None,
                sealed_content: None,
            })
            .unwrap();
            assert_eq!(plan.filesystem_authority_ceiling, expected);
            assert_eq!(
                plan.filesystem_authority_ceiling.intersect(NodePolicy),
                expected
            );
            let retained: ExecutionPlan =
                serde_json::from_value(serde_json::to_value(&plan).unwrap()).unwrap();
            assert_eq!(retained.filesystem_authority_ceiling, expected);
        }
    }

    #[test]
    fn chain_walks_to_null_terminal() {
        crate::skip_without_live_bundles!();
        let project_dir = tempdir();
        let kinds_dir = tempdir();
        let ts = test_ts();
        write_tool_schema(&kinds_dir);

        let kinds = KindRegistry::load_base(&[kinds_dir], &ts).unwrap();
        let parsers = crate::parsers::test_helpers::dispatcher_with_canonical_bundle_descriptors();

        // Write chain: tool → @subprocess (alias → tool:ryeos/core/subprocess/execute, null terminal with config)
        let _term = write_terminal_with_config(&project_dir, "ryeos/core/subprocess/execute");
        let tool_path = write_chain_tool(&project_dir, "my_tool", Some("@subprocess"));

        let item = make_verified_item(
            "tool:my_tool",
            "tool",
            tool_path,
            Some("@subprocess"),
            Some(project_dir.clone()),
        );

        let mut ctx = test_plan_context(Some(project_dir.clone()));
        ctx.scheduled_fire = Some(
            crate::contracts::ScheduledFireContext::new(
                "campaign.nightly".to_owned(),
                "campaign.nightly@1700000000000".to_owned(),
                1_700_000_000_000,
                1_700_000_000_123,
                "normal".to_owned(),
                "a".repeat(64),
            )
            .unwrap(),
        );
        let roots = ResolutionRoots::from_flat(
            Some(project_dir.join(AI_DIR)),
            vec![],
            LogicalProject::Absent(crate::contracts::LogicalProjectAbsence::NotRegistered),
        );

        let plan = build_plan(BuildPlanInput {
            item: &item,
            root_source: None,
            parameters: &json!({"key": "value"}),
            hints: &ExecutionHints::default(),
            ctx: &ctx,
            kinds: &kinds,
            parsers: &parsers,
            roots: &roots,
            registry_fingerprint: "fp:test",
            trust_store: &ts,
            node_trust_store: &ts,
            host_env: &HostEnvBindings::default(),
            filesystem_authority_ceiling:
                crate::isolation::IsolationFilesystemAuthorityCeiling::NodePolicy,
            selected_protocol: None,
            project_authority: None,
            sealed_content: None,
        })
        .unwrap();

        assert_eq!(plan.root_ref, "tool:my_tool");
        // Chain should include @subprocess and the resolved terminal
        assert!(
            plan.executor_chain
                .iter()
                .any(|id| id.contains("subprocess"))
        );
        let PlanNode::DispatchSubprocess { spec, .. } = &plan.nodes[0] else {
            panic!("tool plan entrypoint must be a subprocess");
        };
        let execution_context: serde_json::Value = serde_json::from_str(
            spec.env
                .get("RYEOS_EXECUTION_CONTEXT")
                .expect("engine plan execution context"),
        )
        .unwrap();
        assert_eq!(
            execution_context["schedule"]["fire_id"],
            "campaign.nightly@1700000000000"
        );
        assert_eq!(
            spec.env_sources.get("RYEOS_EXECUTION_CONTEXT"),
            Some(&crate::contracts::RuntimeEnvSource::EnginePlan)
        );
    }

    // ── Test: a project-scoped signer owns a source scope only on the logical project ──

    #[test]
    fn source_scope_owner_scope_matches_the_logical_project_not_the_checkout() {
        crate::skip_without_live_bundles!();
        use crate::trust::{SignerRecord, SignerRole, SignerScope, SignerSpace, SignerStatus};

        let checkout = tempdir();
        let kinds_dir = tempdir();
        let kinds = {
            write_tool_schema(&kinds_dir);
            KindRegistry::load_base(&[kinds_dir], &test_ts()).unwrap()
        };
        let parsers = crate::parsers::test_helpers::dispatcher_with_canonical_bundle_descriptors();

        // A chain terminal that declares a source scope, signed by a key that
        // is scoped to one registered project that is not the checkout path.
        let logical: ryeos_state::project_identity::ProjectIdentity =
            format!("pid:v1:{}/registered-project", "a".repeat(64))
                .parse()
                .unwrap();
        let author = Ed25519SigningKey::from_seed(&[43u8; 32]);
        let node_key = Ed25519SigningKey::from_seed(&[44u8; 32]).public_key();
        let mut record = SignerRecord::new(
            &author.public_key(),
            "project-author",
            SignerRole::ProjectAuthor,
            SignerScope {
                spaces: vec![SignerSpace::Project],
                kinds: vec!["*".to_string()],
                projects: vec![logical.to_string().parse().unwrap()],
            },
            SignerStatus::Active,
        );
        record.event = "e".repeat(64);
        let store = TrustStore::from_registry(node_key, vec![record]).unwrap();

        let tool_dir = checkout.join(AI_DIR).join("tools/ryeos/test");
        fs::create_dir_all(&tool_dir).unwrap();
        let terminal = tool_dir.join("scoped.yaml");
        fs::write(
            &terminal,
            lillux::signature::sign_content(
                "executor_id: null\nsource_scope:\n  location: item_directory\n  load_roots: [item_directory]\n  materialization: read_only\n",
                &author,
                "#",
                None,
            ),
        )
        .unwrap();

        let resolve = |roots: &ResolutionRoots| {
            resolve_executor_source_policy(
                "tool:ryeos/test/scoped",
                &terminal,
                "tool",
                &kinds,
                &parsers,
                roots,
                &store,
                &store,
                None,
            )
        };

        // The materialized checkout is judged when no logical project is
        // stated: the signer is out of scope and owns nothing.
        let by_checkout = ResolutionRoots::from_flat(
            Some(checkout.join(AI_DIR)),
            vec![],
            LogicalProject::Absent(crate::contracts::LogicalProjectAbsence::NotRegistered),
        );
        let refusal = resolve(&by_checkout).unwrap_err().to_string();
        assert!(
            refusal.contains("source_scope owner is not signed by an admitted trusted principal"),
            "{refusal}"
        );

        // A logical project the signer's scope does not list admits nothing:
        // stating some other project is not a way in.
        let by_other = by_checkout
            .clone()
            .with_logical_project(LogicalProject::Stated(
                format!("pid:v1:{}/other-project", "a".repeat(64))
                    .parse()
                    .unwrap(),
            ));
        let refusal = resolve(&by_other).unwrap_err().to_string();
        assert!(
            refusal.contains("source_scope owner is not signed by an admitted trusted principal"),
            "{refusal}"
        );

        // Stating the logical project the scope lists admits the signer.
        let by_logical = by_checkout.with_logical_project(LogicalProject::Stated(logical));
        assert!(resolve(&by_logical).unwrap().is_some());
    }

    // ── Test: chain cycle detected ─────────────────────────────────────

    #[test]
    fn chain_cycle_detected() {
        crate::skip_without_live_bundles!();
        let project_dir = tempdir();
        let kinds_dir = tempdir();
        let ts = test_ts();
        write_tool_schema(&kinds_dir);

        let kinds = KindRegistry::load_base(&[kinds_dir], &ts).unwrap();
        let parsers = crate::parsers::test_helpers::dispatcher_with_canonical_bundle_descriptors();

        write_chain_tool(&project_dir, "a", Some("tool:b"));
        write_chain_tool(&project_dir, "b", Some("tool:a"));

        let item = make_verified_item(
            "tool:a",
            "tool",
            project_dir.join(AI_DIR).join("tools").join("a.py"),
            Some("tool:b"),
            Some(project_dir.clone()),
        );

        let ctx = test_plan_context(Some(project_dir.clone()));
        let roots = ResolutionRoots::from_flat(
            Some(project_dir.join(AI_DIR)),
            vec![],
            LogicalProject::Absent(crate::contracts::LogicalProjectAbsence::NotRegistered),
        );

        let err = build_plan(BuildPlanInput {
            item: &item,
            root_source: None,
            parameters: &json!(null),
            hints: &ExecutionHints::default(),
            ctx: &ctx,
            kinds: &kinds,
            parsers: &parsers,
            roots: &roots,
            registry_fingerprint: "fp:test",
            trust_store: &ts,
            node_trust_store: &ts,
            host_env: &HostEnvBindings::default(),
            filesystem_authority_ceiling:
                crate::isolation::IsolationFilesystemAuthorityCeiling::NodePolicy,
            selected_protocol: None,
            project_authority: None,
            sealed_content: None,
        })
        .unwrap_err();

        assert!(matches!(err, EngineError::CycleDetected { .. }));
    }

    // ── Test: @subprocess alias resolves ────────────────────────────────

    #[test]
    fn subprocess_alias_resolves() {
        let _project_dir = tempdir();
        let kinds_dir = tempdir();
        let ts = test_ts();
        write_tool_schema(&kinds_dir);

        let kinds = KindRegistry::load_base(&[kinds_dir], &ts).unwrap();

        // Verify the alias is loaded
        let tool_schema = kinds.get("tool").unwrap();
        assert_eq!(
            tool_schema
                .execution
                .as_ref()
                .and_then(|e| e.aliases.get("@subprocess"))
                .map(|s| s.as_str()),
            Some("tool:ryeos/core/subprocess/execute")
        );
        assert!(tool_schema.is_executable());
    }

    // ── Test: unknown alias errors ──────────────────────────────────────

    #[test]
    fn unknown_alias_errors() {
        crate::skip_without_live_bundles!();
        let project_dir = tempdir();
        let kinds_dir = tempdir();
        let ts = test_ts();
        write_tool_schema(&kinds_dir);

        let kinds = KindRegistry::load_base(&[kinds_dir], &ts).unwrap();
        let parsers = crate::parsers::test_helpers::dispatcher_with_canonical_bundle_descriptors();

        // Tool points to @nonexistent alias
        let tool_path = write_chain_tool(&project_dir, "my_tool", Some("@nonexistent"));

        let item = make_verified_item(
            "tool:my_tool",
            "tool",
            tool_path,
            Some("@nonexistent"),
            Some(project_dir.clone()),
        );

        let ctx = test_plan_context(Some(project_dir.clone()));
        let roots = ResolutionRoots::from_flat(
            Some(project_dir.join(AI_DIR)),
            vec![],
            LogicalProject::Absent(crate::contracts::LogicalProjectAbsence::NotRegistered),
        );

        let err = build_plan(BuildPlanInput {
            item: &item,
            root_source: None,
            parameters: &json!(null),
            hints: &ExecutionHints::default(),
            ctx: &ctx,
            kinds: &kinds,
            parsers: &parsers,
            roots: &roots,
            registry_fingerprint: "fp:test",
            trust_store: &ts,
            node_trust_store: &ts,
            host_env: &HostEnvBindings::default(),
            filesystem_authority_ceiling:
                crate::isolation::IsolationFilesystemAuthorityCeiling::NodePolicy,
            selected_protocol: None,
            project_authority: None,
            sealed_content: None,
        })
        .unwrap_err();

        assert!(
            matches!(err, EngineError::UnknownAlias { .. }),
            "expected UnknownAlias, got: {err:?}"
        );
    }

    // ── Test: no executor_id fails ──────────────────────────────────────

    #[test]
    fn no_executor_id_fails() {
        crate::skip_without_live_bundles!();
        let project_dir = tempdir();
        let kinds_dir = tempdir();
        let ts = test_ts();
        write_tool_schema(&kinds_dir);
        let kinds = KindRegistry::load_base(&[kinds_dir], &ts).unwrap();
        let parsers = crate::parsers::test_helpers::dispatcher_with_canonical_bundle_descriptors();
        let tool_path = write_chain_tool(&project_dir, "my_tool", None);

        let item = make_verified_item(
            "tool:my_tool",
            "tool",
            tool_path,
            None,
            Some(project_dir.clone()),
        );

        let ctx = test_plan_context(Some(project_dir.clone()));
        let roots = ResolutionRoots::from_flat(
            Some(project_dir.join(AI_DIR)),
            vec![],
            LogicalProject::Absent(crate::contracts::LogicalProjectAbsence::NotRegistered),
        );

        let err = build_plan(BuildPlanInput {
            item: &item,
            root_source: None,
            parameters: &json!(null),
            hints: &ExecutionHints::default(),
            ctx: &ctx,
            kinds: &kinds,
            parsers: &parsers,
            roots: &roots,
            registry_fingerprint: "fp:test",
            trust_store: &TrustStore::empty(),
            node_trust_store: &TrustStore::empty(),
            host_env: &HostEnvBindings::default(),
            filesystem_authority_ceiling:
                crate::isolation::IsolationFilesystemAuthorityCeiling::NodePolicy,
            selected_protocol: None,
            project_authority: None,
            sealed_content: None,
        })
        .unwrap_err();

        assert!(matches!(
            err,
            EngineError::RootExecutorMissingOrTerminal { .. }
        ));
        let msg = err.to_string();
        assert!(msg.contains("@subprocess"), "missing remediation: {msg}");
        assert!(msg.contains("config"), "missing config guidance: {msg}");
    }

    // ── Tests for template/interpreter primitives now live in the
    // `crate::runtime` module (handlers + helpers were moved there).
    // The plan_builder tests below cover the integrated path through
    // `compile_with_handlers`.

    use crate::runtime::{
        ChainIntermediate as RChainIntermediate, HostEnvBindings, RuntimeHandlerRegistry,
        compile_with_handlers,
    };

    fn empty_roots() -> ResolutionRoots {
        ResolutionRoots::from_flat(
            None,
            vec![],
            LogicalProject::Absent(LogicalProjectAbsence::Projectless),
        )
    }

    fn empty_kinds() -> KindRegistry {
        KindRegistry::empty()
    }

    #[test]
    fn logical_project_root_input_refuses_source_authority_or_noncanonical_path() {
        crate::skip_without_live_bundles!();
        let temp = tempfile::tempdir().unwrap();
        let source = write_chain_tool(temp.path(), "fixture", Some("@subprocess"));
        let mut item =
            make_verified_item("tool:fixture", "tool", source, Some("@subprocess"), None);
        item.resolved.source_space = ItemSpace::Bundle;
        item.resolved.source_root = crate::contracts::ItemSourceRoot::Bundle {
            name: "fixture".into(),
        };
        item.resolved.subject_resolution_authority =
            crate::contracts::SubjectResolutionAuthority::Projectless;
        let ctx = test_plan_context(None);
        let parsers = crate::parsers::test_helpers::dispatcher_with_canonical_bundle_descriptors();
        let kinds = empty_kinds();
        let trust = TrustStore::empty();
        let host_env = HostEnvBindings::default();
        let params = json!({});
        let hints = ExecutionHints::default();
        let check = |item: &VerifiedItem, ctx: &PlanContext, roots: &ResolutionRoots, logical| {
            validate_logical_project_root_input(
                &BuildPlanInput {
                    item,
                    ctx,
                    roots,
                    root_source: Some("captured bytes"),
                    parameters: &params,
                    hints: &hints,
                    kinds: &kinds,
                    parsers: &parsers,
                    registry_fingerprint: "fixture",
                    trust_store: &trust,
                    node_trust_store: &trust,
                    host_env: &host_env,
                    filesystem_authority_ceiling:
                        crate::isolation::IsolationFilesystemAuthorityCeiling::NodePolicy,
                    selected_protocol: None,
                    project_authority: None,
                    sealed_content: None,
                },
                logical,
            )
        };
        let roots = empty_roots();
        let logical = Path::new(ryeos_state::objects::ADMITTED_DIRECT_PROJECT_ROOT);
        check(&item, &ctx, &roots, None).unwrap();
        check(&item, &ctx, &roots, Some(logical)).unwrap();
        for invalid in ["/tmp/project", "/", "relative", "/__ryeos_project/../other"] {
            assert!(check(&item, &ctx, &roots, Some(Path::new(invalid))).is_err());
        }
        let slash = format!("{}/", logical.display());
        assert!(check(&item, &ctx, &roots, Some(Path::new(&slash))).is_err());
        let project_roots = ResolutionRoots::from_flat(
            Some(temp.path().join(AI_DIR)),
            vec![],
            LogicalProject::Absent(crate::contracts::LogicalProjectAbsence::NotRegistered),
        );
        assert!(check(&item, &ctx, &project_roots, Some(logical)).is_err());
        let local_ctx = test_plan_context(Some(temp.path().to_path_buf()));
        assert!(check(&item, &local_ctx, &roots, Some(logical)).is_err());
        item.resolved.materialized_project_root = Some(temp.path().to_path_buf());
        assert!(check(&item, &ctx, &roots, Some(logical)).is_err());
        item.resolved.materialized_project_root = None;
        item.resolved.source_space = ItemSpace::Project;
        assert!(check(&item, &ctx, &roots, Some(logical)).is_err());
    }

    fn ignored() -> Vec<String> {
        vec![
            "version".into(),
            "category".into(),
            "description".into(),
            "executor_id".into(),
        ]
    }

    fn live_kind_registry() -> KindRegistry {
        let trust = crate::test_support::live_trust_store();
        let roots: Vec<_> = std::iter::once(crate::test_support::core_bundle_root())
            .chain(crate::test_support::workflow_bundle_roots())
            .map(|root| root.join(crate::AI_DIR).join("node/engine/kinds"))
            .collect();
        KindRegistry::load_base(&roots, &trust).unwrap()
    }

    #[test]
    fn cross_kind_chain_uses_each_intermediate_runtime_policy() {
        crate::skip_without_live_bundles!();
        let config_block = json!({
            "command": "/bin/true",
            "args": [],
            "timeout_secs": 10
        });
        let intermediates = vec![
            RChainIntermediate {
                executor_id: "@subprocess".into(),
                resolved_ref: "worker:test/session".into(),
                kind: "worker".into(),
                source_path: PathBuf::from("/bundle/.ryeos/workers/test/session.yaml"),
                source_space: crate::contracts::ItemSpace::Project,
                source_root: crate::contracts::ItemSourceRoot::Search {
                    label: "test".to_owned(),
                },
                parsed: json!({
                    "category": "test",
                    "version": "1.0.0",
                    "executor_id": "@subprocess",
                    "external_content": [],
                    "config": config_block,
                }),
            },
            RChainIntermediate {
                executor_id: "terminal".into(),
                resolved_ref: "tool:ryeos/core/subprocess/execute".into(),
                kind: "tool".into(),
                source_path: PathBuf::from(
                    "/bundle/.ryeos/tools/ryeos/core/subprocess/execute.yaml",
                ),
                source_space: crate::contracts::ItemSpace::Project,
                source_root: crate::contracts::ItemSourceRoot::Search {
                    label: "test".to_owned(),
                },
                parsed: json!({
                    "category": "ryeos/core/subprocess",
                    "version": "1.0.0",
                    "executor_id": null,
                    "description": "terminal",
                    "terminal_executor": {"kind": "subprocess"},
                    "config_schema": {"type": "object"},
                }),
            },
        ];
        let registry = RuntimeHandlerRegistry::with_builtins();
        let parsers = crate::parsers::test_helpers::dispatcher_with_canonical_bundle_descriptors();
        let kinds = live_kind_registry();
        let trust = TrustStore::empty();
        let roots = empty_roots();
        let spec = compile_with_handlers(
            &intermediates,
            &PathBuf::from("/bundle/.ryeos/workers/test/session.yaml"),
            &["@subprocess".into(), "terminal".into()],
            &[],
            &registry,
            &json!(null),
            &HashMap::new(),
            &HostEnvBindings::default(),
            None,
            &parsers,
            &kinds,
            &trust,
            &trust,
            &roots,
            ResolutionTrustClass::TrustedBundle,
            None,
            None,
        )
        .unwrap();
        assert_eq!(spec.cmd, "/bin/true");
    }

    #[test]
    fn one_kind_cannot_borrow_another_kinds_ignored_keys() {
        crate::skip_without_live_bundles!();
        let intermediates = vec![RChainIntermediate {
            executor_id: "@subprocess".into(),
            resolved_ref: "worker:test/session".into(),
            kind: "worker".into(),
            source_path: PathBuf::from("/bundle/.ryeos/workers/test/session.yaml"),
            source_space: crate::contracts::ItemSpace::Project,
            source_root: crate::contracts::ItemSourceRoot::Search {
                label: "test".to_owned(),
            },
            parsed: json!({
                "category": "test",
                "version": "1.0.0",
                "executor_id": "@subprocess",
                "external_content": [],
                "config": {"command": "/bin/true"},
                "terminal_executor": {"kind": "subprocess"},
            }),
        }];
        let registry = RuntimeHandlerRegistry::with_builtins();
        let parsers = crate::parsers::test_helpers::dispatcher_with_canonical_bundle_descriptors();
        let kinds = live_kind_registry();
        let trust = TrustStore::empty();
        let roots = empty_roots();
        let error = compile_with_handlers(
            &intermediates,
            &PathBuf::from("/bundle/.ryeos/workers/test/session.yaml"),
            &["@subprocess".into()],
            &[],
            &registry,
            &json!(null),
            &HashMap::new(),
            &HostEnvBindings::default(),
            None,
            &parsers,
            &kinds,
            &trust,
            &trust,
            &roots,
            ResolutionTrustClass::TrustedBundle,
            None,
            None,
        )
        .unwrap_err();
        assert!(matches!(
            error,
            EngineError::UnknownRuntimeBlock { ref key, ref kind, .. }
                if key == "terminal_executor" && kind == "worker"
        ));
    }

    #[test]
    fn a_tool_declares_one_schema_key_and_any_other_is_refused() {
        crate::skip_without_live_bundles!();
        let kinds = live_kind_registry();
        let tool = kinds.get("tool").expect("tool kind");
        assert_eq!(tool.inventory_schema_keys, ["config_schema"]);
        let ignored = tool.runtime().expect("tool runtime").ignored_keys.clone();
        assert!(ignored.iter().any(|key| key == "config_schema"));
        for retired in ["input_schema", "parameters"] {
            assert!(!ignored.iter().any(|key| key == retired));
            let intermediates = vec![RChainIntermediate {
                executor_id: "test".into(),
                resolved_ref: "tool:test".into(),
                kind: "tool".into(),
                source_path: PathBuf::from("/test.yaml"),
                source_space: crate::contracts::ItemSpace::Project,
                source_root: crate::contracts::ItemSourceRoot::Search {
                    label: "test".to_owned(),
                },
                parsed: json!({
                    "config": {"command": "/bin/true", "timeout_secs": 1},
                    retired: {"type": "object"}
                }),
            }];
            let registry = RuntimeHandlerRegistry::with_builtins();
            let parsers =
                crate::parsers::test_helpers::dispatcher_with_canonical_bundle_descriptors();
            let ts = TrustStore::empty();
            let roots = empty_roots();
            let err = compile_with_handlers(
                &intermediates,
                &PathBuf::from("/t.py"),
                &["test".into()],
                &ignored,
                &registry,
                &json!(null),
                &HashMap::new(),
                &HostEnvBindings::default(),
                None,
                &parsers,
                &kinds,
                &ts,
                &ts,
                &roots,
                ResolutionTrustClass::TrustedBundle,
                None,
                None,
            )
            .unwrap_err();
            assert!(
                matches!(err, EngineError::UnknownRuntimeBlock { ref key, .. } if key == retired),
                "expected UnknownRuntimeBlock for `{retired}`, got: {err:?}",
            );
        }
    }

    // ── Test: no runtime config errors ──────────────────────────────────

    #[test]
    fn no_runtime_config_errors() {
        crate::skip_without_live_bundles!();
        let intermediates = vec![RChainIntermediate {
            executor_id: "test".into(),
            resolved_ref: "tool:test".into(),
            kind: "tool".into(),
            source_path: PathBuf::from("/test.py"),
            source_space: crate::contracts::ItemSpace::Project,
            source_root: crate::contracts::ItemSourceRoot::Search {
                label: "test".to_owned(),
            },
            parsed: json!({}),
        }];
        let registry = RuntimeHandlerRegistry::with_builtins();
        let parsers = crate::parsers::test_helpers::dispatcher_with_canonical_bundle_descriptors();
        let kinds = empty_kinds();
        let ts = TrustStore::empty();
        let roots = empty_roots();
        let err = compile_with_handlers(
            &intermediates,
            &PathBuf::from("/test.py"),
            &["test".into()],
            &ignored(),
            &registry,
            &json!(null),
            &HashMap::new(),
            &HostEnvBindings::default(),
            None,
            &parsers,
            &kinds,
            &ts,
            &ts,
            &roots,
            ResolutionTrustClass::TrustedBundle,
            None,
            None,
        )
        .unwrap_err();
        assert!(matches!(err, EngineError::NoRuntimeConfig { .. }));
    }

    // ── Test: multiple runtime configs error ────────────────────────────

    #[test]
    fn multiple_runtime_configs_error() {
        crate::skip_without_live_bundles!();
        let config_block = json!({
            "command": "python3",
            "args": ["${tool_path}"],
            "timeout_secs": 300
        });
        let intermediates = vec![
            RChainIntermediate {
                executor_id: "a".into(),
                resolved_ref: "tool:a".into(),
                kind: "tool".into(),
                source_path: PathBuf::from("/a.yaml"),
                source_space: crate::contracts::ItemSpace::Project,
                source_root: crate::contracts::ItemSourceRoot::Search {
                    label: "test".to_owned(),
                },
                parsed: json!({ "config": config_block }),
            },
            RChainIntermediate {
                executor_id: "b".into(),
                resolved_ref: "tool:b".into(),
                kind: "tool".into(),
                source_path: PathBuf::from("/b.yaml"),
                source_space: crate::contracts::ItemSpace::Project,
                source_root: crate::contracts::ItemSourceRoot::Search {
                    label: "test".to_owned(),
                },
                parsed: json!({ "config": config_block }),
            },
        ];
        let registry = RuntimeHandlerRegistry::with_builtins();
        let parsers = crate::parsers::test_helpers::dispatcher_with_canonical_bundle_descriptors();
        let kinds = empty_kinds();
        let ts = TrustStore::empty();
        let roots = empty_roots();
        let err = compile_with_handlers(
            &intermediates,
            &PathBuf::from("/test.py"),
            &["a".into(), "b".into()],
            &ignored(),
            &registry,
            &json!(null),
            &HashMap::new(),
            &HostEnvBindings::default(),
            None,
            &parsers,
            &kinds,
            &ts,
            &ts,
            &roots,
            ResolutionTrustClass::TrustedBundle,
            None,
            None,
        )
        .unwrap_err();
        // Cardinality::Singleton on RuntimeConfigHandler catches this
        // BEFORE dispatch — so we now see DuplicateSingletonBlock
        // instead of the older MultipleRuntimeConfigs (which is now
        // a defense-in-depth check inside the handler that would only
        // fire if cardinality enforcement was bypassed).
        assert!(
            matches!(err, EngineError::DuplicateSingletonBlock { ref key, .. } if key == "config"),
            "expected DuplicateSingletonBlock for `config`, got: {err:?}"
        );
    }

    // ── Test: reserved env key rejected ─────────────────────────────────

    #[test]
    fn reserved_env_key_rejected() {
        crate::skip_without_live_bundles!();
        let config_block = json!({
            "command": "/bin/echo",
            "args": [],
            "timeout_secs": 10,
            "env": { "RYEOS_THREAD_ID": "evil" }
        });
        let intermediates = vec![RChainIntermediate {
            executor_id: "test".into(),
            resolved_ref: "tool:test".into(),
            kind: "tool".into(),
            source_path: PathBuf::from("/test.yaml"),
            source_space: crate::contracts::ItemSpace::Project,
            source_root: crate::contracts::ItemSourceRoot::Search {
                label: "test".to_owned(),
            },
            parsed: json!({ "config": config_block }),
        }];
        let registry = RuntimeHandlerRegistry::with_builtins();
        let parsers = crate::parsers::test_helpers::dispatcher_with_canonical_bundle_descriptors();
        let kinds = empty_kinds();
        let ts = TrustStore::empty();
        let roots = empty_roots();
        let err = compile_with_handlers(
            &intermediates,
            &PathBuf::from("/test.py"),
            &["test".into()],
            &ignored(),
            &registry,
            &json!(null),
            &HashMap::new(),
            &HostEnvBindings::default(),
            None,
            &parsers,
            &kinds,
            &ts,
            &ts,
            &roots,
            ResolutionTrustClass::TrustedBundle,
            None,
            None,
        )
        .unwrap_err();
        assert!(matches!(err, EngineError::ReservedEnvKey { .. }));
    }

    // ── Test: runtime config compiles to spec ───────────────────────────

    #[test]
    fn runtime_config_compiles_to_spec() {
        crate::skip_without_live_bundles!();
        let config_block = json!({
            "command": "python3",
            "args": ["${tool_path}", "--project-path", "${project_path}"],
            "input_data": "${params_json}",
            "timeout_secs": 60,
            "env": { "PYTHONUNBUFFERED": "1" }
        });
        let intermediates = vec![RChainIntermediate {
            executor_id: "runtime".into(),
            resolved_ref: "tool:runtime".into(),
            kind: "tool".into(),
            source_path: PathBuf::from("/runtime.yaml"),
            source_space: crate::contracts::ItemSpace::Project,
            source_root: crate::contracts::ItemSourceRoot::Search {
                label: "test".to_owned(),
            },
            parsed: json!({ "config": config_block }),
        }];
        let registry = RuntimeHandlerRegistry::with_builtins();
        let parsers = crate::parsers::test_helpers::dispatcher_with_canonical_bundle_descriptors();
        let kinds = empty_kinds();
        let ts = TrustStore::empty();
        let roots = empty_roots();
        let project = PathBuf::from("/project");
        let spec = compile_with_handlers(
            &intermediates,
            &PathBuf::from("/project/.ryeos/tools/echo.py"),
            &["runtime".into()],
            &ignored(),
            &registry,
            &json!({"message": "hello", "project_path": "/caller-controlled"}),
            &HashMap::new(),
            &HostEnvBindings::default(),
            Some(&project),
            &parsers,
            &kinds,
            &ts,
            &ts,
            &roots,
            ResolutionTrustClass::TrustedBundle,
            None,
            None,
        )
        .unwrap();

        assert_eq!(spec.cmd, "python3");
        assert_eq!(
            spec.args,
            vec![
                PlanArgument::literal("/project/.ryeos/tools/echo.py"),
                PlanArgument::literal("--project-path"),
                PlanArgument::literal("/project"),
            ]
        );
        let crate::contracts::PlanStdin::RuntimeParameters {
            parameters,
            project_path,
        } = spec.stdin.expect("runtime parameters stdin")
        else {
            panic!("expected typed runtime parameters stdin");
        };
        assert_eq!(parameters, json!({"message": "hello"}));
        assert_eq!(project_path.as_deref(), Some(project.as_path()));
        assert_eq!(spec.timeout_secs, 60);
        assert_eq!(spec.env.get("PYTHONUNBUFFERED").unwrap(), "1");
    }

    // ── Test: unknown runtime block fails loud ───────────────────────────

    #[test]
    fn unknown_runtime_block_fails_loud() {
        crate::skip_without_live_bundles!();
        let intermediates = vec![RChainIntermediate {
            executor_id: "test".into(),
            resolved_ref: "tool:test".into(),
            kind: "tool".into(),
            source_path: PathBuf::from("/test.yaml"),
            source_space: crate::contracts::ItemSpace::Project,
            source_root: crate::contracts::ItemSourceRoot::Search {
                label: "test".to_owned(),
            },
            parsed: json!({
                "config": {"command": "/bin/true", "timeout_secs": 1},
                "totally_made_up_block_xyz": {"enabled": true}
            }),
        }];
        let registry = RuntimeHandlerRegistry::with_builtins();
        let parsers = crate::parsers::test_helpers::dispatcher_with_canonical_bundle_descriptors();
        let kinds = empty_kinds();
        let ts = TrustStore::empty();
        let roots = empty_roots();
        let err = compile_with_handlers(
            &intermediates,
            &PathBuf::from("/t.py"),
            &["test".into()],
            &ignored(),
            &registry,
            &json!(null),
            &HashMap::new(),
            &HostEnvBindings::default(),
            None,
            &parsers,
            &kinds,
            &ts,
            &ts,
            &roots,
            ResolutionTrustClass::TrustedBundle,
            None,
            None,
        )
        .unwrap_err();
        assert!(
            matches!(err, EngineError::UnknownRuntimeBlock { ref key, .. } if key == "totally_made_up_block_xyz"),
            "expected UnknownRuntimeBlock for `totally_made_up_block_xyz`, got: {err:?}",
        );
    }

    // ── Test: content hash mismatch detected on chain hop ────────────────

    #[test]
    fn content_hash_mismatch_detected() {
        crate::skip_without_live_bundles!();
        let project_dir = tempdir();
        let kinds_dir = tempdir();

        let signing_key = Ed25519SigningKey::from_seed(&[42u8; 32]);
        let verifying_key = signing_key.public_key();
        let fp = crate::trust::compute_fingerprint(&verifying_key);
        let ts = TrustStore::from_signers(vec![TrustedSigner {
            fingerprint: fp.clone(),
            verifying_key,
            label: None,
        }]);

        write_tool_schema(&kinds_dir);

        let kinds = KindRegistry::load_base(&[kinds_dir], &ts).unwrap();
        let parsers = crate::parsers::test_helpers::dispatcher_with_canonical_bundle_descriptors();

        // Write a chain hop tool with a valid signature, then tamper it.
        // The root tool points to tool:runtimes/python/script as executor.
        let runtime_dir = project_dir
            .join(AI_DIR)
            .join("tools")
            .join("runtimes")
            .join("python");
        fs::create_dir_all(&runtime_dir).unwrap();

        // Sign the runtime YAML
        let body = "executor_id: \"@subprocess\"\n";
        let hash: String = {
            let h = sha2::Sha256::digest(body.as_bytes());
            let mut out = String::with_capacity(64);
            for byte in h.iter() {
                use std::fmt::Write;
                let _ = write!(&mut out, "{byte:02x}");
            }
            out
        };
        let sig_b64 = lillux::signature::envelope::sign_field(
            &signing_key,
            lillux::signature::envelope::LineDomain::Item,
            "2026-04-10T00:00:00Z",
            &hash,
            &fp,
        );
        let signed_content =
            format!("# ryeos:signed:2026-04-10T00:00:00Z:{hash}:{sig_b64}:{fp}\n{body}");
        // Tamper after signing
        let tampered = signed_content.replace("@subprocess", "@tampered");
        fs::write(runtime_dir.join("script.yaml"), &tampered).unwrap();

        // Also need the terminal for the alias resolution (even though we won't reach it)
        let _term = write_terminal(&project_dir, "ryeos/core/subprocess/execute");

        // Root tool
        let tool_path =
            write_chain_tool(&project_dir, "my_tool", Some("tool:runtimes/python/script"));

        let item = make_verified_item(
            "tool:my_tool",
            "tool",
            tool_path,
            Some("tool:runtimes/python/script"),
            Some(project_dir.clone()),
        );

        let ctx = test_plan_context(Some(project_dir.clone()));
        let roots = ResolutionRoots::from_flat(
            Some(project_dir.join(AI_DIR)),
            vec![],
            LogicalProject::Absent(crate::contracts::LogicalProjectAbsence::NotRegistered),
        );

        let err = build_plan(BuildPlanInput {
            item: &item,
            root_source: None,
            parameters: &json!(null),
            hints: &ExecutionHints::default(),
            ctx: &ctx,
            kinds: &kinds,
            parsers: &parsers,
            roots: &roots,
            registry_fingerprint: "fp:test",
            trust_store: &ts,
            node_trust_store: &ts,
            host_env: &HostEnvBindings::default(),
            filesystem_authority_ceiling:
                crate::isolation::IsolationFilesystemAuthorityCeiling::NodePolicy,
            selected_protocol: None,
            project_authority: None,
            sealed_content: None,
        })
        .unwrap_err();

        assert!(
            matches!(err, EngineError::ContentHashMismatch { .. }),
            "expected ContentHashMismatch, got: {err:?}"
        );
    }

    // ── Test: cache key is deterministic ────────────────────────────────

    #[test]
    fn cache_key_deterministic() {
        let k1 = compute_cache_key(
            "tool:a",
            "hash1",
            &[],
            "fp1",
            &json!(1),
            &ExecutionHints::default(),
            None,
        );
        let k2 = compute_cache_key(
            "tool:a",
            "hash1",
            &[],
            "fp1",
            &json!(1),
            &ExecutionHints::default(),
            None,
        );
        assert_eq!(k1, k2);

        let k3 = compute_cache_key(
            "tool:b",
            "hash1",
            &[],
            "fp1",
            &json!(1),
            &ExecutionHints::default(),
            None,
        );
        assert_ne!(k1, k3);
    }

    #[test]
    fn cache_key_follows_the_selected_protocol() {
        let key = |selected: Option<&str>| {
            compute_cache_key(
                "worker:a",
                "hash1",
                &[],
                "fp1",
                &json!(1),
                &ExecutionHints::default(),
                selected,
            )
        };
        assert_eq!(
            key(Some("protocol:x/contained")),
            key(Some("protocol:x/contained"))
        );
        assert_ne!(
            key(Some("protocol:x/contained")),
            key(Some("protocol:x/trusted"))
        );
        assert_ne!(key(Some("protocol:x/contained")), key(None));
    }

    #[test]
    fn coerced_params_share_cache_key_with_typed_params() {
        // `build_plan` runs `validate_caller_params` (which coerces) and
        // feeds the coerced params into `compute_cache_key`. This pins the
        // resulting property: a CLI string flag (`"60"`) and a typed JSON
        // value (`60`) under the same `integer` schema produce identical
        // coerced params — and therefore an identical plan cache key.
        let tool = json!({
            "config_schema": {
                "type": "object",
                "properties": { "count": { "type": "integer" } }
            }
        });

        let from_string = crate::runtime::config_schema::validate_caller_params(
            &tool,
            &json!({"count": "60"}),
            "tool:x",
        )
        .unwrap();
        let from_typed = crate::runtime::config_schema::validate_caller_params(
            &tool,
            &json!({"count": 60}),
            "tool:x",
        )
        .unwrap();

        // Coercion makes the string form typed...
        assert_eq!(from_string, json!({"count": 60}));
        assert_eq!(from_string, from_typed);

        // ...so the cache key (which hashes the coerced params) matches.
        let key_string = compute_cache_key(
            "tool:x",
            "h",
            &[],
            "fp",
            &from_string,
            &ExecutionHints::default(),
            None,
        );
        let key_typed = compute_cache_key(
            "tool:x",
            "h",
            &[],
            "fp",
            &from_typed,
            &ExecutionHints::default(),
            None,
        );
        assert_eq!(key_string, key_typed);
    }

    // ── E2E: full 3-hop chain with interpreter resolution ───────────────
    //
    // Chain: root tool → runtime (with @subprocess alias + interpreter) → terminal
    //
    //   my_tool.py         executor_id = "tool:runtimes/python/script"
    //     → script.yaml    executor_id = "@subprocess"   (has config + env_config)
    //       → execute.yaml executor_id = null             (terminal)
    //
    // Verifies that the final SubprocessSpec has the correct expanded
    // ${interpreter} template, tool_path, project_path, and timeout_secs.

    #[test]
    fn e2e_full_chain_with_interpreter() {
        crate::skip_without_live_bundles!();
        let project_dir = tempdir();
        let kinds_dir = tempdir();
        let ts = test_ts();
        write_tool_schema(&kinds_dir);

        let kinds = KindRegistry::load_base(&[kinds_dir], &ts).unwrap();
        let parsers = crate::parsers::test_helpers::dispatcher_with_canonical_bundle_descriptors();

        // 1. Create a fake python binary in project/.venv/bin/
        let venv_bin = project_dir.join(".venv").join("bin");
        fs::create_dir_all(&venv_bin).unwrap();
        let fake_python = venv_bin.join("python3");
        fs::write(&fake_python, "#!/bin/sh\necho fake-python").unwrap();

        // 2. Write runtime YAML: runtimes/python/script.yaml
        //    - executor_id: "@subprocess"
        //    - env_config with interpreter pointing to .venv/bin
        //    - config with ${interpreter} template
        let runtime_dir = project_dir
            .join(AI_DIR)
            .join("tools")
            .join("runtimes")
            .join("python");
        fs::create_dir_all(&runtime_dir).unwrap();

        let runtime_content = r#"executor_id: "@subprocess"
category: ryeos/core/runtimes/python
env_config:
  interpreter:
    type: local_binary
    binary: python3
    candidates: [python3]
    search_paths: [".venv/bin"]
    var: RYEOS_PYTHON
  env:
    PYTHONUNBUFFERED: "1"
    QUALIFICATION_LABEL: "${BUILD_LABEL}"
config:
  command: "${interpreter}"
  args:
    - literal: "print(f'{tool_path}')"
    - "${tool_path}"
    - "--project-path"
    - "${project_path}"
  input_data: "${params_json}"
  timeout_secs: 120
"#
        .to_string();
        let runtime_path = runtime_dir.join("script.yaml");
        fs::write(&runtime_path, &runtime_content).unwrap();

        // 3. Write terminal: ryeos/core/subprocess/execute.yaml (executor_id: null)
        let terminal_dir = project_dir
            .join(AI_DIR)
            .join("tools")
            .join("ryeos")
            .join("core")
            .join("subprocess");
        fs::create_dir_all(&terminal_dir).unwrap();
        let terminal_content = "\
executor_id: null\n\
category: ryeos/core/subprocess\n";
        fs::write(terminal_dir.join("execute.yaml"), terminal_content).unwrap();

        // 4. Write root tool: my_tool.py
        let tool_path =
            write_chain_tool(&project_dir, "my_tool", Some("tool:runtimes/python/script"));

        let item = make_verified_item(
            "tool:my_tool",
            "tool",
            tool_path.clone(),
            Some("tool:runtimes/python/script"),
            Some(project_dir.clone()),
        );

        let ctx = test_plan_context(Some(project_dir.clone()));
        let roots = ResolutionRoots::from_flat(
            Some(project_dir.join(AI_DIR)),
            vec![],
            LogicalProject::Absent(crate::contracts::LogicalProjectAbsence::NotRegistered),
        );

        // 5. Build plan — this walks the full 3-hop chain
        let host_env = HostEnvBindings {
            allowed: std::collections::HashSet::from(["BUILD_LABEL".to_owned()]),
            values: std::collections::HashMap::from([(
                "BUILD_LABEL".to_owned(),
                "host-only".to_owned(),
            )]),
        };
        let plan = build_plan(BuildPlanInput {
            item: &item,
            root_source: None,
            parameters: &json!({"message": "hello"}),
            hints: &ExecutionHints::default(),
            ctx: &ctx,
            kinds: &kinds,
            parsers: &parsers,
            roots: &roots,
            registry_fingerprint: "fp:test",
            trust_store: &ts,
            node_trust_store: &ts,
            host_env: &host_env,
            filesystem_authority_ceiling:
                crate::isolation::IsolationFilesystemAuthorityCeiling::NodePolicy,
            selected_protocol: None,
            project_authority: None,
            sealed_content: None,
        })
        .expect("build_plan should succeed for valid 3-hop chain");

        // The raw root has no restrictive projection: this restriction was
        // supplied by the composed subject or parent admission. It must take
        // effect before handler templates consume the otherwise allowed host
        // value, rather than only clearing inherited variables at spawn.
        let error = build_plan(BuildPlanInput {
            item: &item,
            root_source: None,
            parameters: &json!({"message": "hello"}),
            hints: &ExecutionHints::default(),
            ctx: &ctx,
            kinds: &kinds,
            parsers: &parsers,
            roots: &roots,
            registry_fingerprint: "fp:test",
            trust_store: &ts,
            node_trust_store: &ts,
            host_env: &host_env,
            filesystem_authority_ceiling:
                crate::isolation::IsolationFilesystemAuthorityCeiling::CapturedExecution,
            selected_protocol: None,
            project_authority: None,
            sealed_content: None,
        })
        .unwrap_err();
        assert!(error.to_string().contains("BUILD_LABEL"), "{error}");

        // 6. Verify the plan structure
        assert_eq!(plan.root_ref, "tool:my_tool");
        assert_eq!(plan.item_kind, "tool");
        let runtime_identity = plan
            .runtime_identity
            .as_ref()
            .expect("plan should retain its first verified runtime hop");
        assert_eq!(runtime_identity.runtime_ref, "tool:runtimes/python/script");
        assert_eq!(
            runtime_identity.runtime_content_hash,
            crate::item_resolution::content_hash(&runtime_content)
        );
        assert!(runtime_identity.runtime_signer_fingerprint.is_none());

        // Chain should include the runtime hop and the resolved terminal
        assert!(
            plan.executor_chain
                .iter()
                .any(|id| id.contains("python/script")),
            "executor_chain should include the runtime: {:?}",
            plan.executor_chain,
        );
        assert!(
            plan.executor_chain
                .iter()
                .any(|id| id.contains("subprocess")),
            "executor_chain should include the terminal alias resolution: {:?}",
            plan.executor_chain,
        );

        // 7. Verify the DispatchSubprocess node
        let dispatch = plan
            .nodes
            .iter()
            .find_map(|n| match n {
                PlanNode::DispatchSubprocess { spec, .. } => Some(spec.clone()),
                _ => None,
            })
            .expect("plan should have a DispatchSubprocess node");

        // Command should be the resolved interpreter path (fake python in .venv)
        assert!(
            dispatch.cmd.contains("python3"),
            "cmd should contain python3, got: {:?}",
            dispatch.cmd,
        );
        assert!(
            dispatch.cmd.contains(".venv"),
            "cmd should resolve to .venv/bin/python3, got: {:?}",
            dispatch.cmd,
        );

        // Args should have tool_path and --project-path expanded
        assert_eq!(dispatch.args.len(), 4);
        assert_eq!(
            dispatch.args[0].literal_value(),
            Some("print(f'{tool_path}')")
        );
        // args[1] = ${tool_path} → root tool source path
        assert!(
            dispatch.args[1]
                .literal_value()
                .is_some_and(|value| value.contains("my_tool")),
            "args[1] should contain my_tool, got: {:?}",
            dispatch.args[1],
        );
        assert_eq!(dispatch.args[2].literal_value(), Some("--project-path"));
        // args[3] = ${project_path} → project root
        assert!(
            dispatch.args[3]
                .literal_value()
                .is_some_and(|value| value.contains("rye_plan_test")),
            "args[3] should be project path, got: {:?}",
            dispatch.args[3],
        );

        // Runtime parameter stdin remains typed and contains only invocation
        // input. The project root is already carried by the explicit runtime
        // argument above; it was not part of this invocation's parameters.
        let crate::contracts::PlanStdin::RuntimeParameters {
            parameters: stdin,
            project_path,
        } = dispatch.stdin.as_ref().expect("runtime parameters stdin")
        else {
            panic!("expected typed runtime parameters stdin");
        };
        assert_eq!(stdin["message"], "hello");
        assert_eq!(project_path, &None);

        // timeout_secs from the runtime config
        assert_eq!(dispatch.timeout_secs, 120);

        // Env should include PYTHONUNBUFFERED and the RYEOS_PYTHON var injection
        assert_eq!(dispatch.env.get("PYTHONUNBUFFERED").unwrap(), "1");
        assert!(dispatch.env.contains_key("RYEOS_PYTHON"));
    }
}
