//! Protocol registry — loads protocol descriptors from base roots,
//! verifies signatures, validates vocabulary invariants, and provides
//! lookup.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use crate::AI_DIR;
use crate::protocol_vocabulary::{
    CallbackChannel, EnvInjectionSource, is_compatible_lifecycle_detached,
    is_compatible_shape_mode, validate_env_name,
};
use crate::protocols::SUPPORTED_PROTOCOL_ABI_VERSION;
use crate::protocols::descriptor::ProtocolDescriptor;
use crate::resolution::TrustClass;
use crate::trust::TrustStore;

/// A protocol descriptor that has been loaded, verified, and validated.
#[derive(Debug, Clone)]
pub struct VerifiedProtocol {
    pub canonical_ref: String,
    /// Signature-verified digest of the descriptor body.
    pub raw_content_digest: String,
    pub signer_fingerprint: String,
    pub descriptor: ProtocolDescriptor,
    pub trust_class: TrustClass,
    pub bundle_root: PathBuf,
    pub descriptor_path: PathBuf,
}

/// Registry of protocol descriptors loaded from base roots (system +
/// optional user). NO project overlay.
#[derive(Debug, Clone)]
pub struct ProtocolRegistry {
    /// canonical_ref → entry
    entries: HashMap<String, VerifiedProtocol>,
    /// SHA-256 of (sorted canonical refs ++ abi_versions ++
    /// content hashes); contributes to engine composite fingerprint.
    fingerprint: String,
}

#[derive(Debug, thiserror::Error)]
pub enum ProtocolError {
    #[error(
        "the `protocol` kind schema is not registered; the protocol registry cannot find its directory"
    )]
    KindNotRegistered,
    #[error("protocol `{path}`: failed to read: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("protocol `{path}`: signature verification failed: {detail}")]
    SignatureInvalid { path: PathBuf, detail: String },
    #[error("protocol `{path}`: malformed YAML: {detail}")]
    MalformedYaml { path: PathBuf, detail: String },
    #[error("protocol `{path}`: kind discriminator must be `protocol`, got `{found}`")]
    WrongKindDiscriminator { path: PathBuf, found: String },
    #[error("protocol `{name}` declares abi_version `{found}` but engine supports `{expected}`")]
    AbiVersionMismatch {
        name: String,
        expected: String,
        found: String,
    },
    #[error("protocol `{name}`: descriptor file stem must match `name` field")]
    NameFilenameMismatch { name: String, file_stem: String },
    #[error("protocol `{name}`: vocabulary error: {source}")]
    Vocabulary {
        name: String,
        #[source]
        source: crate::protocol_vocabulary::VocabularyError,
    },
    #[error("duplicate protocol ref `{canonical_ref}` found in:\n  {paths:?}")]
    DuplicateRef {
        canonical_ref: String,
        paths: Vec<PathBuf>,
    },
    #[error("protocol `{canonical_ref}` not registered")]
    NotRegistered { canonical_ref: String },
    #[error(
        "recording_depth_unavailable: protocol `{canonical_ref}` declares recording depth \
         `{declared}`, which the executor resolved for this launch does not provide (it \
         provides {provided}); the run is refused and is never run at another depth"
    )]
    RecordingDepthUnavailable {
        canonical_ref: String,
        declared: crate::protocol_vocabulary::RecordingDepth,
        provided: String,
    },
    #[error(
        "recording_depth_foreign_protocol: a `recording_depths` entry names `{entry}`, which \
         is not a protocol this item runs under (it runs under {own}); an item declares depths \
         only for the protocols it speaks itself"
    )]
    RecordingDepthForeignProtocol { entry: String, own: String },
    #[error(
        "recording_depth_unavailable: the worker this runtime delegates its recording depth to \
         names no execution protocol, so no depth can be judged for it"
    )]
    RecordingDepthWorkerNamesNoProtocol,
}

impl ProtocolError {
    /// The typed code a refusal carries, where it has one.
    pub fn code(&self) -> Option<&'static str> {
        match self {
            Self::RecordingDepthUnavailable { .. } | Self::RecordingDepthWorkerNamesNoProtocol => {
                Some("recording_depth_unavailable")
            }
            Self::RecordingDepthForeignProtocol { .. } => Some("recording_depth_foreign_protocol"),
            _ => None,
        }
    }
}

impl ProtocolRegistry {
    /// Load protocol descriptors from the given base roots (system
    /// bundles + optional user root). NO project overlay.
    ///
    /// Each root is scanned for `<root>/<AI_DIR>/<protocol kind directory>/**/*.yaml`.
    /// Descriptors must be signed; the signature is verified against
    /// the trust store.
    pub fn load_base(
        roots: &[(PathBuf, TrustClass)],
        trust_store: &TrustStore,
        kinds: &crate::kind_registry::KindRegistry,
    ) -> Result<Self, ProtocolError> {
        let mut entries: HashMap<String, VerifiedProtocol> = HashMap::new();
        let mut fingerprint_parts: Vec<String> = Vec::new();
        let directory = kinds
            .boot_directory("protocol")
            .ok_or(ProtocolError::KindNotRegistered)?;

        for (root, root_trust) in roots {
            let protocols_dir = root.join(AI_DIR).join(directory);
            if !protocols_dir.is_dir() {
                continue;
            }
            let mut yaml_paths = Vec::new();
            collect_yaml_paths(&protocols_dir, &mut yaml_paths)?;
            yaml_paths.sort();

            for path in &yaml_paths {
                let (verified, content_hash) =
                    load_and_verify_protocol(path, root, *root_trust, trust_store)?;

                if let Some(existing) = entries.get(&verified.canonical_ref) {
                    return Err(ProtocolError::DuplicateRef {
                        canonical_ref: verified.canonical_ref.clone(),
                        paths: vec![existing.descriptor_path.clone(), path.clone()],
                    });
                }

                fingerprint_parts.push(format!(
                    "{}|{}|{}",
                    verified.canonical_ref, verified.descriptor.abi_version, content_hash,
                ));
                entries.insert(verified.canonical_ref.clone(), verified);
            }
        }

        fingerprint_parts.sort();
        let fingerprint = lillux::cas::sha256_hex(fingerprint_parts.join(",").as_bytes());

        Ok(Self {
            entries,
            fingerprint,
        })
    }

    /// Build an empty registry (for testing).
    pub fn empty() -> Self {
        Self {
            entries: HashMap::new(),
            fingerprint: "empty".to_owned(),
        }
    }

    /// Build a registry from already-verified entries (for testing).
    #[cfg(test)]
    pub(crate) fn from_verified(protocols: Vec<VerifiedProtocol>) -> Self {
        Self {
            entries: protocols
                .into_iter()
                .map(|protocol| (protocol.canonical_ref.clone(), protocol))
                .collect(),
            fingerprint: "test".to_owned(),
        }
    }

    /// Look up a protocol by canonical ref.
    pub fn get(&self, canonical_ref: &str) -> Option<&VerifiedProtocol> {
        self.entries.get(canonical_ref)
    }

    /// Iterate all registered protocols.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &VerifiedProtocol)> {
        self.entries.iter().map(|(k, v)| (k.as_str(), v))
    }

    /// The registry's contribution to the engine composite fingerprint.
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// Look up a protocol; return NotRegistered if missing. Whether a launch
    /// may run at the depth it declares depends on the executor resolved for
    /// that launch, so the depth is judged by [`admit_recording_depth`] where
    /// the executor is known.
    pub fn require(&self, canonical_ref: &str) -> Result<&VerifiedProtocol, ProtocolError> {
        self.entries
            .get(canonical_ref)
            .ok_or_else(|| ProtocolError::NotRegistered {
                canonical_ref: canonical_ref.to_owned(),
            })
    }
}

/// Recursively collect `.yaml`/`.yml` file paths.
fn collect_yaml_paths(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), ProtocolError> {
    let entries = std::fs::read_dir(dir).map_err(|e| ProtocolError::Io {
        path: dir.to_owned(),
        source: e,
    })?;
    for entry in entries {
        let entry = entry.map_err(|e| ProtocolError::Io {
            path: dir.to_owned(),
            source: e,
        })?;
        let path = entry.path();
        let ft = entry.file_type().map_err(|e| ProtocolError::Io {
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

/// Load a protocol descriptor from a YAML file: verify signature,
/// parse, validate vocabulary invariants.
///
/// Also returns the verified body content hash so callers can
/// fingerprint without re-reading and re-hashing the file.
fn load_and_verify_protocol(
    yaml_path: &Path,
    bundle_root: &Path,
    root_trust: TrustClass,
    trust_store: &TrustStore,
) -> Result<(VerifiedProtocol, String), ProtocolError> {
    let content = std::fs::read_to_string(yaml_path).map_err(|e| ProtocolError::Io {
        path: yaml_path.to_owned(),
        source: e,
    })?;

    // Verify signature envelope.
    let sig_header =
        lillux::signature::parse_signature_line(content.lines().next().unwrap_or(""), "#", None)
            .ok_or_else(|| ProtocolError::SignatureInvalid {
                path: yaml_path.to_owned(),
                detail: "missing or malformed signature line".to_owned(),
            })?;

    let body = lillux::signature::strip_signature_lines(&content);
    let actual_hash = lillux::signature::content_hash(&body);
    if actual_hash != sig_header.content_hash {
        return Err(ProtocolError::SignatureInvalid {
            path: yaml_path.to_owned(),
            detail: format!(
                "content hash mismatch: signed {} but file hashes to {}",
                sig_header.content_hash, actual_hash
            ),
        });
    }

    let signer = trust_store
        .get(&sig_header.signer_fingerprint)
        .ok_or_else(|| ProtocolError::SignatureInvalid {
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
        return Err(ProtocolError::SignatureInvalid {
            path: yaml_path.to_owned(),
            detail: "Ed25519 signature verification failed".to_owned(),
        });
    }

    // Parse the descriptor.
    let descriptor: ProtocolDescriptor =
        serde_yaml::from_str(&body).map_err(|e| ProtocolError::MalformedYaml {
            path: yaml_path.to_owned(),
            detail: format!("YAML parse error: {e}"),
        })?;

    // Validate invariants.
    validate_protocol_descriptor(yaml_path, &descriptor)?;

    // Derive canonical ref from category + name.
    let canonical_ref = format!("protocol:{}/{}", descriptor.category, descriptor.name);

    Ok((
        VerifiedProtocol {
            canonical_ref,
            raw_content_digest: actual_hash.clone(),
            signer_fingerprint: sig_header.signer_fingerprint.clone(),
            descriptor,
            trust_class: root_trust,
            bundle_root: bundle_root.to_owned(),
            descriptor_path: yaml_path.to_owned(),
        },
        actual_hash,
    ))
}

/// Validate all vocabulary invariants on a protocol descriptor.
fn validate_protocol_descriptor(
    path: &Path,
    desc: &ProtocolDescriptor,
) -> Result<(), ProtocolError> {
    // 1. kind == "protocol"
    if desc.kind != "protocol" {
        return Err(ProtocolError::WrongKindDiscriminator {
            path: path.to_owned(),
            found: desc.kind.clone(),
        });
    }

    // 2. abi_version match
    if desc.abi_version != SUPPORTED_PROTOCOL_ABI_VERSION {
        return Err(ProtocolError::AbiVersionMismatch {
            name: desc.name.clone(),
            expected: SUPPORTED_PROTOCOL_ABI_VERSION.to_owned(),
            found: desc.abi_version.clone(),
        });
    }

    // 3. name matches filename stem
    let file_stem = path.file_stem().and_then(|s| s.to_str()).unwrap_or("");
    if desc.name != file_stem {
        return Err(ProtocolError::NameFilenameMismatch {
            name: desc.name.clone(),
            file_stem: file_stem.to_owned(),
        });
    }

    // 4. category non-empty
    if desc.category.is_empty() {
        return Err(ProtocolError::MalformedYaml {
            path: path.to_owned(),
            detail: "category must be non-empty".to_owned(),
        });
    }

    // 5. (stdout.shape, stdout.mode) compatibility matrix
    is_compatible_shape_mode(desc.stdout.shape, desc.stdout.mode).map_err(|e| {
        ProtocolError::Vocabulary {
            name: desc.name.clone(),
            source: e,
        }
    })?;

    // 6. (lifecycle.mode, capabilities.allows_detached) matrix
    is_compatible_lifecycle_detached(desc.lifecycle.mode, desc.capabilities.allows_detached)
        .map_err(|e| ProtocolError::Vocabulary {
            name: desc.name.clone(),
            source: e,
        })?;

    // 7. Env injection invariants
    let mut seen_names = std::collections::HashSet::new();
    let mut has_callback_socket_injection = false;
    let mut has_callback_token_injection = false;
    let mut callback_injection_name = None;
    for inj in &desc.env_injections {
        // 7a. valid POSIX name, not reserved
        validate_env_name(&inj.name).map_err(|e| ProtocolError::Vocabulary {
            name: desc.name.clone(),
            source: e,
        })?;
        // 7b. unique within descriptor
        if !seen_names.insert(inj.name.clone()) {
            return Err(ProtocolError::Vocabulary {
                name: desc.name.clone(),
                source: crate::protocol_vocabulary::VocabularyError::DuplicateEnvInjection {
                    name: inj.name.clone(),
                },
            });
        }
        match inj.source {
            EnvInjectionSource::CallbackSocketPath => has_callback_socket_injection = true,
            EnvInjectionSource::CallbackToken => has_callback_token_injection = true,
            _ => {}
        }
        if matches!(
            inj.source,
            EnvInjectionSource::CallbackSocketPath
                | EnvInjectionSource::CallbackToken
                | EnvInjectionSource::ThreadAuthToken
        ) {
            callback_injection_name.get_or_insert_with(|| inj.name.clone());
        }
    }

    // 8. callback channel ↔ callback-source injection symmetry
    match desc.callback_channel {
        CallbackChannel::RuntimeSocket => {
            if !has_callback_socket_injection || !has_callback_token_injection {
                return Err(ProtocolError::Vocabulary {
                    name: desc.name.clone(),
                    source:
                        crate::protocol_vocabulary::VocabularyError::RuntimeSocketIncompleteCallbackTransport,
                });
            }
        }
        CallbackChannel::None => {
            if let Some(name) = callback_injection_name {
                return Err(ProtocolError::Vocabulary {
                    name: desc.name.clone(),
                    source: crate::protocol_vocabulary::VocabularyError::CallbackInjectionWithoutChannel {
                        name,
                    },
                });
            }
        }
    }

    if desc.session.is_some() {
        crate::protocols::descriptor::validate_persistent_session_protocol(desc).map_err(
            |detail| ProtocolError::MalformedYaml {
                path: path.to_owned(),
                detail,
            },
        )?;
    }

    crate::protocols::descriptor::validate_protocol_holding(desc).map_err(|detail| {
        ProtocolError::MalformedYaml {
            path: path.to_owned(),
            detail,
        }
    })?;

    if let Some(projector) = &desc.execution_evidence {
        crate::execution_evidence::validate_execution_evidence_projector_declaration(projector)
            .map_err(|detail| ProtocolError::MalformedYaml {
                path: path.to_owned(),
                detail,
            })?;
    }
    if desc.capabilities.pushed_head_requires_declaration && !desc.capabilities.allows_pushed_head {
        return Err(ProtocolError::MalformedYaml {
            path: path.to_owned(),
            detail: "pushed_head_requires_declaration requires allows_pushed_head".to_owned(),
        });
    }
    // A qualification verifier runs against the exact pinned snapshot its subject was captured from, which the
    // dispatcher classifies as a pushed head. That capability is open only on the condition that the launched
    // item declares the pinned-snapshot project source; remote and detached dispatch stay closed.
    if desc.qualification_callback.is_some()
        && (desc.callback_channel != CallbackChannel::RuntimeSocket
            || desc.execution_evidence.is_none()
            || desc.lifecycle.mode != crate::protocol_vocabulary::LifecycleMode::Managed
            || desc.capabilities.allows_target_site
            || desc.capabilities.allows_detached
            || desc.capabilities.allows_pushed_head
                != desc.capabilities.pushed_head_requires_declaration)
    {
        return Err(ProtocolError::MalformedYaml {
            path: path.to_owned(),
            detail: "qualification-only protocol requires managed HTTP callbacks, a projector and no remote or detached dispatch capability, and a pushed head only on declaration".to_owned(),
        });
    }

    if let Some(class) = &desc.captured_compatible_callback {
        let evidence_bounded = desc.execution_evidence.as_ref().is_some_and(|projector| {
            projector.validate().is_ok() && projector.limits.max_calls == 1
        });
        if desc.qualification_callback
            != Some(crate::protocols::QualificationCallbackAuthority::RemoteConsumer)
            || desc.callback_channel != CallbackChannel::RuntimeSocket
            || desc.lifecycle.mode != crate::protocol_vocabulary::LifecycleMode::Managed
            || desc.capabilities.allows_target_site
            || desc.capabilities.allows_detached
            || desc.session.is_some()
            || !evidence_bounded
            || !lillux::valid_hash(&class.surface_digest)
        {
            return Err(ProtocolError::MalformedYaml {
                path: path.to_owned(),
                detail: "captured-compatible callback requires the remote-consumer qualification callback with a closed surface digest, managed HTTP callbacks, a bounded single-call evidence projector, no session, and no remote or detached dispatch capability".to_owned(),
            });
        }
    }

    Ok(())
}

/// Re-validate a protocol descriptor retained in an admitted execution
/// closure without consulting the current protocol registry.
pub fn validate_admitted_protocol_descriptor(
    canonical_ref: &str,
    descriptor: &ProtocolDescriptor,
) -> Result<(), ProtocolError> {
    let expected_ref = format!("protocol:{}/{}", descriptor.category, descriptor.name);
    if expected_ref != canonical_ref {
        return Err(ProtocolError::MalformedYaml {
            path: PathBuf::from(format!("{}.yaml", descriptor.name)),
            detail: format!(
                "descriptor canonical ref {expected_ref} differs from admitted {canonical_ref}"
            ),
        });
    }
    validate_protocol_descriptor(
        &PathBuf::from(format!("{}.yaml", descriptor.name)),
        descriptor,
    )
}

/// Admit the depth a protocol declares for one launch. The executor resolved
/// for the launch (a runtime, a worker) must declare that depth for this
/// protocol in its own signed `recording_depths`; opaque is the floor and
/// needs no declaration. Called wherever a launch resolves its executor and
/// protocol, and again on resume, continuation and recovery from the executor
/// retained in the admitted closure, so a depth nothing provides is refused,
/// typed, before anything is spawned and is never run at another depth.
pub fn admit_recording_depth(
    canonical_ref: &str,
    descriptor: &ProtocolDescriptor,
    declarations: &[crate::protocol_vocabulary::RecordingDepthDeclaration],
) -> Result<(), ProtocolError> {
    let declared = descriptor.recording_depth;
    if declared.is_provided_by(canonical_ref, declarations) {
        return Ok(());
    }
    let provided = std::iter::once("opaque".to_owned())
        .chain(
            declarations
                .iter()
                .filter(|declaration| declaration.protocol == canonical_ref)
                .map(|declaration| declaration.depth.name().to_owned()),
        )
        .collect::<Vec<_>>()
        .join(", ");
    Err(ProtocolError::RecordingDepthUnavailable {
        canonical_ref: canonical_ref.to_owned(),
        declared,
        provided,
    })
}

/// Admit a launch's depth for a runtime that judges its own depth against its
/// own declarations. A runtime delegating to its launched worker
/// (`recording_depth_judged_by`) declares nothing here and is admitted only
/// through `admit_delegated_worker_recording_depth`; judged on its own it is
/// refused unless the protocol needs nothing above opaque.
pub fn admit_runtime_recording_depth(
    canonical_ref: &str,
    descriptor: &ProtocolDescriptor,
    runtime: &crate::registry::runtime_registry::RuntimeYaml,
) -> Result<(), ProtocolError> {
    if runtime.recording_depth_judged_by.is_none() {
        return admit_recording_depth(canonical_ref, descriptor, &runtime.recording_depths);
    }
    admit_recording_depth(canonical_ref, descriptor, &[])
}

/// The protocols a worker's composed definition names itself: the single
/// `execution_protocol` or the `execution_protocols` list.
fn named_execution_protocols(composed: &serde_json::Value) -> Vec<String> {
    let mut named = Vec::new();
    if let Some(one) = composed
        .get("execution_protocol")
        .and_then(serde_json::Value::as_str)
    {
        named.push(one.to_owned());
    }
    if let Some(list) = composed
        .get("execution_protocols")
        .and_then(serde_json::Value::as_array)
    {
        named.extend(list.iter().filter_map(|v| v.as_str().map(str::to_owned)));
    }
    named
}

/// The `recording_depths` an item declares, each entry for a protocol the item
/// itself runs under: the protocols it names (`execution_protocol` /
/// `execution_protocols`) and the protocol its kind's terminator fixes (a
/// runtime's `core/runtime`). An entry for any other protocol is refused,
/// typed: a depth is a claim about a protocol the item speaks, never about
/// another party's channel. Every admission reads an item's `recording_depths`
/// through this or through `admit_delegated_worker_recording_depth`, which
/// share `read_item_depths`.
pub fn item_recording_depths(
    execution: &crate::kind_registry::ExecutionSchema,
    composed: &serde_json::Value,
) -> Result<Vec<crate::protocol_vocabulary::RecordingDepthDeclaration>, ProtocolError> {
    let mut own = named_execution_protocols(composed);
    if let Some(crate::kind_registry::TerminatorDecl::Subprocess { protocol }) =
        execution.terminator.as_ref()
    {
        for candidate in protocol.candidates(composed).unwrap_or_default() {
            if !own.contains(&candidate) {
                own.push(candidate);
            }
        }
    }
    read_item_depths(composed, &own)
}

fn read_item_depths(
    composed: &serde_json::Value,
    own: &[String],
) -> Result<Vec<crate::protocol_vocabulary::RecordingDepthDeclaration>, ProtocolError> {
    let declarations = composed_recording_depths(composed).map_err(|_| {
        ProtocolError::RecordingDepthUnavailable {
            canonical_ref: own.first().cloned().unwrap_or_default(),
            declared: crate::protocol_vocabulary::RecordingDepth::Opaque,
            provided: "none (the item's recording_depths is malformed)".to_owned(),
        }
    })?;
    if let Some(foreign) = declarations
        .iter()
        .find(|declaration| !own.contains(&declaration.protocol))
    {
        return Err(ProtocolError::RecordingDepthForeignProtocol {
            entry: foreign.protocol.clone(),
            own: own.join(", "),
        });
    }
    Ok(declarations)
}

/// Admit the depth for a runtime that delegates to the worker it launches: the
/// worker's own `recording_depths` entry for each protocol the worker names
/// must provide the depth that protocol requires. A missing or lesser entry,
/// an entry for a protocol the worker does not name, or a worker naming no
/// protocol is refused.
pub fn admit_delegated_worker_recording_depth(
    registry: &ProtocolRegistry,
    worker: &serde_json::Value,
) -> Result<(), ProtocolError> {
    let own = named_execution_protocols(worker);
    if own.is_empty() {
        return Err(ProtocolError::RecordingDepthWorkerNamesNoProtocol);
    }
    let declarations = read_item_depths(worker, &own)?;
    for reference in &own {
        let protocol = registry.require(reference)?;
        admit_recording_depth(&protocol.canonical_ref, &protocol.descriptor, &declarations)?;
    }
    Ok(())
}

/// The `recording_depths` an executor's composed descriptor declares; none if
/// it declares none. A malformed declaration is an error, never ignored.
fn composed_recording_depths(
    composed: &serde_json::Value,
) -> Result<Vec<crate::protocol_vocabulary::RecordingDepthDeclaration>, serde_json::Error> {
    match composed.get("recording_depths") {
        None | Some(serde_json::Value::Null) => Ok(Vec::new()),
        Some(value) => serde_json::from_value(value.clone()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn descriptor(callback_channel: &str, env_injections: &str) -> ProtocolDescriptor {
        serde_yaml::from_str(&format!(
            "kind: protocol\nname: test\ncategory: ryeos/core\nabi_version: v1\nstdin:\n  shape: opaque\nstdout:\n  shape: opaque_bytes\n  mode: terminal\nenv_injections:\n{env_injections}capabilities:\n  allows_pushed_head: false\n  allows_target_site: false\n  allows_detached: true\nlifecycle:\n  mode: detached_ok\ncallback_channel: {callback_channel}\nrecording_depth: opaque\n"
        ))
        .unwrap()
    }

    /// The depth a protocol declares is admitted for a launch only when the
    /// executor resolved for it declares that depth for this very protocol
    /// (pairing); opaque needs no declaration. A refusal is typed and nothing
    /// downgrades.
    #[test]
    fn a_depth_is_admitted_only_when_the_resolved_executor_declares_it_for_the_protocol() {
        use crate::protocol_vocabulary::{RecordingDepth, RecordingDepthDeclaration};
        let protocol = |depth: RecordingDepth| {
            let mut descriptor = descriptor("none", "  - { name: TEST_VAR, source: thread_id }\n");
            descriptor.recording_depth = depth;
            descriptor
        };
        let reference = "protocol:ryeos/core/test";
        let declares = |protocol: &str, depth| RecordingDepthDeclaration {
            protocol: protocol.to_owned(),
            depth,
        };
        admit_recording_depth(reference, &protocol(RecordingDepth::Opaque), &[]).unwrap();
        for depth in [
            RecordingDepth::Captured,
            RecordingDepth::Signalled,
            RecordingDepth::Structured,
        ] {
            let another_depth = if depth == RecordingDepth::Captured {
                RecordingDepth::Structured
            } else {
                RecordingDepth::Captured
            };
            for declarations in [
                vec![],
                vec![declares("protocol:ryeos/core/other", depth)],
                vec![declares(reference, another_depth)],
            ] {
                let error =
                    admit_recording_depth(reference, &protocol(depth), &declarations).unwrap_err();
                assert_eq!(error.code(), Some("recording_depth_unavailable"));
                assert!(error.to_string().contains(depth.name()), "{error}");
                assert!(
                    error.to_string().contains("never run at another depth"),
                    "{error}"
                );
            }
            admit_recording_depth(reference, &protocol(depth), &[declares(reference, depth)])
                .unwrap();
        }
    }

    #[test]
    fn composed_recording_depths_read_the_executors_declaration_and_refuse_a_malformed_one() {
        assert!(
            composed_recording_depths(&serde_json::json!({}))
                .unwrap()
                .is_empty()
        );
        let declared = composed_recording_depths(&serde_json::json!({
            "recording_depths": [{"protocol": "protocol:ryeos/core/runtime", "depth": "structured"}]
        }))
        .unwrap();
        assert_eq!(declared.len(), 1);
        assert!(
            composed_recording_depths(&serde_json::json!({
                "recording_depths": [{"protocol": "p", "depth": "deep"}]
            }))
            .is_err()
        );
        assert!(
            composed_recording_depths(&serde_json::json!({
                "recording_depths": [{"protocol": "p", "depth": "opaque", "extra": 1}]
            }))
            .is_err()
        );
    }

    #[test]
    fn load_validation_refuses_an_empty_holding_guarantee_list() {
        let mut descriptor = descriptor("none", "  - { name: TEST_VAR, source: thread_id }\n");
        descriptor.holding = Some(
            serde_json::from_value(serde_json::json!({
                "requires_guarantees": [],
                "filesystem_authority": "node_policy",
                "root_settlement": "trusted_process_group_absent",
            }))
            .unwrap(),
        );
        let error = validate_protocol_descriptor(Path::new("test.yaml"), &descriptor)
            .unwrap_err()
            .to_string();
        assert!(error.contains("holding"), "{error}");
        descriptor.holding = None;
        validate_protocol_descriptor(Path::new("test.yaml"), &descriptor).unwrap();
    }

    #[test]
    fn empty_registry_has_fingerprint() {
        let reg = ProtocolRegistry::empty();
        assert_eq!(reg.fingerprint(), "empty");
        assert_eq!(reg.iter().count(), 0);
    }

    #[test]
    fn require_returns_not_registered_for_missing() {
        let reg = ProtocolRegistry::empty();
        let result = reg.require("protocol:ryeos/core/opaque");
        assert!(result.is_err());
        match result.unwrap_err() {
            ProtocolError::NotRegistered { .. } => {}
            other => panic!("wrong error: {other:?}"),
        }
    }

    #[test]
    fn runtime_socket_requires_socket_and_token_sources() {
        for env_injections in [
            "  - { name: RYEOSD_SOCKET_PATH, source: callback_socket_path }\n",
            "  - { name: RYEOSD_CALLBACK_TOKEN, source: callback_token }\n",
        ] {
            let desc = descriptor("runtime_socket", env_injections);
            assert!(matches!(
                validate_protocol_descriptor(Path::new("/tmp/test.yaml"), &desc),
                Err(ProtocolError::Vocabulary {
                    source:
                        crate::protocol_vocabulary::VocabularyError::RuntimeSocketIncompleteCallbackTransport,
                    ..
                })
            ));
        }
    }

    #[test]
    fn callback_free_protocol_rejects_thread_auth_source() {
        let desc = descriptor(
            "none",
            "  - { name: RYEOSD_THREAD_AUTH_TOKEN, source: thread_auth_token }\n",
        );
        assert!(matches!(
            validate_protocol_descriptor(Path::new("/tmp/test.yaml"), &desc),
            Err(ProtocolError::Vocabulary {
                source:
                    crate::protocol_vocabulary::VocabularyError::CallbackInjectionWithoutChannel { .. },
                ..
            })
        ));
    }

    #[test]
    fn qualification_only_protocol_requires_closed_managed_callback_contract() {
        let mut desc = descriptor(
            "runtime_socket",
            "  - { name: RYEOSD_SOCKET_PATH, source: callback_socket_path }\n  - { name: RYEOSD_CALLBACK_TOKEN, source: callback_token }\n",
        );
        desc.qualification_callback =
            Some(crate::protocols::QualificationCallbackAuthority::ScopedProducer);
        assert!(validate_protocol_descriptor(Path::new("/tmp/test.yaml"), &desc).is_err());
        desc.lifecycle.mode = crate::protocol_vocabulary::LifecycleMode::Managed;
        desc.capabilities.allows_detached = false;
        desc.execution_evidence = Some(
            serde_yaml::from_str(
                "handler: handler:ryeos/core/scoped-qualification-execution-evidence\nconfig: {}\nlimits:\n  max_request_bytes: 2097152\n  max_response_bytes: 2097152\n  max_events: 128\n  max_event_bytes: 65536\n  max_calls: 1\n  max_call_bytes: 65536\n",
            )
            .unwrap(),
        );
        validate_protocol_descriptor(Path::new("/tmp/test.yaml"), &desc).unwrap();
        desc.qualification_callback =
            Some(crate::protocols::QualificationCallbackAuthority::RemoteConsumer);
        validate_protocol_descriptor(Path::new("/tmp/test.yaml"), &desc).unwrap();
        // the pinned lane's snapshot project is a pushed head; a qualification protocol may allow it
        // an open pushed head without the declaration requirement is refused
        desc.capabilities.allows_pushed_head = true;
        assert!(validate_protocol_descriptor(Path::new("/tmp/test.yaml"), &desc).is_err());
        desc.capabilities.pushed_head_requires_declaration = true;
        validate_protocol_descriptor(Path::new("/tmp/test.yaml"), &desc).unwrap();
        desc.capabilities.allows_detached = true;
        assert!(validate_protocol_descriptor(Path::new("/tmp/test.yaml"), &desc).is_err());
        desc.capabilities.allows_detached = false;
        desc.capabilities.allows_target_site = true;
        assert!(validate_protocol_descriptor(Path::new("/tmp/test.yaml"), &desc).is_err());
    }

    #[test]
    fn captured_compatible_callback_requires_closed_bounded_qualification_contract() {
        let mut desc = descriptor(
            "runtime_socket",
            "  - { name: RYEOSD_SOCKET_PATH, source: callback_socket_path }\n  - { name: RYEOSD_CALLBACK_TOKEN, source: callback_token }\n",
        );
        desc.lifecycle.mode = crate::protocol_vocabulary::LifecycleMode::Managed;
        desc.capabilities.allows_detached = false;
        desc.execution_evidence = Some(
            serde_yaml::from_str(
                "handler: handler:ryeos/core/scoped-qualification-execution-evidence\nconfig: {}\nlimits:\n  max_request_bytes: 2097152\n  max_response_bytes: 2097152\n  max_events: 128\n  max_event_bytes: 65536\n  max_calls: 1\n  max_call_bytes: 65536\n",
            )
            .unwrap(),
        );
        let class = crate::protocols::CapturedCompatibleCallback {
            surface_digest: "a".repeat(64),
        };
        let check = |desc: &ProtocolDescriptor| {
            validate_protocol_descriptor(Path::new("/tmp/test.yaml"), desc)
        };

        // The class without a qualification callback authority is refused.
        desc.captured_compatible_callback = Some(class.clone());
        assert!(check(&desc).is_err());

        desc.qualification_callback =
            Some(crate::protocols::QualificationCallbackAuthority::RemoteConsumer);
        check(&desc).unwrap();

        // A surface identity that is not a SHA-256 digest does not name a closed surface.
        let mut bad = desc.clone();
        bad.captured_compatible_callback = Some(crate::protocols::CapturedCompatibleCallback {
            surface_digest: "remote_consumer".into(),
        });
        assert!(check(&bad).is_err());

        // Remote or detached dispatch, sessions and unbounded evidence are refused.
        let mut bad = desc.clone();
        bad.capabilities.allows_detached = true;
        assert!(check(&bad).is_err());
        let mut bad = desc.clone();
        bad.capabilities.allows_target_site = true;
        assert!(check(&bad).is_err());
        let mut bad = desc.clone();
        bad.execution_evidence = None;
        assert!(check(&bad).is_err());
        let mut bad = desc.clone();
        bad.execution_evidence.as_mut().unwrap().limits.max_calls = 2;
        assert!(check(&bad).is_err());

        // The scoped-producer authority drives a daemon-owned process and never joins the class.
        let mut bad = desc.clone();
        bad.qualification_callback =
            Some(crate::protocols::QualificationCallbackAuthority::ScopedProducer);
        assert!(check(&bad).is_err());

        // Ordinary tool callbacks cannot declare the class.
        let mut bad = desc.clone();
        bad.qualification_callback = None;
        assert!(check(&bad).is_err());

        // Unknown fields inside the class are rejected at parse time.
        assert!(
            serde_yaml::from_str::<crate::protocols::CapturedCompatibleCallback>(
                "surface_digest: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\nmethods: []\n"
            )
            .is_err()
        );
    }

    mod delegated_worker_depth {
        use super::*;
        use serde_json::json;

        const SESSION: &str = "protocol:ryeos/core/structured_session";

        fn registry(depth: &str) -> ProtocolRegistry {
            let descriptor: ProtocolDescriptor = serde_yaml::from_str(&format!(
                "kind: protocol\nname: structured_session\ncategory: ryeos/core\nabi_version: v1\nstdin:\n  shape: opaque\nstdout:\n  shape: opaque_bytes\n  mode: terminal\ncapabilities:\n  allows_pushed_head: false\n  allows_target_site: false\n  allows_detached: true\nlifecycle:\n  mode: detached_ok\ncallback_channel: none\nrecording_depth: {depth}\n"
            ))
            .unwrap();
            ProtocolRegistry::from_verified(vec![VerifiedProtocol {
                canonical_ref: SESSION.to_owned(),
                raw_content_digest: "0".repeat(64),
                signer_fingerprint: "test".to_owned(),
                descriptor,
                trust_class: crate::resolution::TrustClass::TrustedBundle,
                bundle_root: PathBuf::new(),
                descriptor_path: PathBuf::new(),
            }])
        }

        fn worker(entries: serde_json::Value) -> serde_json::Value {
            json!({"execution_protocol": SESSION, "recording_depths": entries})
        }

        fn code(result: Result<(), ProtocolError>) -> Option<&'static str> {
            result.unwrap_err().code()
        }

        #[test]
        fn a_worker_with_a_structured_session_entry_is_admitted() {
            let worker = worker(json!([{"protocol": SESSION, "depth": "structured"}]));
            admit_delegated_worker_recording_depth(&registry("structured"), &worker).unwrap();
        }

        #[test]
        fn an_opaque_lesser_or_missing_entry_is_refused_typed() {
            for entries in [
                json!([{"protocol": SESSION, "depth": "opaque"}]),
                json!([{"protocol": SESSION, "depth": "signalled"}]),
                json!([]),
            ] {
                let result = admit_delegated_worker_recording_depth(
                    &registry("structured"),
                    &worker(entries),
                );
                assert_eq!(code(result), Some("recording_depth_unavailable"));
            }
            let mut none = worker(json!([]));
            none.as_object_mut().unwrap().remove("recording_depths");
            assert_eq!(
                code(admit_delegated_worker_recording_depth(
                    &registry("structured"),
                    &none
                )),
                Some("recording_depth_unavailable")
            );
        }

        #[test]
        fn a_worker_naming_the_runtime_protocol_is_refused_typed_even_beside_its_own() {
            let worker = worker(json!([
                {"protocol": SESSION, "depth": "structured"},
                {"protocol": "protocol:ryeos/core/runtime", "depth": "structured"},
            ]));
            assert_eq!(
                code(admit_delegated_worker_recording_depth(
                    &registry("structured"),
                    &worker
                )),
                Some("recording_depth_foreign_protocol")
            );
        }

        #[test]
        fn a_worker_naming_no_protocol_is_refused_typed() {
            let worker = json!({"recording_depths": []});
            assert_eq!(
                code(admit_delegated_worker_recording_depth(
                    &registry("opaque"),
                    &worker
                )),
                Some("recording_depth_unavailable")
            );
        }

        /// Recovery re-judges the worker retained in the prepared launch, which
        /// round-trips through its stored form: it reaches the verdict a fresh
        /// launch reached.
        #[test]
        fn a_retained_worker_is_judged_as_the_fresh_one_was() {
            let registry = registry("structured");
            for entries in [
                json!([{"protocol": SESSION, "depth": "structured"}]),
                json!([{"protocol": SESSION, "depth": "opaque"}]),
                json!([{"protocol": "protocol:ryeos/core/runtime", "depth": "structured"}]),
            ] {
                let fresh = worker(entries);
                let retained: serde_json::Value =
                    serde_json::from_slice(&serde_json::to_vec(&fresh).unwrap()).unwrap();
                assert_eq!(
                    admit_delegated_worker_recording_depth(&registry, &fresh)
                        .map_err(|e| e.to_string()),
                    admit_delegated_worker_recording_depth(&registry, &retained)
                        .map_err(|e| e.to_string())
                );
            }
        }
    }
}
