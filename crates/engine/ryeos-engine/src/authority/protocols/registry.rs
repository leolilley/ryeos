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
         `{declared}`, which this node cannot provide (it provides {provided}); the run is \
         refused and is never started at another depth"
    )]
    RecordingDepthUnavailable {
        canonical_ref: String,
        declared: crate::protocol_vocabulary::RecordingDepth,
        provided: String,
    },
}

impl ProtocolError {
    /// The typed code a refusal carries, where it has one.
    pub fn code(&self) -> Option<&'static str> {
        match self {
            Self::RecordingDepthUnavailable { .. } => Some("recording_depth_unavailable"),
            _ => None,
        }
    }
}

impl ProtocolRegistry {
    /// Load protocol descriptors from the given base roots (system
    /// bundles + optional user root). NO project overlay.
    ///
    /// Each root is scanned for `<root>/<AI_DIR>/protocols/**/*.yaml`.
    /// Descriptors must be signed; the signature is verified against
    /// the trust store.
    pub fn load_base(
        roots: &[(PathBuf, TrustClass)],
        trust_store: &TrustStore,
    ) -> Result<Self, ProtocolError> {
        let mut entries: HashMap<String, VerifiedProtocol> = HashMap::new();
        let mut fingerprint_parts: Vec<String> = Vec::new();

        for (root, root_trust) in roots {
            let protocols_dir = root.join(AI_DIR).join("protocols");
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

    /// Look up a protocol to run it: NotRegistered if missing, and
    /// `RecordingDepthUnavailable` if it declares a depth this node cannot
    /// record. Every launch, resume and continuation resolves its protocol
    /// here before anything is spawned, so a depth the node cannot provide is
    /// refused up front and never downgraded. `get` is the inspection path
    /// and does not refuse.
    pub fn require(&self, canonical_ref: &str) -> Result<&VerifiedProtocol, ProtocolError> {
        let protocol =
            self.entries
                .get(canonical_ref)
                .ok_or_else(|| ProtocolError::NotRegistered {
                    canonical_ref: canonical_ref.to_owned(),
                })?;
        require_provided_recording_depth(canonical_ref, &protocol.descriptor)?;
        Ok(protocol)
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

    if !lillux::signature::verify_signature(
        &sig_header.content_hash,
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
    )?;
    // A resume, continuation or recovery rebuilds its protocol from the
    // admitted closure and never resolves the registry, so the depth the node
    // can provide is refused here too, before anything is spawned.
    require_provided_recording_depth(canonical_ref, descriptor)
}

fn require_provided_recording_depth(
    canonical_ref: &str,
    descriptor: &ProtocolDescriptor,
) -> Result<(), ProtocolError> {
    let declared = descriptor.recording_depth;
    if declared.is_provided() {
        return Ok(());
    }
    Err(ProtocolError::RecordingDepthUnavailable {
        canonical_ref: canonical_ref.to_owned(),
        declared,
        provided: crate::protocol_vocabulary::PROVIDED_RECORDING_DEPTHS
            .iter()
            .map(|depth| depth.name())
            .collect::<Vec<_>>()
            .join(", "),
    })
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

    /// A depth the node cannot record is refused where a protocol is
    /// resolved to run, with its typed code, while inspection still sees it;
    /// a depth it can record resolves.
    #[test]
    fn a_protocol_declaring_an_unavailable_depth_is_refused_to_run_never_downgraded() {
        let verified = |name: &str, depth: crate::protocol_vocabulary::RecordingDepth| {
            let mut descriptor = descriptor("none", "  - { name: TEST_VAR, source: thread_id }\n");
            descriptor.name = name.to_owned();
            descriptor.recording_depth = depth;
            VerifiedProtocol {
                canonical_ref: format!("protocol:ryeos/core/{name}"),
                raw_content_digest: "0".repeat(64),
                signer_fingerprint: "test".to_owned(),
                descriptor,
                trust_class: crate::resolution::TrustClass::TrustedBundle,
                bundle_root: PathBuf::new(),
                descriptor_path: PathBuf::new(),
            }
        };
        use crate::protocol_vocabulary::RecordingDepth;
        let registry = ProtocolRegistry::from_verified(
            RecordingDepth::ALL
                .iter()
                .map(|depth| verified(depth.name(), *depth))
                .collect(),
        );
        for depth in RecordingDepth::ALL {
            let reference = format!("protocol:ryeos/core/{}", depth.name());
            assert!(
                registry.get(&reference).is_some(),
                "{reference} is inspectable"
            );
            let resolved = registry.require(&reference);
            if depth.is_provided() {
                resolved.unwrap();
            } else {
                let error = resolved.unwrap_err();
                assert_eq!(error.code(), Some("recording_depth_unavailable"));
                assert!(error.to_string().contains(depth.name()), "{error}");
                assert!(error.to_string().contains("never started at another depth"));
            }
            // The admitted-closure path used by resume, continuation and
            // recovery refuses the same depths without the registry.
            let descriptor = &registry.get(&reference).unwrap().descriptor;
            let admitted = validate_admitted_protocol_descriptor(&reference, descriptor);
            assert_eq!(
                admitted.is_ok(),
                depth.is_provided(),
                "{reference}: {admitted:?}"
            );
            if let Err(error) = admitted {
                assert_eq!(error.code(), Some("recording_depth_unavailable"));
            }
        }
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
}
