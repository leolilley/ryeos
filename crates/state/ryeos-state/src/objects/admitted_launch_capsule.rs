use anyhow::Context as _;
use base64::Engine as _;
use serde::{Deserialize, Serialize};

use super::{
    EXTERNAL_REALIZATIONS_DERIVED_KEY, ExecutionLaunchDriver, ExecutionLifecycleAuthority,
    ExecutionProjectAuthority, ExecutionRecoveryAuthority, ExternalContentKind,
    ExternalContentMode, ExternalContentRealizationSet, WorkspaceGenerationPair,
    validate_trimmed_control_free,
};

/// Stable refusal code for a product-build reuse request from a launch that
/// carries a workspace input.
pub const PRODUCT_BUILD_REUSE_WORKSPACE_INPUT_REFUSED: &str =
    "product_build_reuse_workspace_input_refused";

/// A launch carrying a captured workspace input never takes part in product
/// build reuse: the input is not part of the reusable digest, so reuse would
/// answer one input with a product built from another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProductBuildReuseRefused;

impl ProductBuildReuseRefused {
    pub const fn code(&self) -> &'static str {
        PRODUCT_BUILD_REUSE_WORKSPACE_INPUT_REFUSED
    }
}

impl std::fmt::Display for ProductBuildReuseRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{PRODUCT_BUILD_REUSE_WORKSPACE_INPUT_REFUSED}: a launch carrying a workspace input is not eligible for product-build reuse"
        )
    }
}

impl std::error::Error for ProductBuildReuseRefused {}

// v17 seals the flat exact node-history policy provenance carried by the v12
// root execution request. v18 binds a remotely adopted invocation to its
// exact target-node operator grant generation; predecessor capsules cannot be
// interpreted as current private-execution authority.
// v19 requires the generic, target-bound environment-contribution projection
// in every prepared managed-runtime launch. Predecessor capsules cannot be
// interpreted as current portable launch authority.
// v20 distinguishes a standalone content-addressed command from an executable
// member overlaid into its complete admitted realization tree. Predecessor
// direct capsules cannot claim that sibling-relative runtime layout.
// v21 requires every serialized execution plan to carry the kind-projected
// per-execution network ceiling. Predecessor plans cannot be reinterpreted as
// having inherited node-policy networking.
// v22 requires the filesystem ceiling beside networking in direct plans.
// Both include admitted parent restrictions before becoming launch authority.
// v23 combines those execution ceilings/mount roots with the daemon-authored
// scheduled-fire coordinate (invocation-only) and independent candidate
// purpose/dual-generation authority (executable-program identity).
// v24 replaces path-mask claims with explicit fixed-parent live confinement
// and admitted-execution-namespace symlink semantics; no predecessor aliases.
// v25 retains independently enforced receiving-kind content contracts in the
// prepared launch, alongside the intersected source/runtime content policy.
// v24 is already allocated to the coordinating fixed-parent confinement cut.
// v27 admits the complete typed root/dependency product-selection list.
// v28 retains exact product receipt proofs separately from semantic program identity.
// v29 requires explicit ordinary endpoint intent and exact selected external
// binding identity in direct plans. Missing predecessor fields are not local
// execution authority and must never be filled from current node preferences.
// v30 classifies product-qualification purpose as executable-program authority.
// v31 binds its explicit qualification subject. v32 is the strict source cut
// for the retained remote-verifier inventory. A verifier's selected policy,
// witness and purpose cannot enter or leave the sealed invocation without
// moving the exact program identity. V34 seals the consumer runtime
// realization and admitted qualification use. V35 requires the closed,
// byte-bounded member-source proof and exact runtime-definition owner on every
// BundleExecutor identity. V37 seals the admitted recipient principal and its
// own scopes into every vault-reading environment authority (project overlay
// and vault namespace), as provider environments already did. V38 records the
// request's live-project intent (`default` or `live`) in every live project
// authority; an explicit live demand is refused wherever the resolved root is
// not live. V39 seals the external-effect authority's unknown-outcome retry
// ceiling, the number of leading retries a runtime may issue after a failure
// that leaves it unknown whether the external system acted. V40 seals the
// thread workload ceiling: the explicit bound on the effect class and
// workspace access that any tool call made from the launch's thread tree may
// reach. V41 seals the captured workspace generation a detached child reads
// as data (`workspace_input`) and the chain a launch originated from
// (`evaluator_origin_chain`), both required-nullable. Every schema change here
// requires a matching
// Operational dispatch-effect replay-index epoch bump, which retires effects
// sealed under predecessor capsule contracts. V43: the direct closure retains
// the executor's `recording_depths` so recovery and session restore can
// re-judge the recording depth without any registry. V44: the sealed
// financial authority names the unit of its spend bound (`unit` on the
// certificate and on the embedded tariff, in place of `currency`), so a
// capsule sealed under V43 no longer decodes.
pub const ADMITTED_LAUNCH_CAPSULE_SCHEMA_VERSION: u32 = 44;
pub const MAX_ADMITTED_LAUNCH_CAPSULE_BYTES: usize = 16 * 1024 * 1024;
pub const ADMITTED_DIRECT_COMMAND_ROOT: &str = "/ryeos/admitted-direct-command";
pub const ADMITTED_DIRECT_PROJECT_ROOT: &str = "/ryeos/admitted-project";

const SEALED_ROOT_INVOCATION_FIELDS: &[&str] = &[
    "captured_history_policy",
    "candidate_evaluation",
    "current_site_id",
    "effective_definition_digest",
    "execution_hints",
    "scheduled_fire",
    "executor_ref",
    "executor_route",
    "handler_context",
    "admitted_operator_authority",
    "item_ref",
    "kind",
    "launch_mode",
    "origin_site_id",
    "parameters",
    "planning_principal",
    "project_authority",
    "project_binding_subject_authority",
    "project_context",
    "product_selections",
    "qualification",
    "ref_bindings",
    "resolved_ref_bindings",
    "requested_by",
    "resolution_output",
    "resolution_subject_authority",
    "resolved_history_policy",
    "resolved_result_policy",
    "runtime_ref",
    "schema_version",
    "target_site_id",
    "usage_subject",
    "usage_subject_asserted_by",
    "validate_only",
    "verified_pinned_version",
    "verified_signer_fingerprint",
    "verified_subject",
    "verified_trust_class",
];

const INVOCATION_ONLY_FIELDS: &[&str] = &[
    "admitted_operator_authority",
    "captured_history_policy",
    "current_site_id",
    "handler_context",
    "launch_mode",
    "origin_site_id",
    "parameters",
    "planning_principal",
    "project_authority",
    "project_binding_subject_authority",
    "project_context",
    "requested_by",
    "scheduled_fire",
    "resolution_subject_authority",
    "resolved_history_policy",
    "target_site_id",
    "usage_subject",
    "usage_subject_asserted_by",
    "validate_only",
];

fn require_exact_keys(
    value: &serde_json::Value,
    expected: &[&str],
    label: &str,
) -> anyhow::Result<()> {
    let object = value
        .as_object()
        .ok_or_else(|| anyhow::anyhow!("{label} must be an object"))?;
    let mut actual = object.keys().map(String::as_str).collect::<Vec<_>>();
    actual.sort_unstable();
    let mut expected = expected.to_vec();
    expected.sort_unstable();
    if actual != expected {
        anyhow::bail!(
            "{label} must contain exactly [{}], got [{}]",
            expected.join(", "),
            actual.join(", ")
        );
    }
    Ok(())
}

fn retained_resolution_projection(value: &serde_json::Value) -> anyhow::Result<serde_json::Value> {
    require_exact_keys(
        value,
        &[
            "ancestors",
            "composed",
            "effective_trust_class",
            "references_edges",
            "referenced_items",
            "root",
            "step_outputs",
        ],
        "sealed resolution",
    )?;
    let mut retained = value.clone();
    let object = retained
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("sealed resolution must be an object"))?;
    object
        .remove("step_outputs")
        .ok_or_else(|| anyhow::anyhow!("sealed resolution has no step_outputs"))?;

    let retain_ancestor = |entry: &mut serde_json::Value| -> anyhow::Result<()> {
        require_exact_keys(
            entry,
            &[
                "added_by",
                "alias_resolution",
                "raw_content",
                "raw_content_digest",
                "requested_id",
                "resolved_ref",
                "signer_fingerprint",
                "source_content_digest",
                "source_path",
                "source_root",
                "source_space",
                "trust_class",
            ],
            "sealed resolution ancestor",
        )?;
        entry
            .as_object_mut()
            .expect("validated resolution ancestor")
            .remove("source_path")
            .ok_or_else(|| anyhow::anyhow!("sealed resolution ancestor has no source_path"))?;
        Ok(())
    };
    retain_ancestor(
        object
            .get_mut("root")
            .ok_or_else(|| anyhow::anyhow!("sealed resolution has no root"))?,
    )?;
    for field in ["ancestors", "referenced_items"] {
        for entry in object
            .get_mut(field)
            .and_then(serde_json::Value::as_array_mut)
            .ok_or_else(|| anyhow::anyhow!("sealed resolution {field} must be an array"))?
        {
            retain_ancestor(entry)?;
        }
    }
    for edge in object
        .get_mut("references_edges")
        .and_then(serde_json::Value::as_array_mut)
        .ok_or_else(|| anyhow::anyhow!("sealed resolution references_edges must be an array"))?
    {
        require_exact_keys(
            edge,
            &[
                "added_by",
                "from_ref",
                "from_source_path",
                "to_ref",
                "to_source_path",
                "to_source_space",
                "trust_class",
            ],
            "sealed resolution edge",
        )?;
        let edge = edge
            .as_object_mut()
            .expect("validated resolution edge object");
        edge.remove("from_source_path")
            .ok_or_else(|| anyhow::anyhow!("sealed resolution edge has no from_source_path"))?;
        edge.remove("to_source_path")
            .ok_or_else(|| anyhow::anyhow!("sealed resolution edge has no to_source_path"))?;
    }
    crate::external_content::products::composition::project_resolution_product_selections_for_identity(&retained)
}

fn admitted_subject_projection(value: &serde_json::Value) -> anyhow::Result<serde_json::Value> {
    require_exact_keys(
        value,
        &[
            "canonical_ref",
            "content_hash",
            "kind",
            "materialized_project_root",
            "metadata",
            "probed_absent",
            "raw_content_digest",
            "resolved_from",
            "shadowed",
            "signature_header",
            "source_content_b64",
            "source_format",
            "source_path",
            "source_root",
            "source_space",
            "subject_resolution_authority",
        ],
        "sealed resolved subject",
    )?;
    let source_format = value
        .get("source_format")
        .ok_or_else(|| anyhow::anyhow!("sealed resolved subject has no source_format"))?;
    require_exact_keys(
        source_format,
        &[
            "extension",
            "parser",
            "signature_after_shebang",
            "signature_prefix",
            "signature_suffix",
        ],
        "sealed subject source format",
    )?;
    let source_bytes = base64::engine::general_purpose::STANDARD
        .decode(
            value
                .get("source_content_b64")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| anyhow::anyhow!("sealed subject source content is not base64"))?,
        )
        .context("decode sealed subject source content")?;
    let source_content =
        String::from_utf8(source_bytes).context("sealed subject source content is not UTF-8")?;
    let source_content_digest = lillux::sha256_hex(source_content.as_bytes());
    let declared_source_digest = value
        .get("content_hash")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("sealed subject has no content_hash"))?;
    if source_content_digest != declared_source_digest {
        anyhow::bail!("sealed subject source-content digest mismatch");
    }
    let signature_prefix = source_format
        .get("signature_prefix")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("sealed subject source format has no signature_prefix"))?;
    let signature_suffix = match source_format.get("signature_suffix") {
        Some(serde_json::Value::Null) => None,
        Some(serde_json::Value::String(value)) => Some(value.as_str()),
        _ => anyhow::bail!("sealed subject signature_suffix is not required-nullable"),
    };
    let raw_content = lillux::signature::strip_signature_lines_with_envelope(
        &source_content,
        signature_prefix,
        signature_suffix,
    );
    let raw_content_digest = lillux::signature::content_hash(&raw_content);
    if value
        .get("raw_content_digest")
        .and_then(serde_json::Value::as_str)
        != Some(raw_content_digest.as_str())
    {
        anyhow::bail!("sealed subject runtime-body digest mismatch");
    }
    Ok(serde_json::json!({
        "canonical_ref": value["canonical_ref"],
        "kind": value["kind"],
        "source_content": source_content,
        "source_content_digest": source_content_digest,
        "raw_content": raw_content,
        "raw_content_digest": raw_content_digest,
        "source_extension": source_format["extension"],
        "parser_ref": source_format["parser"],
    }))
}

/// Derive the portable, executable-program identity from one complete sealed
/// root invocation. The exact-key assertions are intentional: a new sealed
/// field cannot silently enter or escape program identity without updating
/// this classification boundary and its tests.
pub fn project_sealed_root_exact_program(
    sealed_invocation: &serde_json::Value,
) -> anyhow::Result<serde_json::Value> {
    require_exact_keys(
        sealed_invocation,
        SEALED_ROOT_INVOCATION_FIELDS,
        "sealed root invocation",
    )?;
    let mut program = sealed_invocation.clone();
    let object = program
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("sealed root invocation must be an object"))?;
    for field in INVOCATION_ONLY_FIELDS {
        object.remove(*field).ok_or_else(|| {
            anyhow::anyhow!("sealed root invocation is missing classified field {field}")
        })?;
    }
    let subject = admitted_subject_projection(
        object
            .get("verified_subject")
            .ok_or_else(|| anyhow::anyhow!("sealed invocation has no verified_subject"))?,
    )?;
    object.insert("verified_subject".to_string(), subject);
    let resolution = retained_resolution_projection(
        object
            .get("resolution_output")
            .ok_or_else(|| anyhow::anyhow!("sealed invocation has no resolution_output"))?,
    )?;
    object.insert("resolution_output".to_string(), resolution);
    let selectors: crate::external_content::products::composition::ProductSelectionInputs =
        serde_json::from_value(
            object
                .get("product_selections")
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("sealed invocation has no product selections"))?,
        )?;
    object.insert(
        "product_selections".to_owned(),
        crate::external_content::products::composition::product_selection_inputs_semantic_identity(
            &selectors,
        )?,
    );
    Ok(program)
}

pub fn admitted_direct_command_execution_path(
    content_hash: &str,
    source_path: &std::path::Path,
) -> anyhow::Result<std::path::PathBuf> {
    super::thread_snapshot::validate_canonical_hash(
        "admitted direct executable blob hash",
        content_hash,
    )?;
    let file_name = source_path
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("admitted direct command path has no file name"))?;
    if std::path::Path::new(file_name).components().count() != 1 {
        anyhow::bail!("admitted direct command has an unsafe file name");
    }
    Ok(std::path::PathBuf::from(ADMITTED_DIRECT_COMMAND_ROOT)
        .join(content_hash)
        .join(file_name))
}

fn deserialize_required_nullable<'de, D, T>(
    deserializer: D,
) -> std::result::Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

/// One recording depth the resolved executor declared for a protocol, retained
/// in the admitted direct closure. The depth is the closed vocabulary name
/// (`opaque`, `captured`, `signalled`, `structured`) because this crate cannot
/// depend on the engine that owns the vocabulary type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdmittedRecordingDepth {
    pub protocol: String,
    pub depth: String,
}

const ADMITTED_RECORDING_DEPTH_NAMES: [&str; 4] = ["opaque", "captured", "signalled", "structured"];

fn validate_recording_depths(depths: &[AdmittedRecordingDepth]) -> anyhow::Result<()> {
    let mut seen = std::collections::BTreeSet::new();
    for entry in depths {
        validate_trimmed_control_free("recording depth protocol", &entry.protocol, false)?;
        if !ADMITTED_RECORDING_DEPTH_NAMES.contains(&entry.depth.as_str()) {
            anyhow::bail!(
                "admitted recording depth `{}` for protocol `{}` is not a known depth",
                entry.depth,
                entry.protocol
            );
        }
        if !seen.insert((entry.protocol.as_str(), entry.depth.as_str())) {
            anyhow::bail!(
                "admitted recording depths repeat `{}` for protocol `{}`",
                entry.depth,
                entry.protocol
            );
        }
    }
    Ok(())
}

/// Exact, secret-free execution material retained at first admission.
///
/// Recovery may apply stricter current trust and isolation policy, but it
/// must never rebuild these values from mutable runtime, protocol, executor,
/// or kind registries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "driver", rename_all = "snake_case", deny_unknown_fields)]
pub enum AdmittedExecutionClosure {
    ManagedRuntime {
        prepared_runtime_launch: serde_json::Value,
        runtime_descriptor_document: String,
        protocol_descriptor_document: String,
        executor_blob_hash: String,
    },
    DirectItemExecutor {
        execution_plan: serde_json::Value,
        protocol_descriptor_document: String,
        command: AdmittedDirectCommandClosure,
        #[serde(deserialize_with = "deserialize_required_nullable")]
        admitted_project_root: Option<std::path::PathBuf>,
        /// Recording depths the resolved executor declared, retained so a
        /// recovered or restored launch is re-judged without a registry.
        recording_depths: Vec<AdmittedRecordingDepth>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "authority", rename_all = "snake_case", deny_unknown_fields)]
pub enum AdmittedDirectCommandClosure {
    ContentAddressed {
        executable_blob_hash: String,
        /// Exact absolute path at which isolation presents the retained bytes
        /// to the process image. This is behavior-bearing for interpreters and
        /// binaries whose loader resolves adjacent libraries from `$ORIGIN`.
        execution_path: std::path::PathBuf,
        /// Canonical host file the admitted bytes were captured from, when
        /// they came from the host. Not authority: disabled isolation may run
        /// this inode in place of a sealed copy only after re-digesting it to
        /// `executable_blob_hash` and proving the daemon cannot change it, so
        /// a multi-call binary's executable self lookup names the real file.
        /// Its file name is the execution path's file name.
        #[serde(deserialize_with = "deserialize_required_nullable")]
        host_origin: Option<std::path::PathBuf>,
    },
    RealizationMember {
        executable_blob_hash: String,
        realization_id: String,
        realization_manifest_hash: String,
        realization_mount_root: super::ExternalContentMountRoot,
        realization_mount: String,
        relative_path: String,
        /// Exact project-root-relative target at which isolation overlays the
        /// executable descriptor inside the complete read-only realization.
        execution_path: std::path::PathBuf,
    },
    NodePolicy,
}

impl AdmittedExecutionClosure {
    /// The signed protocol descriptor retained at admission, whichever driver
    /// launched the run.
    pub fn protocol_descriptor_document(&self) -> &str {
        match self {
            Self::ManagedRuntime {
                protocol_descriptor_document,
                ..
            }
            | Self::DirectItemExecutor {
                protocol_descriptor_document,
                ..
            } => protocol_descriptor_document,
        }
    }

    pub fn launch_driver(&self) -> ExecutionLaunchDriver {
        match self {
            Self::ManagedRuntime { .. } => ExecutionLaunchDriver::ManagedRuntime,
            Self::DirectItemExecutor { .. } => ExecutionLaunchDriver::DirectItemExecutor,
        }
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        let require_object = |label: &str, value: &serde_json::Value| {
            if value.is_object() {
                Ok(())
            } else {
                anyhow::bail!("{label} must be an object")
            }
        };
        match self {
            Self::ManagedRuntime {
                prepared_runtime_launch,
                runtime_descriptor_document,
                protocol_descriptor_document,
                executor_blob_hash,
            } => {
                require_object("prepared runtime launch", prepared_runtime_launch)?;
                validate_descriptor_document(
                    "admitted runtime descriptor",
                    runtime_descriptor_document,
                )?;
                validate_descriptor_document(
                    "admitted protocol descriptor",
                    protocol_descriptor_document,
                )?;
                super::thread_snapshot::validate_canonical_hash(
                    "admitted managed executor blob hash",
                    executor_blob_hash,
                )?;
            }
            Self::DirectItemExecutor {
                execution_plan,
                protocol_descriptor_document,
                command,
                admitted_project_root,
                recording_depths,
            } => {
                require_object("admitted direct execution plan", execution_plan)?;
                validate_recording_depths(recording_depths)?;
                validate_descriptor_document(
                    "admitted protocol descriptor",
                    protocol_descriptor_document,
                )?;
                if let AdmittedDirectCommandClosure::ContentAddressed {
                    executable_blob_hash,
                    execution_path,
                    host_origin,
                } = command
                {
                    if let Some(host_origin) = host_origin {
                        validate_absolute_normalized_path(
                            "admitted direct command host origin",
                            host_origin,
                        )?;
                        if host_origin.file_name() != execution_path.file_name() {
                            anyhow::bail!(
                                "admitted direct command host origin names a different file than its execution path"
                            );
                        }
                    }
                    super::thread_snapshot::validate_canonical_hash(
                        "admitted direct executable blob hash",
                        executable_blob_hash,
                    )?;
                    validate_absolute_normalized_path(
                        "admitted direct execution path",
                        execution_path,
                    )?;
                    let expected = admitted_direct_command_execution_path(
                        executable_blob_hash,
                        execution_path,
                    )?;
                    if &expected != execution_path {
                        anyhow::bail!(
                            "admitted direct execution path does not match its content-addressed namespace"
                        );
                    }
                }
                if let AdmittedDirectCommandClosure::RealizationMember {
                    executable_blob_hash,
                    realization_id,
                    realization_manifest_hash,
                    realization_mount_root,
                    realization_mount,
                    relative_path,
                    execution_path,
                } = command
                {
                    super::thread_snapshot::validate_canonical_hash(
                        "admitted realization command blob hash",
                        executable_blob_hash,
                    )?;
                    super::thread_snapshot::validate_canonical_hash(
                        "admitted realization command manifest hash",
                        realization_manifest_hash,
                    )?;
                    if realization_id.is_empty()
                        || realization_id.len() > 64
                        || !realization_id.bytes().all(|byte| {
                            byte.is_ascii_lowercase()
                                || byte.is_ascii_digit()
                                || matches!(byte, b'_' | b'-')
                        })
                    {
                        anyhow::bail!("admitted realization command id is not canonical");
                    }
                    super::validate_canonical_project_relative_path(realization_mount)?;
                    super::validate_canonical_project_relative_path(relative_path)?;
                    validate_absolute_normalized_path(
                        "admitted realization command execution path",
                        execution_path,
                    )?;
                    let expected = realization_mount_root
                        .destination(
                            Some(std::path::Path::new(ADMITTED_DIRECT_PROJECT_ROOT)),
                            realization_mount,
                        )?
                        .join(relative_path);
                    if execution_path != &expected {
                        anyhow::bail!(
                            "admitted realization command path contradicts its mount/member coordinate"
                        );
                    }
                }
                if let Some(root) = admitted_project_root {
                    if root.components().count() < 2
                        || !root.is_absolute()
                        || root.components().enumerate().any(|(index, component)| {
                            !matches!(
                                (index, component),
                                (0, std::path::Component::RootDir)
                                    | (_, std::path::Component::Normal(_))
                            )
                        })
                    {
                        anyhow::bail!(
                            "admitted direct project root must be absolute and normalized"
                        );
                    }
                    if root.to_str().is_none() {
                        anyhow::bail!("admitted direct project root must be valid UTF-8");
                    }
                }
            }
        }
        Ok(())
    }
}

pub const MAX_ADMITTED_DESCRIPTOR_BYTES: u64 = 256 * 1024;

fn validate_descriptor_document(label: &str, document: &str) -> anyhow::Result<()> {
    if document.is_empty()
        || u64::try_from(document.len())
            .ok()
            .is_none_or(|bytes| bytes > MAX_ADMITTED_DESCRIPTOR_BYTES)
    {
        anyhow::bail!("{label} document must contain 1..={MAX_ADMITTED_DESCRIPTOR_BYTES} bytes");
    }
    if document.contains('\0') {
        anyhow::bail!("{label} document contains NUL");
    }
    Ok(())
}

fn validate_absolute_normalized_path(label: &str, path: &std::path::Path) -> anyhow::Result<()> {
    if path.components().count() < 2
        || !path.is_absolute()
        || path.components().enumerate().any(|(index, component)| {
            !matches!(
                (index, component),
                (0, std::path::Component::RootDir) | (_, std::path::Component::Normal(_))
            )
        })
        || path.to_str().is_none()
    {
        anyhow::bail!("{label} must be an absolute normalized UTF-8 path");
    }
    Ok(())
}

fn descriptor_document_identity(label: &str, document: &str) -> anyhow::Result<(String, String)> {
    validate_descriptor_document(label, document)?;
    let header =
        lillux::signature::parse_signature_line(document.lines().next().unwrap_or(""), "#", None)
            .ok_or_else(|| anyhow::anyhow!("{label} has no valid signature header"))?;
    let body = lillux::signature::strip_signature_lines(document);
    let observed = lillux::signature::content_hash(&body);
    if observed != header.content_hash {
        anyhow::bail!("{label} body contradicts its signature content hash");
    }
    Ok((observed, header.signer_fingerprint))
}

/// Immutable daemon-minted accounting scope sealed with an admitted launch.
/// A paid descendant reserves against exactly these identities; recovery
/// rejects a ledger that cannot satisfy them and never remints allowance
/// from configured limits alone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdmittedAccountingScope {
    pub budget_authority_site_id: String,
    pub ledger_epoch: u64,
    pub execution_budget_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub directive_budget_id: Option<String>,
}

impl AdmittedAccountingScope {
    pub fn validate(&self) -> anyhow::Result<()> {
        validate_trimmed_control_free(
            "accounting scope site",
            &self.budget_authority_site_id,
            false,
        )?;
        validate_trimmed_control_free(
            "accounting scope execution budget id",
            &self.execution_budget_id,
            false,
        )?;
        if let Some(directive_budget_id) = &self.directive_budget_id {
            validate_trimmed_control_free(
                "accounting scope directive budget id",
                directive_budget_id,
                false,
            )?;
        }
        if self.ledger_epoch == 0 {
            anyhow::bail!("accounting scope ledger epoch must be positive");
        }
        Ok(())
    }
}

/// Highest durable-effect class a ceilinged thread's tool calls may reach.
/// `Live` is the widest (an unrecorded, externally acting call); `Recorded` is
/// the narrowest. A ceiling admits its own class and every narrower one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThreadEffectCeiling {
    Recorded,
    Sealed,
    Live,
}

impl ThreadEffectCeiling {
    /// Effect-class labels this ceiling admits, using the grant's spelling
    /// (`live` is the label of a call that declares no durable class).
    pub const fn admitted_labels(self) -> &'static [&'static str] {
        match self {
            Self::Recorded => &["recorded"],
            Self::Sealed => &["recorded", "sealed"],
            Self::Live => &["live", "recorded", "sealed"],
        }
    }
}

/// Workspace relationship a ceilinged thread's tool calls may use. A ceiling
/// never admits exclusive access to the live workspace: exclusivity needs the
/// owning root quiesced, which a thread that keeps running cannot offer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThreadWorkspaceCeiling {
    ImmutableCurrentGeneration,
}

/// Bound on the workload authority of every tool call made from a thread and
/// from the threads it spawns. It is sealed with the launch, carried on the
/// thread's callback bearer, and only ever narrowed when a thread spawns
/// another.
///
/// There is deliberately no `Default`: every launch and spawn context must
/// state its ceiling, so a spawn path that forgets to carry it does not
/// compile. `Unbounded` is the explicit statement that nothing bounds the
/// thread; it belongs to a launch with no parent execution context and is
/// obtained through [`ThreadWorkloadCeiling::node_root`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "ceiling", rename_all = "snake_case", deny_unknown_fields)]
pub enum ThreadWorkloadCeiling {
    Unbounded,
    Bounded {
        max_effect_class: ThreadEffectCeiling,
        workspace_access: ThreadWorkspaceCeiling,
    },
}

impl ThreadWorkloadCeiling {
    /// The ceiling of a launch that has no parent execution context. Only
    /// root launch sites (and tests) may call this; every spawn from a running
    /// thread derives its ceiling from the parent's with [`Self::meet`].
    pub const fn node_root() -> Self {
        Self::Unbounded
    }

    pub const fn is_bounded(&self) -> bool {
        matches!(self, Self::Bounded { .. })
    }

    /// The greatest ceiling no wider than either operand: `Unbounded` is the
    /// identity and two bounded ceilings take the narrower value per field.
    pub fn meet(self, other: Self) -> Self {
        match (self, other) {
            (Self::Unbounded, narrowed) | (narrowed, Self::Unbounded) => narrowed,
            (
                Self::Bounded {
                    max_effect_class: left_effect,
                    workspace_access: left_workspace,
                },
                Self::Bounded {
                    max_effect_class: right_effect,
                    workspace_access: right_workspace,
                },
            ) => Self::Bounded {
                max_effect_class: left_effect.min(right_effect),
                workspace_access: left_workspace.min(right_workspace),
            },
        }
    }
}

pub const MAX_BUNDLE_EXECUTOR_PROOF_BYTES: usize = 5_439_492;
const MAX_PROOF_METADATA_BYTES: usize = 65_536;
const MAX_SIGNED_EXECUTOR_MANIFEST_REF_BYTES: usize = 16 * 1024;
const MAX_EXECUTOR_MANIFEST_OBJECT_BYTES: usize = 1024 * 1024;
const MAX_EXECUTOR_ITEM_SOURCE_OBJECT_BYTES: usize = 64 * 1024;
const MAX_SIGNED_ITEM_SOURCE_SIDECAR_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum RetainedItemSpaceV1 {
    Project,
    Bundle,
    Node,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum RetainedTrustClassV1 {
    TrustedBundle,
    TrustedProject,
    TrustedNode,
    UntrustedProject,
    Unsigned,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "origin", rename_all = "snake_case", deny_unknown_fields)]
pub enum BundleExecutorRequestOriginV1 {
    WrapperBundle { wrapper_bundle_name: String },
    QualifiedBundleAlias { bundle_alias: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SelectedBundleIdentityV1 {
    pub name: String,
    pub body_digest: String,
    pub signer_fingerprint: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetainedRuntimeDefinitionOwnerV1 {
    pub requested_id: String,
    pub canonical_ref: String,
    pub source_space: RetainedItemSpaceV1,
    pub trust_class: RetainedTrustClassV1,
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub signer_fingerprint: Option<String>,
    pub content_hash: String,
    pub raw_content_digest: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetainedRuntimeBinarySelectionV1 {
    pub definition_owner: RetainedRuntimeDefinitionOwnerV1,
    /// Exact zero-based position in the authenticated runtime executor chain.
    pub definition_owner_chain_index: usize,
    pub authored_command: String,
    pub expanded_command: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleExecutorMemberSourceProofV1 {
    pub requested_binary_ref: String,
    pub request_origin: BundleExecutorRequestOriginV1,
    pub selected_bundle: SelectedBundleIdentityV1,
    pub runtime_selection: RetainedRuntimeBinarySelectionV1,
    pub selected_item_ref: String,
    pub target_triple: String,
    pub item_source_hash: String,
    pub expected_mode: u32,
    pub signed_executor_manifest_ref: Vec<u8>,
    pub executor_manifest_object: serde_json::Value,
    pub item_source_object: serde_json::Value,
    pub signed_item_source_sidecar: Vec<u8>,
}

impl BundleExecutorMemberSourceProofV1 {
    pub fn validate(
        &self,
        executor_manifest_hash: &str,
        executor_manifest_signer: &str,
        executable_content_hash: &str,
    ) -> anyhow::Result<()> {
        let validate_hash =
            |label: &str, hash: &str| super::thread_snapshot::validate_canonical_hash(label, hash);
        validate_hash(
            "selected Bundle body digest",
            &self.selected_bundle.body_digest,
        )?;
        validate_hash(
            "selected Bundle signer",
            &self.selected_bundle.signer_fingerprint,
        )?;
        validate_hash("executor manifest hash", executor_manifest_hash)?;
        validate_hash("executor manifest signer", executor_manifest_signer)?;
        validate_hash("executable content hash", executable_content_hash)?;
        validate_hash("ItemSource hash", &self.item_source_hash)?;
        validate_hash(
            "runtime definition content hash",
            &self.runtime_selection.definition_owner.content_hash,
        )?;
        validate_hash(
            "runtime definition raw content digest",
            &self.runtime_selection.definition_owner.raw_content_digest,
        )?;
        if let Some(signer) = &self.runtime_selection.definition_owner.signer_fingerprint {
            validate_hash("runtime definition signer", signer)?;
        }
        validate_trimmed_control_free("requested binary ref", &self.requested_binary_ref, false)?;
        validate_trimmed_control_free(
            "selected executor member ref",
            &self.selected_item_ref,
            false,
        )?;
        validate_trimmed_control_free("executor target triple", &self.target_triple, false)?;
        validate_trimmed_control_free("selected Bundle name", &self.selected_bundle.name, false)?;
        validate_trimmed_control_free(
            "runtime owner requested id",
            &self.runtime_selection.definition_owner.requested_id,
            false,
        )?;
        validate_trimmed_control_free(
            "runtime owner canonical ref",
            &self.runtime_selection.definition_owner.canonical_ref,
            false,
        )?;
        validate_trimmed_control_free(
            "runtime authored command",
            &self.runtime_selection.authored_command,
            false,
        )?;
        if self.runtime_selection.expanded_command != self.requested_binary_ref {
            anyhow::bail!(
                "runtime expanded command differs from successful binary resolver request"
            );
        }
        let requested = self
            .requested_binary_ref
            .strip_prefix("bin:")
            .ok_or_else(|| anyhow::anyhow!("BundleExecutor proof request must use bin: form"))?;
        let (alias, name) = match requested.split_once('/') {
            Some((alias, name)) if !name.contains('/') => (Some(alias), name),
            Some(_) => {
                anyhow::bail!("BundleExecutor proof request has a noncanonical qualified shape")
            }
            None => (None, requested),
        };
        let selected_name = if alias.is_none() { name.trim() } else { name };
        if selected_name.is_empty()
            || selected_name.contains('/')
            || selected_name.contains("..")
            || selected_name.starts_with('.')
            || selected_name.chars().any(char::is_whitespace)
            || selected_name.chars().any(char::is_control)
            || self.selected_item_ref != format!("bin/{}/{selected_name}", self.target_triple)
        {
            anyhow::bail!("selected executor member does not derive from the exact binary request");
        }
        if !safe_bundle_member_segment(&self.target_triple)
            || !safe_bundle_member_segment(&self.selected_bundle.name)
        {
            anyhow::bail!("BundleExecutor proof contains an unsafe target or Bundle segment");
        }
        match (&self.request_origin, alias) {
            (
                BundleExecutorRequestOriginV1::WrapperBundle {
                    wrapper_bundle_name,
                },
                None,
            ) if wrapper_bundle_name == &self.selected_bundle.name => {}
            (BundleExecutorRequestOriginV1::QualifiedBundleAlias { bundle_alias }, Some(alias))
                if bundle_alias == alias && bundle_alias == &self.selected_bundle.name => {}
            _ => {
                anyhow::bail!("BundleExecutor request origin contradicts selected Bundle identity")
            }
        }
        if self.signed_executor_manifest_ref.len() > MAX_SIGNED_EXECUTOR_MANIFEST_REF_BYTES
            || self.signed_item_source_sidecar.len() > MAX_SIGNED_ITEM_SOURCE_SIDECAR_BYTES
        {
            anyhow::bail!("BundleExecutor signed proof document exceeds its byte ceiling");
        }
        let manifest = lillux::canonical_json_bounded(
            &self.executor_manifest_object,
            MAX_EXECUTOR_MANIFEST_OBJECT_BYTES,
        )?;
        if manifest.len() > MAX_EXECUTOR_MANIFEST_OBJECT_BYTES
            || lillux::sha256_hex(&manifest) != executor_manifest_hash
        {
            anyhow::bail!(
                "BundleExecutor manifest object exceeds its byte ceiling or hash identity"
            );
        }
        let signed_ref = std::str::from_utf8(&self.signed_executor_manifest_ref)?;
        let (signature_line, manifest_body) = signed_ref
            .split_once('\n')
            .ok_or_else(|| anyhow::anyhow!("BundleExecutor signed manifest ref is malformed"))?;
        let header = lillux::signature::parse_signature_line(signature_line, "#", None)
            .ok_or_else(|| anyhow::anyhow!("BundleExecutor signed manifest header is malformed"))?;
        let expected_manifest_body =
            format!("ryeos:bundle-executor-manifest\n{executor_manifest_hash}\n");
        let signature_base64 =
            lillux::signature::envelope::ed25519_field_base64(&header.signature_b64).map_err(
                |refusal| anyhow::anyhow!("signed manifest signature refused: {}", refusal.code()),
            )?;
        let signature = base64::engine::general_purpose::STANDARD
            .decode(signature_base64)
            .context("decode BundleExecutor signed manifest signature")?;
        if manifest_body != expected_manifest_body
            || header.signer_fingerprint != executor_manifest_signer
            || header.content_hash != lillux::signature::content_hash(manifest_body)
            || signature.len() != 64
            || base64::engine::general_purpose::STANDARD.encode(&signature) != signature_base64
        {
            anyhow::bail!("BundleExecutor signed manifest ref contradicts its manifest identity");
        }
        let manifest_object = self
            .executor_manifest_object
            .as_object()
            .ok_or_else(|| anyhow::anyhow!("BundleExecutor manifest object must be an object"))?;
        let item_source_hashes = manifest_object
            .get("item_source_hashes")
            .and_then(serde_json::Value::as_object)
            .ok_or_else(|| anyhow::anyhow!("BundleExecutor manifest lacks item_source_hashes"))?;
        if manifest_object.len() != 2
            || manifest_object
                .get("kind")
                .and_then(serde_json::Value::as_str)
                != Some("source_manifest")
            || item_source_hashes
                .get(&self.selected_item_ref)
                .and_then(serde_json::Value::as_str)
                != Some(self.item_source_hash.as_str())
        {
            anyhow::bail!("BundleExecutor manifest does not select the retained ItemSource");
        }
        let item_source = lillux::canonical_json_bounded(
            &self.item_source_object,
            MAX_EXECUTOR_ITEM_SOURCE_OBJECT_BYTES,
        )?;
        if item_source.len() > MAX_EXECUTOR_ITEM_SOURCE_OBJECT_BYTES
            || lillux::sha256_hex(&item_source) != self.item_source_hash
        {
            anyhow::bail!("BundleExecutor ItemSource object exceeds its ceiling or hash identity");
        }
        let item_source_object = self
            .item_source_object
            .as_object()
            .ok_or_else(|| anyhow::anyhow!("BundleExecutor ItemSource must be an object"))?;
        let blob_hash = item_source_object
            .get("content_blob_hash")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("BundleExecutor ItemSource has no content blob hash"))?;
        validate_hash("BundleExecutor content blob hash", blob_hash)?;
        let mode = item_source_object
            .get("mode")
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| anyhow::anyhow!("BundleExecutor ItemSource has no numeric mode"))?;
        if item_source_object.len() != 6
            || item_source_object
                .get("kind")
                .and_then(serde_json::Value::as_str)
                != Some("item_source")
            || item_source_object
                .get("item_ref")
                .and_then(serde_json::Value::as_str)
                != Some(self.selected_item_ref.as_str())
            || item_source_object
                .get("integrity")
                .and_then(serde_json::Value::as_str)
                != Some(format!("sha256:{blob_hash}").as_str())
            || item_source_object.get("signature_info") != Some(&serde_json::Value::Null)
            || blob_hash != executable_content_hash
            || mode != u64::from(self.expected_mode)
            || mode > 0o777
            || mode & 0o111 == 0
        {
            anyhow::bail!("BundleExecutor ItemSource contradicts its retained member or mode");
        }
        let sidecar = std::str::from_utf8(&self.signed_item_source_sidecar)?;
        let (sidecar_header, sidecar_body) = sidecar
            .split_once('\n')
            .ok_or_else(|| anyhow::anyhow!("BundleExecutor ItemSource sidecar is malformed"))?;
        let sidecar_header = lillux::signature::parse_signature_line(sidecar_header, "#", None)
            .ok_or_else(|| {
                anyhow::anyhow!("BundleExecutor ItemSource sidecar header is malformed")
            })?;
        let sidecar_signature_base64 =
            lillux::signature::envelope::ed25519_field_base64(&sidecar_header.signature_b64)
                .map_err(|refusal| {
                    anyhow::anyhow!("sidecar signature refused: {}", refusal.code())
                })?;
        let sidecar_signature = base64::engine::general_purpose::STANDARD
            .decode(sidecar_signature_base64)
            .context("decode BundleExecutor ItemSource sidecar signature")?;
        let canonical_item_source = std::str::from_utf8(&item_source)?;
        if sidecar_body != canonical_item_source
            || sidecar_header.signer_fingerprint != executor_manifest_signer
            || sidecar_header.content_hash != lillux::signature::content_hash(sidecar_body)
            || sidecar_signature.len() != 64
            || base64::engine::general_purpose::STANDARD.encode(&sidecar_signature)
                != sidecar_signature_base64
        {
            anyhow::bail!("BundleExecutor ItemSource sidecar contradicts retained source identity");
        }
        let full = lillux::canonical_json_bytes_bounded(self, MAX_BUNDLE_EXECUTOR_PROOF_BYTES)?;
        let encoded_signed_ref = lillux::canonical_json_bytes_bounded(
            &self.signed_executor_manifest_ref,
            MAX_BUNDLE_EXECUTOR_PROOF_BYTES,
        )?;
        let encoded_sidecar = lillux::canonical_json_bytes_bounded(
            &self.signed_item_source_sidecar,
            MAX_BUNDLE_EXECUTOR_PROOF_BYTES,
        )?;
        let document_bytes =
            encoded_signed_ref.len() + manifest.len() + item_source.len() + encoded_sidecar.len();
        let metadata_bytes = full.len().checked_sub(document_bytes).ok_or_else(|| {
            anyhow::anyhow!("BundleExecutor proof document accounting exceeds its encoding")
        })?;
        if metadata_bytes > MAX_PROOF_METADATA_BYTES {
            anyhow::bail!("BundleExecutor proof metadata exceeds its aggregate byte ceiling");
        }
        Ok(())
    }
}

fn safe_bundle_member_segment(value: &str) -> bool {
    !value.is_empty()
        && !value.starts_with('.')
        && !value.contains("..")
        && !value.contains('/')
        && !value.contains('\\')
        && !value.chars().any(char::is_whitespace)
        && !value.chars().any(char::is_control)
}

pub(crate) fn validate_bundle_executor_plan_proof(
    execution_plan: &serde_json::Value,
    executable_identity: &DirectExecutableIdentity,
) -> anyhow::Result<()> {
    let plan_command = execution_plan
        .get("nodes")
        .and_then(serde_json::Value::as_array)
        .and_then(|nodes| nodes.first())
        .filter(|node| {
            node.get("node_type").and_then(serde_json::Value::as_str) == Some("dispatch_subprocess")
        })
        .and_then(|node| node.get("spec"))
        .and_then(|spec| spec.get("verified_command"));
    match executable_identity {
        DirectExecutableIdentity::BundleExecutor {
            member_source_proof,
            ..
        } => {
            if plan_command
                .and_then(|command| command.get("authority"))
                .and_then(serde_json::Value::as_str)
                != Some("bundle_executor")
            {
                anyhow::bail!("BundleExecutor identity contradicts exact plan command authority");
            }
            let provider = plan_command
                .and_then(|command| command.get("provider"))
                .ok_or_else(|| anyhow::anyhow!("BundleExecutor plan has no member-source proof"))?;
            let encoded = provider
                .get("member_source_proof")
                .ok_or_else(|| anyhow::anyhow!("BundleExecutor plan has no member-source proof"))?;
            let retained: BundleExecutorMemberSourceProofV1 =
                serde_json::from_value(encoded.clone())
                    .context("decode BundleExecutor plan member-source proof")?;
            if &retained != member_source_proof {
                anyhow::bail!(
                    "BundleExecutor member-source proof contradicts exact execution plan"
                );
            }
            if provider.get("runtime_selection")
                != Some(&serde_json::to_value(&retained.runtime_selection)?)
            {
                anyhow::bail!(
                    "BundleExecutor proof owner contradicts runtime selection in exact plan"
                );
            }
            let owner_index = retained.runtime_selection.definition_owner_chain_index;
            let chain = execution_plan
                .get("executor_chain")
                .and_then(serde_json::Value::as_array)
                .ok_or_else(|| {
                    anyhow::anyhow!("BundleExecutor plan has no executor-chain positions")
                })?;
            let owner = &retained.runtime_selection.definition_owner;
            if chain.get(owner_index).and_then(serde_json::Value::as_str)
                != Some(owner.requested_id.as_str())
            {
                anyhow::bail!(
                    "BundleExecutor runtime owner is not at its retained executor-chain position"
                );
            }
            if owner_index == 0 {
                if execution_plan
                    .get("root_ref")
                    .and_then(serde_json::Value::as_str)
                    != Some(owner.canonical_ref.as_str())
                    || owner.requested_id != owner.canonical_ref
                {
                    anyhow::bail!("BundleExecutor root runtime owner differs from exact plan root");
                }
            } else {
                let authorities = execution_plan
                    .get("executor_authorities")
                    .and_then(serde_json::Value::as_array)
                    .ok_or_else(|| {
                        anyhow::anyhow!("BundleExecutor plan has no executor authorities")
                    })?;
                let authority = authorities.get(owner_index - 1).ok_or_else(|| {
                    anyhow::anyhow!("BundleExecutor runtime owner position has no authority")
                })?;
                let expected_space = match owner.source_space {
                    RetainedItemSpaceV1::Project => "project",
                    RetainedItemSpaceV1::Bundle => "bundle",
                    RetainedItemSpaceV1::Node => "node",
                };
                let expected_trust = match owner.trust_class {
                    RetainedTrustClassV1::TrustedBundle => "trusted_bundle",
                    RetainedTrustClassV1::TrustedProject => "trusted_project",
                    RetainedTrustClassV1::TrustedNode => "trusted_node",
                    RetainedTrustClassV1::UntrustedProject => "untrusted_project",
                    RetainedTrustClassV1::Unsigned => "unsigned",
                };
                if authority
                    .get("requested_id")
                    .and_then(serde_json::Value::as_str)
                    != Some(owner.requested_id.as_str())
                    || authority
                        .get("canonical_ref")
                        .and_then(serde_json::Value::as_str)
                        != Some(owner.canonical_ref.as_str())
                    || authority
                        .get("source_space")
                        .and_then(serde_json::Value::as_str)
                        != Some(expected_space)
                    || authority
                        .get("trust_class")
                        .and_then(serde_json::Value::as_str)
                        != Some(expected_trust)
                    || authority.get("signer_fingerprint")
                        != Some(&serde_json::to_value(&owner.signer_fingerprint)?)
                    || authority
                        .get("content_hash")
                        .and_then(serde_json::Value::as_str)
                        != Some(owner.content_hash.as_str())
                    || authority
                        .get("raw_content_digest")
                        .and_then(serde_json::Value::as_str)
                        != Some(owner.raw_content_digest.as_str())
                {
                    anyhow::bail!(
                        "BundleExecutor runtime owner differs from the indexed executor authority"
                    );
                }
            }
        }
        DirectExecutableIdentity::CapturedContent { .. } | DirectExecutableIdentity::NodePolicy => {
            if plan_command
                .and_then(|command| command.get("authority"))
                .and_then(serde_json::Value::as_str)
                == Some("bundle_executor")
            {
                anyhow::bail!(
                    "BundleExecutor plan cannot be represented by a proofless executable identity"
                );
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "authority", rename_all = "snake_case", deny_unknown_fields)]
pub enum DirectExecutableIdentity {
    BundleExecutor {
        content_hash: String,
        executor_manifest_hash: String,
        executor_manifest_signer_fingerprint: String,
        member_source_proof: BundleExecutorMemberSourceProofV1,
    },
    CapturedContent {
        content_hash: String,
    },
    /// The exact command spelling remains sealed in `execution_plan_hash`, but
    /// executable authorization comes from the node's signed isolation policy
    /// rather than a bundle/CAS content identity. This driver is not eligible
    /// for autonomous restart recovery.
    NodePolicy,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "space", rename_all = "snake_case", deny_unknown_fields)]
pub enum DirectRootSourceIdentity {
    Project,
    Bundle {
        manifest_hash: String,
        manifest_signer_fingerprint: String,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DirectRuntimeSourceSpace {
    Project,
    Bundle,
}

/// Exact runtime descriptor identity selected by the executor-chain build for
/// a direct item launch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectRuntimeIdentity {
    pub runtime_ref: String,
    pub runtime_source_space: DirectRuntimeSourceSpace,
    pub runtime_content_hash: String,
    pub runtime_signer_fingerprint: String,
    pub runtime_bundle_manifest_hash: Option<String>,
    pub runtime_bundle_signer_fingerprint: Option<String>,
}

/// Exact installed code closure selected for one admitted launch. References
/// remain useful diagnostics, but recovery authorization comes from these
/// verified content identities rather than from re-looking up those names in
/// the current registries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "driver", rename_all = "snake_case", deny_unknown_fields)]
pub enum AdmittedLaunchArtifactIdentity {
    ManagedRuntime {
        runtime_ref: String,
        runtime_content_hash: String,
        runtime_signer_fingerprint: String,
        protocol_ref: String,
        protocol_content_hash: String,
        protocol_signer_fingerprint: String,
        executor_ref: String,
        executor_content_hash: String,
        executor_bundle_manifest_hash: String,
        executor_bundle_signer_fingerprint: String,
    },
    DirectItemExecutor {
        executor_ref: String,
        root_subject_source_content_digest: String,
        root_subject_signer_fingerprint: Option<String>,
        root_subject_source_identity: DirectRootSourceIdentity,
        protocol_ref: String,
        protocol_content_hash: String,
        protocol_signer_fingerprint: String,
        execution_plan_hash: String,
        executable_identity: DirectExecutableIdentity,
        runtime_identity: DirectRuntimeIdentity,
    },
}

impl AdmittedLaunchArtifactIdentity {
    pub fn validate(&self) -> anyhow::Result<()> {
        let validate_hash = |label: &str, value: &str| {
            super::thread_snapshot::validate_canonical_hash(label, value)
        };
        let validate_signer = |label: &str, value: &str| validate_hash(label, value);
        match self {
            Self::ManagedRuntime {
                runtime_ref,
                runtime_content_hash,
                runtime_signer_fingerprint,
                protocol_ref,
                protocol_content_hash,
                protocol_signer_fingerprint,
                executor_ref,
                executor_content_hash,
                executor_bundle_manifest_hash,
                executor_bundle_signer_fingerprint,
            } => {
                for (label, value) in [
                    ("runtime ref", runtime_ref),
                    ("protocol ref", protocol_ref),
                    ("executor ref", executor_ref),
                ] {
                    validate_trimmed_control_free(label, value, false)?;
                }
                for (label, value) in [
                    ("runtime signer", runtime_signer_fingerprint),
                    ("protocol signer", protocol_signer_fingerprint),
                    ("executor bundle signer", executor_bundle_signer_fingerprint),
                ] {
                    validate_signer(label, value)?;
                }
                for (label, value) in [
                    ("runtime content hash", runtime_content_hash),
                    ("protocol content hash", protocol_content_hash),
                    ("executor content hash", executor_content_hash),
                    (
                        "executor bundle manifest hash",
                        executor_bundle_manifest_hash,
                    ),
                ] {
                    validate_hash(label, value)?;
                }
            }
            Self::DirectItemExecutor {
                executor_ref,
                root_subject_source_content_digest,
                root_subject_signer_fingerprint,
                root_subject_source_identity,
                protocol_ref,
                protocol_content_hash,
                protocol_signer_fingerprint,
                execution_plan_hash,
                executable_identity,
                runtime_identity,
            } => {
                validate_trimmed_control_free("executor ref", executor_ref, false)?;
                validate_hash(
                    "root subject source content digest",
                    root_subject_source_content_digest,
                )?;
                if let Some(signer) = root_subject_signer_fingerprint {
                    validate_signer("root subject signer", signer)?;
                }
                match root_subject_source_identity {
                    DirectRootSourceIdentity::Project => {}
                    DirectRootSourceIdentity::Bundle {
                        manifest_hash,
                        manifest_signer_fingerprint,
                    } => {
                        if root_subject_signer_fingerprint.is_none() {
                            anyhow::bail!("bundle direct root has no verified subject signer");
                        }
                        validate_hash("root source manifest hash", manifest_hash)?;
                        validate_signer(
                            "root source manifest signer",
                            manifest_signer_fingerprint,
                        )?;
                    }
                }
                validate_trimmed_control_free("protocol ref", protocol_ref, false)?;
                validate_hash("protocol content hash", protocol_content_hash)?;
                validate_signer("protocol signer", protocol_signer_fingerprint)?;
                validate_hash("execution plan hash", execution_plan_hash)?;
                match executable_identity {
                    DirectExecutableIdentity::BundleExecutor {
                        content_hash,
                        executor_manifest_hash,
                        executor_manifest_signer_fingerprint,
                        member_source_proof,
                    } => {
                        validate_hash("verified executable content hash", content_hash)?;
                        validate_hash("executor bundle manifest hash", executor_manifest_hash)?;
                        validate_signer(
                            "executor bundle manifest signer",
                            executor_manifest_signer_fingerprint,
                        )?;
                        member_source_proof.validate(
                            executor_manifest_hash,
                            executor_manifest_signer_fingerprint,
                            content_hash,
                        )?;
                    }
                    DirectExecutableIdentity::CapturedContent { content_hash } => {
                        validate_hash("captured executable content hash", content_hash)?;
                    }
                    DirectExecutableIdentity::NodePolicy => {}
                }
                {
                    let runtime = runtime_identity;
                    validate_trimmed_control_free(
                        "direct runtime ref",
                        &runtime.runtime_ref,
                        false,
                    )?;
                    match runtime.runtime_source_space {
                        DirectRuntimeSourceSpace::Bundle
                            if runtime.runtime_bundle_manifest_hash.is_none()
                                || runtime.runtime_bundle_signer_fingerprint.is_none() =>
                        {
                            anyhow::bail!(
                                "bundle-backed direct runtime has no complete source-bundle generation identity"
                            )
                        }
                        DirectRuntimeSourceSpace::Project
                            if runtime.runtime_bundle_manifest_hash.is_some()
                                || runtime.runtime_bundle_signer_fingerprint.is_some() =>
                        {
                            anyhow::bail!(
                                "project direct runtime cannot carry a bundle generation identity"
                            )
                        }
                        _ => {}
                    }
                    validate_hash("direct runtime content hash", &runtime.runtime_content_hash)?;
                    validate_signer("direct runtime signer", &runtime.runtime_signer_fingerprint)?;
                    match (
                        &runtime.runtime_bundle_manifest_hash,
                        &runtime.runtime_bundle_signer_fingerprint,
                    ) {
                        (Some(hash), Some(signer)) => {
                            validate_hash("direct runtime bundle manifest hash", hash)?;
                            validate_signer("direct runtime bundle signer", signer)?;
                        }
                        (None, None) => {}
                        _ => anyhow::bail!(
                            "direct runtime bundle identity must be complete or absent"
                        ),
                    }
                }
            }
        }
        Ok(())
    }

    pub fn launch_driver(&self) -> ExecutionLaunchDriver {
        match self {
            Self::ManagedRuntime { .. } => ExecutionLaunchDriver::ManagedRuntime,
            Self::DirectItemExecutor { .. } => ExecutionLaunchDriver::DirectItemExecutor,
        }
    }

    pub fn runtime_ref(&self) -> Option<&str> {
        match self {
            Self::ManagedRuntime { runtime_ref, .. } => Some(runtime_ref),
            Self::DirectItemExecutor { .. } => None,
        }
    }

    pub fn executor_ref(&self) -> &str {
        match self {
            Self::ManagedRuntime { executor_ref, .. }
            | Self::DirectItemExecutor { executor_ref, .. } => executor_ref,
        }
    }
}

/// Secret-free, content-addressed closure of the authority that crossed one
/// execution's first-launch boundary. Recovery consumes the exact program and
/// execution closure; it never asks mutable project or bundle space to
/// recreate an earlier admission.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdmittedLaunchCapsule {
    pub schema: u32,
    pub kind: String,
    pub exact_program: serde_json::Value,
    pub exact_program_hash: String,
    pub sealed_invocation: serde_json::Value,
    pub project_authority: ExecutionProjectAuthority,
    pub lifecycle_authority: ExecutionLifecycleAuthority,
    pub launch_driver: ExecutionLaunchDriver,
    pub artifact_identity: AdmittedLaunchArtifactIdentity,
    /// Complete exact execution closure selected at admission.
    pub execution_closure: AdmittedExecutionClosure,
    /// Exact pre-admission execution realization. The realization commits the
    /// canonical launch-authority digest; it never back-references this final
    /// capsule hash, avoiding an impossible content-addressed cycle.
    pub execution_realization_hash: String,
    /// Exact adjacent-source authority retained by this launch, when the
    /// effective program declares one. Required-nullable on the current wire.
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub source_binding_hash: Option<String>,
    /// Sealed accounting scope for launches whose runtime declares a
    /// financial authority. `None` states the launch performs no direct paid
    /// provider work.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accounting_scope: Option<AdmittedAccountingScope>,
    /// Sealed bound on the workload authority of every tool call made from
    /// this launch's thread tree. Required: a launch states its ceiling, and
    /// only a launch with no parent execution context states `Unbounded`.
    pub thread_ceiling: ThreadWorkloadCeiling,
    /// Parent workspace generation a detached child reads as data: mounted
    /// read-only into its process, never an item-resolution source. This is
    /// the reader's record of what the process saw: the project authority
    /// beside it describes the child's own pinned workspace, which the process
    /// is never given, while the process sees a private scratch copy of this
    /// generation. Required-
    /// nullable: `None` states the launch received no workspace input. It is
    /// data and lineage, not product authority, so it is absent from the
    /// product-build replay digest, and a launch carrying one is refused
    /// product-build reuse.
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub workspace_input: Option<WorkspaceGenerationPair>,
    /// Chain root of the session this launch originated from, carried by a
    /// detached child and everything it launches so a later check can refuse
    /// an evaluator that descends from the chain it judges. Required-nullable;
    /// absent from the product-build replay digest.
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub evaluator_origin_chain: Option<String>,
    pub effective_caps: Vec<String>,
    /// Delegating parent's exact capability set for a followed or detached
    /// child. Required-nullable so cross-site continuation preserves the
    /// graph admission identity without consulting source runtime state. The
    /// original engine admission separately bounds child-declared grants;
    /// `effective_caps` also contains child-owned runtime-manifest grants and
    /// therefore is not wholly covered by this parent set.
    #[serde(deserialize_with = "deserialize_required_nullable")]
    pub parent_delegation_caps: Option<Vec<String>>,
    pub runtime_ref: String,
    pub executor_ref: String,
}

/// Canonical pre-capsule authority shared by the realization and capsule.
/// Invocation-local stimulus is intentionally excluded, matching the exact
/// program boundary used for continuation admission.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AdmittedLaunchAuthority {
    pub exact_program_hash: String,
    pub project_authority: ExecutionProjectAuthority,
    pub lifecycle_authority: ExecutionLifecycleAuthority,
    pub launch_driver: ExecutionLaunchDriver,
    pub artifact_identity: AdmittedLaunchArtifactIdentity,
    pub execution_closure: AdmittedExecutionClosure,
    pub accounting_scope: Option<AdmittedAccountingScope>,
    pub thread_ceiling: ThreadWorkloadCeiling,
    pub workspace_input: Option<WorkspaceGenerationPair>,
    pub evaluator_origin_chain: Option<String>,
    pub effective_caps: Vec<String>,
    pub parent_delegation_caps: Option<Vec<String>>,
    pub runtime_ref: String,
    pub executor_ref: String,
}

impl AdmittedLaunchAuthority {
    pub fn validate(&self) -> anyhow::Result<()> {
        super::thread_snapshot::validate_canonical_hash(
            "launch authority exact program hash",
            &self.exact_program_hash,
        )?;
        self.project_authority.validate()?;
        self.lifecycle_authority.validate()?;
        self.artifact_identity.validate()?;
        self.execution_closure.validate()?;
        if self.artifact_identity.launch_driver() != self.launch_driver
            || self.execution_closure.launch_driver() != self.launch_driver
        {
            anyhow::bail!("launch authority driver and admitted material disagree");
        }
        if let Some(scope) = &self.accounting_scope {
            scope.validate()?;
        }
        if let Some(input) = &self.workspace_input {
            input.validate()?;
        }
        if let Some(chain) = &self.evaluator_origin_chain {
            validate_trimmed_control_free("launch authority evaluator origin chain", chain, false)?;
        }
        validate_trimmed_control_free("launch authority runtime ref", &self.runtime_ref, false)?;
        validate_trimmed_control_free("launch authority executor ref", &self.executor_ref, false)?;
        let mut caps = self.effective_caps.clone();
        for cap in &caps {
            validate_trimmed_control_free("launch authority capability", cap, false)?;
        }
        caps.sort();
        caps.dedup();
        if caps != self.effective_caps {
            anyhow::bail!("launch authority capabilities are not canonical");
        }
        if let Some(parent_caps) = &self.parent_delegation_caps {
            let mut canonical_parent_caps = parent_caps.clone();
            for cap in &canonical_parent_caps {
                validate_trimmed_control_free(
                    "launch authority parent delegation capability",
                    cap,
                    false,
                )?;
            }
            canonical_parent_caps.sort();
            canonical_parent_caps.dedup();
            if &canonical_parent_caps != parent_caps {
                anyhow::bail!("launch authority parent delegation capabilities are not canonical");
            }
        }
        Ok(())
    }

    pub fn digest(&self) -> anyhow::Result<String> {
        self.validate()?;
        Ok(lillux::sha256_hex(
            lillux::canonical_json(&serde_json::to_value(self)?)?.as_bytes(),
        ))
    }

    pub fn artifact_identity_digest(&self) -> anyhow::Result<String> {
        self.validate()?;
        Ok(lillux::sha256_hex(
            lillux::canonical_json(&serde_json::to_value(&self.artifact_identity)?)?.as_bytes(),
        ))
    }

    /// Reusable product-build authority, distinct from exact recovery authority.
    /// Budget identifiers name this attempt's reservation owners; they do not
    /// change an already successful build's answer. Keep the financial site,
    /// ledger generation and presence of a narrower directive scope, together
    /// with every program, material, project and permission field. Limits stay
    /// sealed in the execution closure. This never authorizes a reservation or
    /// substitutes for `digest()` during recovery or payment settlement.
    ///
    /// `workspace_input` and `evaluator_origin_chain` are data and lineage, so
    /// they are left out of the digest. A launch that carries a workspace
    /// input is therefore refused here, typed, so a different input can never
    /// reuse an accepted product by omission.
    pub fn product_build_replay_digest(&self) -> anyhow::Result<String> {
        self.validate()?;
        if self.workspace_input.is_some() {
            return Err(anyhow::Error::new(ProductBuildReuseRefused));
        }
        #[derive(Serialize)]
        struct ReplayAuthority<'a> {
            schema: &'static str,
            exact_program_hash: &'a str,
            project_authority: &'a ExecutionProjectAuthority,
            lifecycle_authority: &'a ExecutionLifecycleAuthority,
            launch_driver: &'a ExecutionLaunchDriver,
            artifact_identity: &'a AdmittedLaunchArtifactIdentity,
            execution_closure: &'a AdmittedExecutionClosure,
            accounting_authority:
                Option<super::launch_replay_authority::ReplayAccountingAuthority<'a>>,
            thread_ceiling: &'a ThreadWorkloadCeiling,
            effective_caps: &'a [String],
            parent_delegation_caps: &'a Option<Vec<String>>,
            runtime_ref: &'a str,
            executor_ref: &'a str,
        }
        // Exhaustive destructuring makes new authority fields a compile-time
        // review requirement rather than silently omitting them from reuse.
        let Self {
            exact_program_hash,
            project_authority,
            lifecycle_authority,
            launch_driver,
            artifact_identity,
            execution_closure,
            accounting_scope,
            thread_ceiling,
            // Data and lineage inputs, not product authority: guarded above.
            workspace_input: _,
            evaluator_origin_chain: _,
            effective_caps,
            parent_delegation_caps,
            runtime_ref,
            executor_ref,
        } = self;
        let accounting_authority = accounting_scope
            .as_ref()
            .map(super::launch_replay_authority::replay_accounting_authority);
        super::canonical_value_digest(&serde_json::to_value(ReplayAuthority {
            schema: "ryeos.product_build_replay_authority.v1",
            exact_program_hash,
            project_authority,
            lifecycle_authority,
            launch_driver,
            artifact_identity,
            execution_closure,
            accounting_authority,
            thread_ceiling,
            effective_caps,
            parent_delegation_caps,
            runtime_ref,
            executor_ref,
        })?)
    }

    pub fn execution_closure_digest(&self) -> anyhow::Result<String> {
        self.validate()?;
        Ok(lillux::sha256_hex(
            lillux::canonical_json(&serde_json::to_value(&self.execution_closure)?)?.as_bytes(),
        ))
    }
}

impl AdmittedLaunchCapsule {
    pub fn source_binding_hash_in_program(
        exact_program: &serde_json::Value,
    ) -> anyhow::Result<Option<String>> {
        Ok(Self::source_projection_in_program(exact_program)?
            .map(|projection| projection.binding_hash))
    }

    pub fn source_projection_in_program(
        exact_program: &serde_json::Value,
    ) -> anyhow::Result<Option<super::EffectiveSourceClosureProjection>> {
        let Some(value) = exact_program
            .get("resolution_output")
            .and_then(|resolution| resolution.get("composed"))
            .and_then(|composed| composed.get("derived"))
            .and_then(|derived| derived.get(super::SOURCE_CLOSURE_DERIVED_KEY))
        else {
            return Ok(None);
        };
        Ok(Some(super::EffectiveSourceClosureProjection::from_value(
            value,
        )?))
    }

    /// Verify the complete realization/substrate evidence named by this
    /// capsule against retained bytes and the current trust store.
    pub fn verify_retained_execution_realization(
        &self,
        cas: &lillux::CasStore,
        large_store: &crate::large_object_store::LargeObjectStore,
        trust: &crate::refs::TrustStore,
    ) -> anyhow::Result<super::AdmittedExecutionRealization> {
        self.verify_retained_execution_realization_by(cas, large_store, |attestation| {
            attestation.verify_with_trust_store(trust)
        })
    }

    /// Verify a realization retained from an authenticated remote node using
    /// that route's exact pinned node key. The remote key is deliberately not
    /// inserted into the local launch trust store: federation authority and
    /// local executable admission remain separate trust domains.
    pub fn verify_retained_execution_realization_with_key(
        &self,
        cas: &lillux::CasStore,
        large_store: &crate::large_object_store::LargeObjectStore,
        verifying_key: &lillux::crypto::PublicKey,
    ) -> anyhow::Result<super::AdmittedExecutionRealization> {
        self.verify_retained_execution_realization_by(cas, large_store, |attestation| {
            attestation.verify_with_key(verifying_key)
        })
    }

    fn verify_retained_execution_realization_by<F>(
        &self,
        cas: &lillux::CasStore,
        large_store: &crate::large_object_store::LargeObjectStore,
        verify_substrate_attestation: F,
    ) -> anyhow::Result<super::AdmittedExecutionRealization>
    where
        F: FnOnce(&super::Attestation) -> anyhow::Result<()>,
    {
        self.validate()?;
        let value = cas
            .get_object(&self.execution_realization_hash)?
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "admitted execution realization {} is missing",
                    self.execution_realization_hash
                )
            })?;
        let realization = super::AdmittedExecutionRealization::from_current_value(&value)?;
        if realization.content_hash()? != self.execution_realization_hash {
            anyhow::bail!("admitted execution realization content hash is inconsistent");
        }
        let authority = self.launch_authority();
        let capsule_launch_authority_digest = authority.digest()?;
        if realization.launch_authority_digest != capsule_launch_authority_digest {
            anyhow::bail!(
                "admitted execution realization contradicts the complete launch authority"
            );
        }
        if realization.artifact_identity_digest != authority.artifact_identity_digest()? {
            anyhow::bail!(
                "admitted execution realization contradicts the launch artifact identity"
            );
        }
        if realization.execution_closure_digest != authority.execution_closure_digest()? {
            anyhow::bail!(
                "admitted execution realization contradicts the launch execution closure"
            );
        }
        let effective_definition_digest = self
            .exact_program
            .get("effective_definition_digest")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                anyhow::anyhow!("admitted launch exact program has no effective-definition digest")
            })?;
        if realization.effective_definition_digest != effective_definition_digest {
            anyhow::bail!("execution realization contradicts effective definition identity");
        }
        let (contract_ref, contract_digest) = match &self.artifact_identity {
            AdmittedLaunchArtifactIdentity::ManagedRuntime {
                runtime_ref,
                runtime_content_hash,
                ..
            } => (runtime_ref, runtime_content_hash),
            AdmittedLaunchArtifactIdentity::DirectItemExecutor {
                runtime_identity, ..
            } => (
                &runtime_identity.runtime_ref,
                &runtime_identity.runtime_content_hash,
            ),
        };
        if &realization.contract_ref != contract_ref
            || &realization.contract_digest != contract_digest
        {
            anyhow::bail!("execution realization contradicts its owning execution contract");
        }
        realization.verify_retained_components(cas, large_store)?;

        let identity_value = cas
            .get_object(&realization.substrate_identity_hash)?
            .ok_or_else(|| anyhow::anyhow!("execution substrate identity is missing"))?;
        let identity = super::ExecutionIdentity::from_current_value(&identity_value)?;
        let attestation_value = cas
            .get_object(&realization.substrate_attestation_hash)?
            .ok_or_else(|| anyhow::anyhow!("execution substrate attestation is missing"))?;
        let attestation = super::Attestation::from_value(&attestation_value)?;
        if attestation.subject_hash != realization.substrate_identity_hash
            || attestation.claim != super::EXECUTION_IDENTITY_ATTESTATION_CLAIM
            || attestation.policy != super::EXECUTION_IDENTITY_ATTESTATION_POLICY
            || attestation.issuer_fingerprint()? != identity.node_signer_fingerprint
        {
            anyhow::bail!("execution substrate attestation contradicts retained identity");
        }
        verify_substrate_attestation(&attestation)?;
        if attestation.is_expired_at(&lillux::time::iso8601_now())? {
            anyhow::bail!("execution substrate attestation is expired");
        }
        Ok(realization)
    }

    pub fn launch_authority(&self) -> AdmittedLaunchAuthority {
        AdmittedLaunchAuthority {
            exact_program_hash: self.exact_program_hash.clone(),
            project_authority: self.project_authority.clone(),
            lifecycle_authority: self.lifecycle_authority,
            launch_driver: self.launch_driver,
            artifact_identity: self.artifact_identity.clone(),
            execution_closure: self.execution_closure.clone(),
            accounting_scope: self.accounting_scope.clone(),
            thread_ceiling: self.thread_ceiling,
            workspace_input: self.workspace_input.clone(),
            evaluator_origin_chain: self.evaluator_origin_chain.clone(),
            effective_caps: self.effective_caps.clone(),
            parent_delegation_caps: self.parent_delegation_caps.clone(),
            runtime_ref: self.runtime_ref.clone(),
            executor_ref: self.executor_ref.clone(),
        }
    }

    pub fn launch_authority_digest(&self) -> anyhow::Result<String> {
        self.launch_authority().digest()
    }

    /// Digest the transport-authenticated caller authority that may affect a
    /// dispatched result without making invocation stimulus part of reusable
    /// program identity. The sealed request validator binds handler identity,
    /// scopes, principal class, and remote origin to this principal/site set.
    pub fn dispatch_effect_caller_authority_digest(&self) -> anyhow::Result<String> {
        let invocation = self
            .sealed_invocation
            .as_object()
            .ok_or_else(|| anyhow::anyhow!("sealed invocation must be an object"))?;
        let field = |name: &str| {
            invocation
                .get(name)
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("sealed invocation has no {name}"))
        };
        let authority = serde_json::json!({
            "schema": "ryeos.dispatch_effect.caller_authority.v1",
            "planning_principal": field("planning_principal")?,
            "handler_context": field("handler_context")?,
            "current_site_id": field("current_site_id")?,
            "origin_site_id": field("origin_site_id")?,
        });
        Ok(lillux::sha256_hex(
            lillux::canonical_json(&authority)?.as_bytes(),
        ))
    }

    /// Whether this launch can receive secret values whose immutable value or
    /// generation is not sealed in the capsule. Such a launch is ineligible
    /// for generic durable-effect replay: a vault or overlay rotation must not
    /// return an answer produced under different opaque inputs.
    pub fn requires_unversioned_secret_input(&self) -> anyhow::Result<bool> {
        let invocation = self
            .sealed_invocation
            .as_object()
            .ok_or_else(|| anyhow::anyhow!("sealed invocation must be an object"))?;
        let required = invocation
            .get("verified_subject")
            .and_then(serde_json::Value::as_object)
            .and_then(|subject| subject.get("metadata"))
            .and_then(serde_json::Value::as_object)
            .and_then(|metadata| metadata.get("required_secrets"))
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| anyhow::anyhow!("sealed invocation has no required_secrets array"))?;
        for value in required {
            let name = value.as_str().ok_or_else(|| {
                anyhow::anyhow!("sealed invocation required_secrets entry is not a string")
            })?;
            validate_trimmed_control_free("sealed required secret", name, false)?;
        }
        if !required.is_empty() {
            return Ok(true);
        }
        let AdmittedExecutionClosure::ManagedRuntime {
            prepared_runtime_launch,
            ..
        } = &self.execution_closure
        else {
            return Ok(false);
        };
        let prepared = prepared_runtime_launch
            .as_object()
            .ok_or_else(|| anyhow::anyhow!("prepared runtime launch must be an object"))?;
        let required = prepared
            .get("required_secrets")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| {
                anyhow::anyhow!("prepared runtime launch has no required_secrets array")
            })?;
        Ok(!required.is_empty())
    }

    /// Prove this exact admitted launch can cross a durable worker-placement
    /// boundary. Request-scoped ownership cannot survive disconnection, and
    /// opaque required-secret values have no portable generation/digest fence
    /// in the capsule. Credential-profile reservations are modeled separately
    /// by the placement protocol and are therefore not ambient secret input.
    pub fn validate_durable_handoff_eligibility(&self) -> anyhow::Result<()> {
        self.validate()?;
        if !self.lifecycle_authority.permits_durable_handoff() {
            anyhow::bail!("durable worker handoff requires daemon-owned lifecycle authority");
        }
        if self.requires_unversioned_secret_input()? {
            anyhow::bail!(
                "durable worker handoff refuses an admitted launch with unversioned required secrets"
            );
        }
        Ok(())
    }

    /// External realization set sealed into this capsule's exact program,
    /// parsed with the shared wire type. `Ok(None)` when the program sealed
    /// no realization slot; malformed derived data is an error, never an
    /// empty inheritance.
    pub fn external_realization_set(
        &self,
    ) -> anyhow::Result<Option<super::ExternalContentRealizationSet>> {
        let Some(value) = self
            .exact_program
            .get("resolution_output")
            .and_then(|resolution| resolution.get("composed"))
            .and_then(|composed| composed.get("derived"))
            .and_then(|derived| derived.get(super::EXTERNAL_REALIZATIONS_DERIVED_KEY))
        else {
            return Ok(None);
        };
        super::ExternalContentRealizationSet::from_value(value)
            .map(Some)
            .context("admitted capsule carries an invalid external realization set")
    }

    /// Decode only the exact current CAS wire contract.
    ///
    /// Inspecting the outer identity first ensures a predecessor nested
    /// authority is rejected as an old capsule, before serde interprets any
    /// of its fields.
    pub fn from_current_value(value: serde_json::Value) -> anyhow::Result<Self> {
        let canonical_bytes =
            lillux::canonical_json_bounded(&value, MAX_ADMITTED_LAUNCH_CAPSULE_BYTES)?;
        if canonical_bytes.len() > MAX_ADMITTED_LAUNCH_CAPSULE_BYTES {
            anyhow::bail!("admitted launch capsule exceeds its raw canonical byte ceiling");
        }
        let object = value
            .as_object()
            .ok_or_else(|| anyhow::anyhow!("admitted launch capsule must be an object"))?;
        let kind = object
            .get("kind")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("admitted launch capsule has no string kind"))?;
        if kind != "admitted_launch_capsule" {
            anyhow::bail!("unexpected admitted launch capsule kind: {kind}");
        }
        let schema = object
            .get("schema")
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| anyhow::anyhow!("admitted launch capsule has no numeric schema"))?;
        if schema != u64::from(ADMITTED_LAUNCH_CAPSULE_SCHEMA_VERSION) {
            return Err(super::IncompatibleCurrentObjectSchema::new(
                "admitted launch capsule",
                schema,
                ADMITTED_LAUNCH_CAPSULE_SCHEMA_VERSION,
            )
            .into());
        }
        let capsule: Self =
            serde_json::from_value(value).context("deserialize current admitted launch capsule")?;
        capsule.validate()?;
        Ok(capsule)
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        if self.schema != ADMITTED_LAUNCH_CAPSULE_SCHEMA_VERSION
            || self.kind != "admitted_launch_capsule"
        {
            anyhow::bail!("invalid admitted launch capsule wire identity");
        }
        if self.launch_driver == ExecutionLaunchDriver::InProcessHandler {
            anyhow::bail!(
                "in-process handler launch drivers cannot carry admitted subprocess capsules"
            );
        }
        if !self.exact_program.is_object() {
            anyhow::bail!("admitted launch capsule exact_program must be an object");
        }
        if !self.sealed_invocation.is_object() {
            anyhow::bail!("admitted launch capsule sealed_invocation must be an object");
        }
        super::thread_snapshot::validate_canonical_hash(
            "launch capsule exact program hash",
            &self.exact_program_hash,
        )?;
        let canonical_program =
            lillux::canonical_json_bounded(&self.exact_program, MAX_ADMITTED_LAUNCH_CAPSULE_BYTES)?;
        let observed_program_hash = lillux::sha256_hex(&canonical_program);
        if observed_program_hash != self.exact_program_hash {
            anyhow::bail!(
                "admitted launch capsule exact program hash mismatch: declared {}, observed {}",
                self.exact_program_hash,
                observed_program_hash
            );
        }
        let invocation_object = self
            .sealed_invocation
            .as_object()
            .ok_or_else(|| anyhow::anyhow!("sealed invocation must be an object"))?;
        let invocation_project_authority: ExecutionProjectAuthority = serde_json::from_value(
            invocation_object
                .get("project_authority")
                .cloned()
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "admitted launch capsule sealed invocation is missing project_authority"
                    )
                })?,
        )
        .context("decode sealed invocation project authority")?;
        invocation_project_authority.validate()?;
        if invocation_project_authority != self.project_authority {
            anyhow::bail!(
                "admitted launch capsule sealed invocation project authority differs from its outer authority"
            );
        }
        let invocation_program = project_sealed_root_exact_program(&self.sealed_invocation)
            .context("project admitted program from sealed invocation")?;
        if invocation_program != self.exact_program {
            anyhow::bail!(
                "admitted launch capsule sealed invocation does not match its exact program"
            );
        }
        self.project_authority.validate()?;
        self.lifecycle_authority.validate()?;
        self.artifact_identity.validate()?;
        self.execution_closure.validate()?;
        super::thread_snapshot::validate_canonical_hash(
            "launch capsule execution realization hash",
            &self.execution_realization_hash,
        )?;
        if self.source_binding_hash != Self::source_binding_hash_in_program(&self.exact_program)? {
            anyhow::bail!("launch capsule source binding contradicts its exact program");
        }
        if let Some(hash) = &self.source_binding_hash {
            super::thread_snapshot::validate_canonical_hash("launch capsule source binding", hash)?;
        }
        let resolved_ref_bindings = self
            .exact_program
            .get("resolved_ref_bindings")
            .and_then(serde_json::Value::as_object)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "admitted launch capsule exact program has no resolved_ref_bindings object"
                )
            })?;
        match (&self.artifact_identity, &self.execution_closure) {
            (
                AdmittedLaunchArtifactIdentity::ManagedRuntime {
                    runtime_content_hash,
                    runtime_signer_fingerprint,
                    protocol_content_hash,
                    protocol_signer_fingerprint,
                    ..
                },
                AdmittedExecutionClosure::ManagedRuntime {
                    prepared_runtime_launch,
                    runtime_descriptor_document,
                    protocol_descriptor_document,
                    ..
                },
            ) => {
                let runtime = descriptor_document_identity(
                    "admitted runtime descriptor",
                    runtime_descriptor_document,
                )?;
                let protocol = descriptor_document_identity(
                    "admitted protocol descriptor",
                    protocol_descriptor_document,
                )?;
                if runtime
                    != (
                        runtime_content_hash.clone(),
                        runtime_signer_fingerprint.clone(),
                    )
                    || protocol
                        != (
                            protocol_content_hash.clone(),
                            protocol_signer_fingerprint.clone(),
                        )
                {
                    anyhow::bail!(
                        "admitted managed descriptor documents contradict artifact identity"
                    );
                }
                let prepared_binding_records = prepared_runtime_launch
                    .get("binding_records")
                    .and_then(serde_json::Value::as_object)
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "admitted prepared runtime launch has no binding_records object"
                        )
                    })?;
                if prepared_binding_records != resolved_ref_bindings {
                    anyhow::bail!(
                        "admitted prepared runtime binding records contradict exact program"
                    );
                }
            }
            (
                AdmittedLaunchArtifactIdentity::DirectItemExecutor {
                    protocol_content_hash,
                    protocol_signer_fingerprint,
                    execution_plan_hash,
                    executable_identity,
                    ..
                },
                AdmittedExecutionClosure::DirectItemExecutor {
                    execution_plan,
                    protocol_descriptor_document,
                    command,
                    ..
                },
            ) => {
                let protocol = descriptor_document_identity(
                    "admitted protocol descriptor",
                    protocol_descriptor_document,
                )?;
                if protocol
                    != (
                        protocol_content_hash.clone(),
                        protocol_signer_fingerprint.clone(),
                    )
                {
                    anyhow::bail!(
                        "admitted direct protocol document contradicts artifact identity"
                    );
                }
                let canonical_plan = lillux::canonical_json_bounded(
                    execution_plan,
                    MAX_ADMITTED_LAUNCH_CAPSULE_BYTES,
                )?;
                let observed_plan_hash = lillux::sha256_hex(&canonical_plan);
                if &observed_plan_hash != execution_plan_hash {
                    anyhow::bail!("admitted direct execution plan contradicts artifact identity");
                }
                validate_bundle_executor_plan_proof(execution_plan, executable_identity)?;
                if let AdmittedDirectCommandClosure::RealizationMember {
                    realization_id,
                    realization_manifest_hash,
                    realization_mount_root,
                    realization_mount,
                    ..
                } = command
                {
                    let realization_value = self
                        .exact_program
                        .get("resolution_output")
                        .and_then(|value| value.get("composed"))
                        .and_then(|value| value.get("derived"))
                        .and_then(|value| value.get(EXTERNAL_REALIZATIONS_DERIVED_KEY))
                        .ok_or_else(|| {
                            anyhow::anyhow!(
                                "realization-member command has no exact external-realization set"
                            )
                        })?;
                    let realizations =
                        ExternalContentRealizationSet::from_value(realization_value)?;
                    let Some(realization) = realizations
                        .iter()
                        .find(|entry| entry.id == *realization_id)
                    else {
                        anyhow::bail!(
                            "realization-member command is absent from its exact program"
                        );
                    };
                    if realization.kind != ExternalContentKind::Tree
                        || realization.mode != ExternalContentMode::Pinned
                        || realization.manifest_hash != *realization_manifest_hash
                        || realization.mount_root != *realization_mount_root
                        || realization.mount != *realization_mount
                    {
                        anyhow::bail!(
                            "realization-member command contradicts its exact program realization"
                        );
                    }
                }
                if !resolved_ref_bindings.is_empty() {
                    anyhow::bail!(
                        "direct admitted execution cannot carry managed-runtime ref binding records"
                    );
                }
            }
            _ => anyhow::bail!("admitted execution closure and artifact drivers disagree"),
        }
        if self.lifecycle_authority.recovery == ExecutionRecoveryAuthority::RestartRecoverable
            && matches!(
                self.artifact_identity,
                AdmittedLaunchArtifactIdentity::DirectItemExecutor {
                    executable_identity: DirectExecutableIdentity::NodePolicy,
                    ..
                }
            )
        {
            anyhow::bail!(
                "node-policy direct execution is not eligible for autonomous restart recovery"
            );
        }
        if let (
            AdmittedLaunchArtifactIdentity::ManagedRuntime {
                executor_content_hash,
                ..
            },
            AdmittedExecutionClosure::ManagedRuntime {
                executor_blob_hash, ..
            },
        ) = (&self.artifact_identity, &self.execution_closure)
            && executor_content_hash != executor_blob_hash
        {
            anyhow::bail!("admitted managed executor blob hash contradicts executable identity");
        }
        if let (
            AdmittedLaunchArtifactIdentity::DirectItemExecutor {
                executable_identity,
                ..
            },
            AdmittedExecutionClosure::DirectItemExecutor { command, .. },
        ) = (&self.artifact_identity, &self.execution_closure)
        {
            let consistent = matches!(
                (executable_identity, command),
                (
                    DirectExecutableIdentity::NodePolicy,
                    AdmittedDirectCommandClosure::NodePolicy
                ) | (
                    DirectExecutableIdentity::BundleExecutor { .. }
                        | DirectExecutableIdentity::CapturedContent { .. },
                    AdmittedDirectCommandClosure::ContentAddressed { .. }
                        | AdmittedDirectCommandClosure::RealizationMember { .. }
                )
            );
            if !consistent {
                anyhow::bail!("admitted direct command closure contradicts executable identity");
            }
            if let (
                DirectExecutableIdentity::BundleExecutor { content_hash, .. }
                | DirectExecutableIdentity::CapturedContent { content_hash },
                AdmittedDirectCommandClosure::ContentAddressed {
                    executable_blob_hash,
                    execution_path: _,
                    host_origin: _,
                }
                | AdmittedDirectCommandClosure::RealizationMember {
                    executable_blob_hash,
                    ..
                },
            ) = (executable_identity, command)
                && content_hash != executable_blob_hash
            {
                anyhow::bail!(
                    "admitted direct executable blob hash contradicts executable identity"
                );
            }
        }
        if self.artifact_identity.launch_driver() != self.launch_driver {
            anyhow::bail!("admitted launch artifact identity contradicts launch driver");
        }
        if self.execution_closure.launch_driver() != self.launch_driver {
            anyhow::bail!("admitted execution closure contradicts launch driver");
        }
        if let Some(scope) = &self.accounting_scope {
            scope.validate()?;
        }
        if let Some(input) = &self.workspace_input {
            input.validate()?;
        }
        if let Some(chain) = &self.evaluator_origin_chain {
            validate_trimmed_control_free("launch capsule evaluator origin chain", chain, false)?;
        }
        if self.artifact_identity.executor_ref() != self.executor_ref {
            anyhow::bail!("admitted launch artifact identity contradicts executor ref");
        }
        if self.launch_driver == ExecutionLaunchDriver::ManagedRuntime
            && self.artifact_identity.runtime_ref() != Some(self.runtime_ref.as_str())
        {
            anyhow::bail!("admitted launch artifact identity contradicts runtime ref");
        }
        validate_trimmed_control_free("launch capsule runtime ref", &self.runtime_ref, false)?;
        validate_trimmed_control_free("launch capsule executor ref", &self.executor_ref, false)?;
        let mut canonical_caps = self.effective_caps.clone();
        for capability in &canonical_caps {
            validate_trimmed_control_free("launch capsule capability", capability, false)?;
        }
        canonical_caps.sort();
        canonical_caps.dedup();
        if canonical_caps != self.effective_caps {
            anyhow::bail!("admitted launch capsule capabilities are not canonical");
        }
        if let Some(parent_caps) = &self.parent_delegation_caps {
            let mut canonical_parent_caps = parent_caps.clone();
            for capability in &canonical_parent_caps {
                validate_trimmed_control_free(
                    "launch capsule parent delegation capability",
                    capability,
                    false,
                )?;
            }
            canonical_parent_caps.sort();
            canonical_parent_caps.dedup();
            if &canonical_parent_caps != parent_caps {
                anyhow::bail!(
                    "admitted launch capsule parent delegation capabilities are not canonical"
                );
            }
        }
        lillux::canonical_json_bytes_bounded(self, MAX_ADMITTED_LAUNCH_CAPSULE_BYTES)
            .context("admitted launch capsule exceeds bounded canonical byte ceiling")?;
        Ok(())
    }

    pub fn to_value(&self) -> serde_json::Value {
        serde_json::to_value(self).expect("admitted launch capsule serialization cannot fail")
    }

    pub fn to_canonical_bytes(&self) -> anyhow::Result<Vec<u8>> {
        self.validate()?;
        lillux::canonical_json_bytes_bounded(self, MAX_ADMITTED_LAUNCH_CAPSULE_BYTES)
            .context("serialize admitted launch capsule under byte ceiling")
    }

    pub fn content_hash(&self) -> anyhow::Result<String> {
        Ok(lillux::sha256_hex(&self.to_canonical_bytes()?))
    }

    /// Compare the immutable admission authority shared by continuation
    /// segments. `exact_program` is already the canonical projection of the
    /// sealed request with segment-local invocation stimulus, principal, usage,
    /// and project realization removed. Each segment validates its complete
    /// sealed invocation against its own resume ledger before this comparison;
    /// comparing those per-segment envelopes to one another would reject
    /// legitimate continuation inputs.
    pub fn same_continuation_admission(&self, other: &Self) -> anyhow::Result<bool> {
        Ok(self.same_continuation_program_admission(other)?
            && self.execution_realization_hash == other.execution_realization_hash)
    }

    /// Compare the immutable program and execution-policy authority shared by
    /// continuation segments while permitting the realization object itself
    /// to be rebound to an explicitly advanced pinned project generation.
    /// Callers must separately prove that the two realization objects differ
    /// only in their launch-authority digest.
    pub fn same_continuation_program_admission(&self, other: &Self) -> anyhow::Result<bool> {
        self.validate()?;
        other.validate()?;
        Ok(self.schema == other.schema
            && self.kind == other.kind
            && self.exact_program == other.exact_program
            && self.exact_program_hash == other.exact_program_hash
            && self.lifecycle_authority == other.lifecycle_authority
            && self.launch_driver == other.launch_driver
            && self.artifact_identity == other.artifact_identity
            && self.execution_closure == other.execution_closure
            && self.accounting_scope == other.accounting_scope
            && self.thread_ceiling == other.thread_ceiling
            && self.workspace_input == other.workspace_input
            && self.evaluator_origin_chain == other.evaluator_origin_chain
            && self.effective_caps == other.effective_caps
            && self.parent_delegation_caps == other.parent_delegation_caps
            && self.runtime_ref == other.runtime_ref
            && self.executor_ref == other.executor_ref
            && self
                .project_authority
                .same_continuation_lineage(&other.project_authority)?)
    }

    /// Compare a source segment with the successor of an operator rebind
    /// continuation: one that keeps the admitted program and re-admits only
    /// what launch preparation derives from the ref bindings at `names`.
    ///
    /// The successor may differ from the source in exactly these places:
    /// - `ref_bindings` and `resolved_ref_bindings` at each name, where the
    ///   source must already seal a binding and the successor must name a
    ///   different item;
    /// - the prepared launch's `binding_records` at each name;
    /// - the prepared launch fields in
    ///   [`REBOUND_PREPARED_LAUNCH_FIELDS`], which preparation computes from
    ///   the bound items and current signed configuration.
    ///
    /// Everything else is compared whole after those places are removed, so a
    /// field added to the program, the prepared launch, or this capsule later
    /// is held equal until it is classified here. That covers the admitted
    /// subject and resolution, descriptors, executor, driver, lifecycle,
    /// capabilities, accounting scope, every other binding, the isolation,
    /// network and resource ceilings, target and project-result requirements,
    /// and all execution, content, environment, evidence and session
    /// dependencies. Project authority keeps the ordinary continuation
    /// lineage rule.
    ///
    /// This proves the shape of the change only. The caller must separately
    /// prove that the source's admitted runtime contract lets an operator
    /// rebind each name, select this comparison from the typed transition it
    /// is committing rather than from the fields that changed, and prove that
    /// the two realization objects differ only in their launch-authority and
    /// execution-closure digests.
    pub fn same_rebound_continuation_admission(
        &self,
        successor: &Self,
        names: &std::collections::BTreeSet<String>,
    ) -> anyhow::Result<bool> {
        self.validate()?;
        successor.validate()?;
        if names.is_empty() {
            anyhow::bail!("an operator rebind continuation names no ref binding");
        }
        // Exhaustive on purpose: a new capsule field does not compile until it
        // is placed in the comparison below or deliberately left per-segment.
        let Self {
            schema,
            kind,
            exact_program,
            // Recomputed from `exact_program` by `validate`; it moves with the
            // rebound bindings.
            exact_program_hash: _,
            // Per-segment envelope, validated against each segment's own
            // resume ledger.
            sealed_invocation: _,
            project_authority,
            lifecycle_authority,
            launch_driver,
            artifact_identity,
            execution_closure,
            // The caller proves the realization transition.
            execution_realization_hash: _,
            source_binding_hash,
            accounting_scope,
            thread_ceiling,
            workspace_input,
            evaluator_origin_chain,
            effective_caps,
            parent_delegation_caps,
            runtime_ref,
            executor_ref,
        } = self;
        let (
            AdmittedExecutionClosure::ManagedRuntime {
                prepared_runtime_launch,
                runtime_descriptor_document,
                protocol_descriptor_document,
                executor_blob_hash,
            },
            AdmittedExecutionClosure::ManagedRuntime {
                prepared_runtime_launch: successor_prepared_runtime_launch,
                runtime_descriptor_document: successor_runtime_descriptor_document,
                protocol_descriptor_document: successor_protocol_descriptor_document,
                executor_blob_hash: successor_executor_blob_hash,
            },
        ) = (execution_closure, &successor.execution_closure)
        else {
            // Only a managed runtime launch has a prepared, binding-derived
            // closure to re-admit.
            return Ok(false);
        };
        if !rebound_names_replace_sealed_bindings(exact_program, &successor.exact_program, names)? {
            return Ok(false);
        }
        Ok(*schema == successor.schema
            && *kind == successor.kind
            && rebound_program_remainder(exact_program, names)?
                == rebound_program_remainder(&successor.exact_program, names)?
            && *lifecycle_authority == successor.lifecycle_authority
            && *launch_driver == successor.launch_driver
            && *artifact_identity == successor.artifact_identity
            && rebound_prepared_launch_remainder(prepared_runtime_launch, names)?
                == rebound_prepared_launch_remainder(successor_prepared_runtime_launch, names)?
            && runtime_descriptor_document == successor_runtime_descriptor_document
            && protocol_descriptor_document == successor_protocol_descriptor_document
            && executor_blob_hash == successor_executor_blob_hash
            && *source_binding_hash == successor.source_binding_hash
            && *accounting_scope == successor.accounting_scope
            && *thread_ceiling == successor.thread_ceiling
            && *workspace_input == successor.workspace_input
            && *evaluator_origin_chain == successor.evaluator_origin_chain
            && *effective_caps == successor.effective_caps
            && *parent_delegation_caps == successor.parent_delegation_caps
            && *runtime_ref == successor.runtime_ref
            && *executor_ref == successor.executor_ref
            && project_authority.same_continuation_lineage(&successor.project_authority)?)
    }

    /// Return the exact named persistent-session capsules retained by this
    /// outer launch. Names are mechanically opaque here; the caller verifies
    /// each capsule's inner exact program through the ordinary typed object.
    pub fn admitted_persistent_session_capsules(
        &self,
    ) -> anyhow::Result<std::collections::BTreeMap<String, String>> {
        self.validate()?;
        admitted_persistent_session_capsules_from_closure(&self.execution_closure)
    }

    /// Compare the immutable portable admission shared across two node-bound
    /// placement capsules. The target may substitute only its named
    /// persistent-session capsule hashes inside the otherwise exact execution
    /// closure. Project authority, accounting, invocation rebind, realization,
    /// and each inner program are intentionally verified by their respective
    /// typed transition contracts rather than weakened here.
    pub fn same_cross_site_continuation_program_admission(
        &self,
        target: &Self,
    ) -> anyhow::Result<bool> {
        self.validate()?;
        target.validate()?;
        Ok(self.schema == target.schema
            && self.kind == target.kind
            && self.exact_program == target.exact_program
            && self.exact_program_hash == target.exact_program_hash
            && self.lifecycle_authority == target.lifecycle_authority
            && self.launch_driver == target.launch_driver
            && self.artifact_identity == target.artifact_identity
            && cross_site_execution_closure_matches(
                &self.execution_closure,
                &target.execution_closure,
            )?
            && self.source_binding_hash == target.source_binding_hash
            && self.thread_ceiling == target.thread_ceiling
            && self.workspace_input == target.workspace_input
            && self.evaluator_origin_chain == target.evaluator_origin_chain
            && self.effective_caps == target.effective_caps
            && self.parent_delegation_caps == target.parent_delegation_caps
            && self.runtime_ref == target.runtime_ref
            && self.executor_ref == target.executor_ref)
    }
}

/// Prepared-launch fields a rebound continuation replaces whole. Launch
/// preparation computes each from the bound items and the signed
/// configuration current at the rebind, so none can be inherited from the
/// source. Every prepared-launch field absent from this list, and every
/// binding record outside the rebound names, must stay equal.
pub const REBOUND_PREPARED_LAUNCH_FIELDS: &[&str] = &[
    "config_contributors",
    "external_effect_authority",
    "financial_authority",
    "required_secrets",
    "runtime_data",
    "runtime_facts",
];

const REBOUND_PROGRAM_BINDING_FIELDS: &[&str] = &["ref_bindings", "resolved_ref_bindings"];

fn rebound_binding_map<'a>(
    owner: &'a serde_json::Value,
    field: &str,
) -> anyhow::Result<&'a serde_json::Map<String, serde_json::Value>> {
    owner
        .get(field)
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| anyhow::anyhow!("rebound continuation has no {field} object"))
}

/// A rebind replaces a binding the source already sealed with a different
/// item. It never introduces a binding name, drops one, or relabels an
/// unchanged binding as rebound.
fn rebound_names_replace_sealed_bindings(
    source_program: &serde_json::Value,
    successor_program: &serde_json::Value,
    names: &std::collections::BTreeSet<String>,
) -> anyhow::Result<bool> {
    let source_refs = rebound_binding_map(source_program, "ref_bindings")?;
    let successor_refs = rebound_binding_map(successor_program, "ref_bindings")?;
    let source_resolved = rebound_binding_map(source_program, "resolved_ref_bindings")?;
    let successor_resolved = rebound_binding_map(successor_program, "resolved_ref_bindings")?;
    Ok(names.iter().all(|name| {
        source_resolved.contains_key(name)
            && successor_resolved.contains_key(name)
            && successor_refs.get(name).is_some_and(|successor| {
                successor.is_string() && source_refs.get(name) != Some(successor)
            })
    }))
}

/// The exact program with the rebound binding entries removed.
fn rebound_program_remainder(
    program: &serde_json::Value,
    names: &std::collections::BTreeSet<String>,
) -> anyhow::Result<serde_json::Value> {
    let mut remainder = program.clone();
    for field in REBOUND_PROGRAM_BINDING_FIELDS {
        let bindings = remainder
            .get_mut(*field)
            .and_then(serde_json::Value::as_object_mut)
            .ok_or_else(|| anyhow::anyhow!("rebound continuation has no {field} object"))?;
        for name in names {
            bindings.remove(name);
        }
    }
    Ok(remainder)
}

/// The prepared launch with the replaced fields and the rebound binding
/// records removed.
fn rebound_prepared_launch_remainder(
    prepared_runtime_launch: &serde_json::Value,
    names: &std::collections::BTreeSet<String>,
) -> anyhow::Result<serde_json::Value> {
    let mut remainder = prepared_runtime_launch.clone();
    let object = remainder
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("prepared runtime launch must be an object"))?;
    for field in REBOUND_PREPARED_LAUNCH_FIELDS {
        object.remove(*field);
    }
    let records = object
        .get_mut("binding_records")
        .and_then(serde_json::Value::as_object_mut)
        .ok_or_else(|| anyhow::anyhow!("prepared runtime launch has no binding_records object"))?;
    for name in names {
        records.remove(name);
    }
    Ok(remainder)
}

fn admitted_persistent_session_capsules_from_closure(
    closure: &AdmittedExecutionClosure,
) -> anyhow::Result<std::collections::BTreeMap<String, String>> {
    let AdmittedExecutionClosure::ManagedRuntime {
        prepared_runtime_launch,
        ..
    } = closure
    else {
        anyhow::bail!("direct execution has no persistent-session capsule map");
    };
    let sessions = prepared_runtime_launch
        .get("admitted_sessions")
        .and_then(serde_json::Value::as_object)
        .ok_or_else(|| {
            anyhow::anyhow!("prepared runtime launch has no admitted_sessions object")
        })?;
    if sessions.len() > 64 {
        anyhow::bail!("prepared runtime launch exceeds its persistent-session count ceiling");
    }
    sessions
        .iter()
        .map(|(name, value)| {
            validate_trimmed_control_free("persistent-session dependency name", name, false)?;
            if name.len() > 256 {
                anyhow::bail!("persistent-session dependency name exceeds its byte ceiling");
            }
            let hash = value.as_str().ok_or_else(|| {
                anyhow::anyhow!("persistent-session capsule hash must be a string")
            })?;
            super::thread_snapshot::validate_canonical_hash("persistent-session capsule", hash)?;
            Ok((name.clone(), hash.to_owned()))
        })
        .collect()
}

fn cross_site_execution_closure_matches(
    source: &AdmittedExecutionClosure,
    target: &AdmittedExecutionClosure,
) -> anyhow::Result<bool> {
    Ok(match (source, target) {
        (
            AdmittedExecutionClosure::ManagedRuntime {
                prepared_runtime_launch: source_prepared,
                runtime_descriptor_document: source_runtime,
                protocol_descriptor_document: source_protocol,
                executor_blob_hash: source_executor,
            },
            AdmittedExecutionClosure::ManagedRuntime {
                prepared_runtime_launch: target_prepared,
                runtime_descriptor_document: target_runtime,
                protocol_descriptor_document: target_protocol,
                executor_blob_hash: target_executor,
            },
        ) => {
            cross_site_prepared_runtime_launch_projection(source_prepared)?
                == cross_site_prepared_runtime_launch_projection(target_prepared)?
                && source_runtime == target_runtime
                && source_protocol == target_protocol
                && source_executor == target_executor
        }
        (
            AdmittedExecutionClosure::DirectItemExecutor { .. },
            AdmittedExecutionClosure::DirectItemExecutor { .. },
        ) => source == target,
        _ => false,
    })
}

/// Replace a prepared dependency's `product_selections` by their semantic
/// identity. A selection's full serialization binds the receiving node's own
/// redemption proof, which differs between the two sites by design; the
/// comparison uses the same identity the root invocation's selections are
/// compared by. The projection is only compared, never stored.
fn project_dependency_product_selections(
    name: &str,
    dependency: &mut serde_json::Map<String, serde_json::Value>,
) -> anyhow::Result<()> {
    let selections: Vec<crate::external_content::products::composition::ProductSelection> =
        serde_json::from_value(
            dependency
                .get("product_selections")
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("prepared dependency has no product selections"))?,
        )
        .with_context(|| format!("decode product selections of prepared dependency `{name}`"))?;
    crate::external_content::products::composition::validate_product_selections(&selections)?;
    dependency.insert(
        "product_selections".to_owned(),
        serde_json::Value::Array(
            selections
                .iter()
                .map(|selection| selection.semantic_identity_value())
                .collect::<anyhow::Result<Vec<_>>>()?,
        ),
    );
    Ok(())
}

fn cross_site_prepared_runtime_launch_projection(
    prepared: &serde_json::Value,
) -> anyhow::Result<serde_json::Value> {
    let mut projected = prepared.clone();
    let object = projected
        .as_object_mut()
        .ok_or_else(|| anyhow::anyhow!("prepared runtime launch must be an object"))?;
    object.remove("admitted_sessions");
    let Some(dependencies) = object.get_mut("execution_dependencies") else {
        return Ok(projected);
    };
    let dependencies = dependencies.as_object_mut().ok_or_else(|| {
        anyhow::anyhow!("prepared runtime execution_dependencies must be an object")
    })?;
    for (name, dependency) in dependencies {
        require_exact_keys(
            dependency,
            &[
                "canonical_ref",
                "product_selections",
                "resolution",
                "subject",
            ],
            &format!("prepared execution dependency `{name}`"),
        )?;
        let dependency = dependency
            .as_object_mut()
            .expect("exact keys require object");
        project_dependency_product_selections(name, dependency)?;
        let resolution = retained_resolution_projection(
            dependency
                .get("resolution")
                .ok_or_else(|| anyhow::anyhow!("prepared dependency has no resolution"))?,
        )?;
        dependency.insert("resolution".to_owned(), resolution);
        let subject = dependency
            .get_mut("subject")
            .and_then(serde_json::Value::as_object_mut)
            .ok_or_else(|| anyhow::anyhow!("prepared dependency subject must be an object"))?;
        require_exact_keys(
            &serde_json::Value::Object(subject.clone()),
            &[
                "source_path",
                "source_space",
                "source_root",
                "resolved_from",
                "materialized_project_root",
                "subject_resolution_authority",
                "raw_content_digest",
                "content_hash",
                "signature_header",
                "source_format",
                "metadata",
                "signer",
                "trust_class",
            ],
            &format!("prepared execution dependency `{name}` subject"),
        )?;
        subject.remove("source_path");
        subject.remove("materialized_project_root");
    }
    Ok(projected)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dependency_with_selections(
        selections: serde_json::Value,
    ) -> serde_json::Map<String, serde_json::Value> {
        let mut dependency = serde_json::Map::new();
        dependency.insert("product_selections".to_owned(), selections);
        dependency
    }

    fn local_selection(declaration: &str, witness: char) -> serde_json::Value {
        serde_json::json!({
            "declaration_id": declaration,
            "witness_hash": witness.to_string().repeat(64),
            "witness_source": {"kind": "local_capture"},
            "qualification_hash": null,
            "remote_testimony": null,
        })
    }

    #[test]
    fn dependency_product_selections_project_to_their_semantic_identity() {
        let mut empty = dependency_with_selections(serde_json::json!([]));
        project_dependency_product_selections("dep", &mut empty).unwrap();
        assert_eq!(empty["product_selections"], serde_json::json!([]));

        let mut selected = dependency_with_selections(serde_json::json!([
            local_selection("alpha", 'a'),
            local_selection("beta", 'b'),
        ]));
        project_dependency_product_selections("dep", &mut selected).unwrap();
        let projected = selected["product_selections"].as_array().unwrap();
        assert_eq!(projected.len(), 2);
        // Identity keeps the declaration, witness and qualification only.
        assert_eq!(
            projected[0],
            serde_json::json!({
                "declaration_id": "alpha",
                "witness_hash": "a".repeat(64),
                "qualification_hash": null,
            })
        );
    }

    #[test]
    fn different_dependency_product_selections_have_different_identities() {
        let project = |selections: serde_json::Value| {
            let mut dependency = dependency_with_selections(selections);
            project_dependency_product_selections("dep", &mut dependency).unwrap();
            dependency
        };
        let first = project(serde_json::json!([local_selection("alpha", 'a')]));
        let same = project(serde_json::json!([local_selection("alpha", 'a')]));
        let other_witness = project(serde_json::json!([local_selection("alpha", 'b')]));
        let none = project(serde_json::json!([]));
        assert_eq!(first, same);
        assert_ne!(first, other_witness);
        assert_ne!(first, none);
    }

    #[test]
    fn the_receiving_nodes_redemption_proof_does_not_change_the_identity() {
        let project = |source: serde_json::Value| {
            let mut selection = local_selection("alpha", 'a');
            selection["witness_source"] = source;
            let mut dependency = dependency_with_selections(serde_json::json!([selection]));
            project_dependency_product_selections("dep", &mut dependency).unwrap();
            dependency
        };
        assert_eq!(
            project(serde_json::json!({"kind": "local_capture"})),
            project(serde_json::json!({"kind": "received", "acceptance_hash": "c".repeat(64)})),
        );
    }

    #[test]
    fn malformed_dependency_product_selections_are_refused() {
        let refuse = |value: Option<serde_json::Value>| {
            let mut dependency = serde_json::Map::new();
            if let Some(value) = value {
                dependency.insert("product_selections".to_owned(), value);
            }
            project_dependency_product_selections("dep", &mut dependency).is_err()
        };
        assert!(refuse(None), "a dependency without the field is refused");
        assert!(refuse(Some(serde_json::json!("x"))));
        assert!(
            refuse(Some(serde_json::json!([
                local_selection("beta", 'b'),
                local_selection("alpha", 'a'),
            ]))),
            "selections must be in canonical order"
        );
        assert!(refuse(Some(serde_json::json!([
            local_selection("alpha", 'a'),
            local_selection("alpha", 'a'),
        ]))));
    }
    use crate::objects::{
        ExecutionOwnershipAuthority, ExecutionProjectAuthority, ExecutionRecoveryAuthority,
    };

    fn signed_descriptor(body: &str, seed: u8) -> (String, String, String) {
        let key = lillux::crypto::Ed25519SigningKey::from_seed(&[seed; 32]);
        // A fixed signing time keeps two fixtures built in different seconds
        // byte-identical, so comparisons of their descriptors are stable.
        let document =
            lillux::signature::sign_content_at(body, &key, "#", None, "2026-01-01T00:00:00Z");
        let header =
            lillux::signature::parse_signature_line(document.lines().next().unwrap(), "#", None)
                .unwrap();
        (document, header.content_hash, header.signer_fingerprint)
    }

    fn sealed_invocation_fixture(
        item_ref: &str,
        runtime_ref: &str,
        executor_ref: &str,
    ) -> (serde_json::Value, serde_json::Value, String) {
        let source_content = "{}";
        let source_digest = lillux::sha256_hex(source_content.as_bytes());
        let ancestor = serde_json::json!({
            "requested_id": item_ref,
            "resolved_ref": item_ref,
            "source_path": "/fixture/root.yaml",
            "source_space": "bundle",
            "source_root": {"kind":"bundle","name":"core"},
            "trust_class": "trusted_bundle",
            "signer_fingerprint": null,
            "alias_resolution": null,
            "added_by": "pipeline_init",
            "raw_content": source_content,
            "source_content_digest": source_digest,
            "raw_content_digest": source_digest,
        });
        let mut sealed_invocation = serde_json::json!({
            "schema_version": 13,
            "kind": "fixture",
            "item_ref": item_ref,
            "executor_ref": executor_ref,
            "executor_route": {"kind":"fixture"},
            "runtime_ref": runtime_ref,
            "launch_mode": "detached",
            "current_site_id": "site:fixture-a",
            "origin_site_id": "site:fixture-a",
            "handler_context": null,
            "admitted_operator_authority": null,
            "target_site_id": null,
            "requested_by": null,
            "usage_subject": null,
            "usage_subject_asserted_by": null,
            "parameters": {},
            "ref_bindings": {},
            "resolved_ref_bindings": {},
            "verified_subject": {
                "canonical_ref": item_ref,
                "kind": "fixture",
                "source_path": "/fixture/root.yaml",
                "source_space": "bundle",
                "source_root": {"kind":"bundle","name":"core"},
                "resolved_from": "fixture",
                "shadowed": [],
                "probed_absent": [],
                "materialized_project_root": null,
                "subject_resolution_authority": {"kind":"projectless"},
                "raw_content_digest": source_digest,
                "source_content_b64": base64::engine::general_purpose::STANDARD.encode(source_content),
                "content_hash": source_digest,
                "signature_header": null,
                "source_format": {
                    "extension": "yaml",
                    "parser": "parser:fixture/yaml",
                    "signature_prefix": "#",
                    "signature_suffix": null,
                    "signature_after_shebang": false,
                },
                "metadata": {
                    "executor_id": null,
                    "version": null,
                    "description": null,
                    "category": null,
                    "required_secrets": [],
                    "extra": {},
                },
            },
            "verified_signer_fingerprint": null,
            "verified_trust_class": "trusted_bundle",
            "verified_pinned_version": null,
            "resolution_output": {
                "root": ancestor,
                "ancestors": [],
                "references_edges": [],
                "referenced_items": [],
                "step_outputs": {"diagnostic_path":"/fixture/ignored"},
                "effective_trust_class": "trusted_bundle",
                "composed": {"composed":{},"derived":{},"policy_facts":[]},
            },
            "effective_definition_digest": "1".repeat(64),
            "planning_principal": {"type":"local","fingerprint":"fixture","scopes":[]},
            "project_context": {"kind":"none"},
            "project_authority": serde_json::to_value(ExecutionProjectAuthority::PROJECTLESS).unwrap(),
            "project_binding_subject_authority": {"kind":"projectless"},
            "resolution_subject_authority": {"kind":"projectless"},
            "execution_hints": {},
            "scheduled_fire": null,
            "validate_only": false,
            "resolved_history_policy": {"retention":"durable"},
            "resolved_result_policy": {"retention":"full"},
            "captured_history_policy": {"retention":"durable"},
            "candidate_evaluation": null,
            "qualification": null,
        });
        sealed_invocation
            .as_object_mut()
            .unwrap()
            .insert("product_selections".to_owned(), serde_json::json!([]));
        let exact_program = project_sealed_root_exact_program(&sealed_invocation).unwrap();
        let exact_program_hash =
            lillux::sha256_hex(lillux::canonical_json(&exact_program).unwrap().as_bytes());
        (sealed_invocation, exact_program, exact_program_hash)
    }

    fn direct_capsule(executable_identity: DirectExecutableIdentity) -> AdmittedLaunchCapsule {
        let command = match &executable_identity {
            DirectExecutableIdentity::BundleExecutor { content_hash, .. }
            | DirectExecutableIdentity::CapturedContent { content_hash } => {
                AdmittedDirectCommandClosure::ContentAddressed {
                    executable_blob_hash: content_hash.clone(),
                    execution_path: admitted_direct_command_execution_path(
                        content_hash,
                        std::path::Path::new("/executor"),
                    )
                    .unwrap(),
                    host_origin: None,
                }
            }
            DirectExecutableIdentity::NodePolicy => AdmittedDirectCommandClosure::NodePolicy,
        };
        let (sealed_invocation, exact_program, exact_program_hash) =
            sealed_invocation_fixture("tool:test/run", "runtime:direct", "tool:test/executor");
        let (protocol_descriptor_document, protocol_content_hash, protocol_signer_fingerprint) =
            signed_descriptor("protocol: direct\n", 31);
        let execution_plan = match &executable_identity {
            DirectExecutableIdentity::BundleExecutor {
                member_source_proof,
                ..
            } => serde_json::json!({
                "root_ref": "tool:test/run",
                "executor_chain": ["tool:test/run", "runtime:fixture"],
                "executor_authorities": [{
                    "requested_id": "runtime:fixture",
                    "canonical_ref": "runtime:fixture",
                    "source_space": "bundle",
                    "trust_class": "trusted_bundle",
                    "signer_fingerprint": "c".repeat(64),
                    "content_hash": "d".repeat(64),
                    "raw_content_digest": "e".repeat(64)
                }],
                "nodes": [{
                    "node_type": "dispatch_subprocess",
                    "spec": {"verified_command": {
                        "authority": "bundle_executor",
                        "provider": {
                            "runtime_selection": &member_source_proof.runtime_selection,
                            "member_source_proof": member_source_proof
                        }
                    }}
                }]
            }),
            _ => serde_json::json!({"plan_id": "test"}),
        };
        let execution_plan_hash =
            lillux::sha256_hex(lillux::canonical_json(&execution_plan).unwrap().as_bytes());
        AdmittedLaunchCapsule {
            schema: ADMITTED_LAUNCH_CAPSULE_SCHEMA_VERSION,
            kind: "admitted_launch_capsule".to_string(),
            exact_program,
            exact_program_hash,
            sealed_invocation,
            project_authority: ExecutionProjectAuthority::PROJECTLESS,
            lifecycle_authority: ExecutionLifecycleAuthority {
                ownership: ExecutionOwnershipAuthority::DaemonOwned,
                recovery: ExecutionRecoveryAuthority::RestartRecoverable,
            },
            launch_driver: ExecutionLaunchDriver::DirectItemExecutor,
            artifact_identity: AdmittedLaunchArtifactIdentity::DirectItemExecutor {
                executor_ref: "tool:test/executor".to_string(),
                root_subject_source_content_digest: "a".repeat(64),
                root_subject_signer_fingerprint: Some("2".repeat(64)),
                root_subject_source_identity: DirectRootSourceIdentity::Bundle {
                    manifest_hash: "b".repeat(64),
                    manifest_signer_fingerprint: "3".repeat(64),
                },
                protocol_ref: "protocol:test/direct".to_string(),
                protocol_content_hash,
                protocol_signer_fingerprint,
                execution_plan_hash,
                executable_identity,
                runtime_identity: DirectRuntimeIdentity {
                    runtime_ref: "tool:test/runtime".to_string(),
                    runtime_source_space: DirectRuntimeSourceSpace::Bundle,
                    runtime_content_hash: "f".repeat(64),
                    runtime_signer_fingerprint: "4".repeat(64),
                    runtime_bundle_manifest_hash: Some("1".repeat(64)),
                    runtime_bundle_signer_fingerprint: Some("3".repeat(64)),
                },
            },
            execution_closure: AdmittedExecutionClosure::DirectItemExecutor {
                execution_plan,
                protocol_descriptor_document,
                command,
                admitted_project_root: None,
                recording_depths: Vec::new(),
            },
            execution_realization_hash: "9".repeat(64),
            source_binding_hash: None,
            accounting_scope: None,
            thread_ceiling: ThreadWorkloadCeiling::node_root(),
            workspace_input: None,
            evaluator_origin_chain: None,
            effective_caps: vec!["ryeos.read.project.live".to_string()],
            parent_delegation_caps: None,
            runtime_ref: "runtime:direct".to_string(),
            executor_ref: "tool:test/executor".to_string(),
        }
    }

    fn bundle_executor_proof_fixture() -> BundleExecutorMemberSourceProofV1 {
        let item_source_object = serde_json::json!({
            "kind":"item_source",
            "item_ref":"bin/x86_64-unknown-linux-gnu/runner",
            "content_blob_hash":"f".repeat(64),
            "integrity":format!("sha256:{}", "f".repeat(64)),
            "signature_info":null,
            "mode":0o755,
        });
        let item_source_bytes = lillux::canonical_json(&item_source_object).unwrap();
        let item_source_hash = lillux::sha256_hex(item_source_bytes.as_bytes());
        let executor_manifest_object = serde_json::json!({
            "kind":"source_manifest",
            "item_source_hashes":{"bin/x86_64-unknown-linux-gnu/runner":item_source_hash},
        });
        let manifest_bytes = lillux::canonical_json(&executor_manifest_object).unwrap();
        let manifest_hash = lillux::sha256_hex(manifest_bytes.as_bytes());
        let manifest_body = format!("ryeos:bundle-executor-manifest\n{manifest_hash}\n");
        let content_hash = lillux::sha256_hex(manifest_body.as_bytes());
        // The capsule check only reads the signature field's shape; the
        // signature itself is judged elsewhere.
        let signature = format!(
            "ed25519.{}",
            base64::engine::general_purpose::STANDARD.encode([0_u8; 64])
        );
        let signed_executor_manifest_ref = format!(
            "# ryeos:signed:2026-10-05T00:00:00Z:{content_hash}:{signature}:{}\n{manifest_body}",
            "5".repeat(64),
        )
        .into_bytes();
        let item_source_signature = lillux::signature::content_hash(&item_source_bytes);
        let signed_item_source_sidecar = format!(
            "# ryeos:signed:2026-10-05T00:00:00Z:{item_source_signature}:{signature}:{}\n{item_source_bytes}",
            "5".repeat(64),
        ).into_bytes();
        BundleExecutorMemberSourceProofV1 {
            requested_binary_ref: "bin:runner".to_owned(),
            request_origin: BundleExecutorRequestOriginV1::WrapperBundle {
                wrapper_bundle_name: "fixture".to_owned(),
            },
            selected_bundle: SelectedBundleIdentityV1 {
                name: "fixture".to_owned(),
                body_digest: "a".repeat(64),
                signer_fingerprint: "b".repeat(64),
            },
            runtime_selection: RetainedRuntimeBinarySelectionV1 {
                definition_owner: RetainedRuntimeDefinitionOwnerV1 {
                    requested_id: "runtime:fixture".to_owned(),
                    canonical_ref: "runtime:fixture".to_owned(),
                    source_space: RetainedItemSpaceV1::Bundle,
                    trust_class: RetainedTrustClassV1::TrustedBundle,
                    signer_fingerprint: Some("c".repeat(64)),
                    content_hash: "d".repeat(64),
                    raw_content_digest: "e".repeat(64),
                },
                definition_owner_chain_index: 1,
                authored_command: "bin:runner".to_owned(),
                expanded_command: "bin:runner".to_owned(),
            },
            selected_item_ref: "bin/x86_64-unknown-linux-gnu/runner".to_owned(),
            target_triple: "x86_64-unknown-linux-gnu".to_owned(),
            item_source_hash,
            expected_mode: 0o755,
            signed_executor_manifest_ref,
            executor_manifest_object,
            item_source_object,
            signed_item_source_sidecar,
        }
    }

    #[test]
    fn bundle_executor_member_proof_binds_request_origin_member_and_source_documents() {
        let proof = bundle_executor_proof_fixture();
        let manifest_hash = lillux::sha256_hex(
            lillux::canonical_json(&proof.executor_manifest_object)
                .unwrap()
                .as_bytes(),
        );
        proof
            .validate(&manifest_hash, &"5".repeat(64), &"f".repeat(64))
            .unwrap();

        let mut wrong_member = proof.clone();
        wrong_member.selected_item_ref = "bin/x86_64-unknown-linux-gnu/other".to_owned();
        assert!(
            wrong_member
                .validate(&manifest_hash, &"5".repeat(64), &"f".repeat(64))
                .is_err()
        );

        let mut wrong_origin = proof.clone();
        wrong_origin.request_origin = BundleExecutorRequestOriginV1::WrapperBundle {
            wrapper_bundle_name: "different".to_owned(),
        };
        assert!(
            wrong_origin
                .validate(&manifest_hash, &"5".repeat(64), &"f".repeat(64))
                .is_err()
        );

        let mut wrong_source_hash = proof;
        wrong_source_hash.item_source_hash = "0".repeat(64);
        assert!(
            wrong_source_hash
                .validate(&manifest_hash, &"5".repeat(64), &"f".repeat(64))
                .is_err()
        );
    }

    fn managed_capsule(prepared_runtime_launch: serde_json::Value) -> AdmittedLaunchCapsule {
        let mut prepared_runtime_launch = prepared_runtime_launch;
        if let Some(object) = prepared_runtime_launch.as_object_mut() {
            object
                .entry("binding_records".to_string())
                .or_insert_with(|| serde_json::json!({}));
        }
        let (sealed_invocation, exact_program, exact_program_hash) = sealed_invocation_fixture(
            "directive:test/run",
            "runtime:test/directive",
            "executor:test/subprocess",
        );
        let (runtime_descriptor_document, runtime_content_hash, runtime_signer_fingerprint) =
            signed_descriptor("runtime: managed\n", 32);
        let (protocol_descriptor_document, protocol_content_hash, protocol_signer_fingerprint) =
            signed_descriptor("protocol: managed\n", 33);
        AdmittedLaunchCapsule {
            schema: ADMITTED_LAUNCH_CAPSULE_SCHEMA_VERSION,
            kind: "admitted_launch_capsule".to_string(),
            exact_program,
            exact_program_hash,
            sealed_invocation,
            project_authority: ExecutionProjectAuthority::PROJECTLESS,
            lifecycle_authority: ExecutionLifecycleAuthority {
                ownership: ExecutionOwnershipAuthority::DaemonOwned,
                recovery: ExecutionRecoveryAuthority::RestartRecoverable,
            },
            launch_driver: ExecutionLaunchDriver::ManagedRuntime,
            artifact_identity: AdmittedLaunchArtifactIdentity::ManagedRuntime {
                runtime_ref: "runtime:test/directive".to_string(),
                runtime_content_hash,
                runtime_signer_fingerprint,
                protocol_ref: "protocol:test/directive".to_string(),
                protocol_content_hash,
                protocol_signer_fingerprint,
                executor_ref: "executor:test/subprocess".to_string(),
                executor_content_hash: "c".repeat(64),
                executor_bundle_manifest_hash: "d".repeat(64),
                executor_bundle_signer_fingerprint: "e".repeat(64),
            },
            execution_closure: AdmittedExecutionClosure::ManagedRuntime {
                prepared_runtime_launch,
                runtime_descriptor_document,
                protocol_descriptor_document,
                executor_blob_hash: "c".repeat(64),
            },
            execution_realization_hash: "9".repeat(64),
            source_binding_hash: None,
            accounting_scope: None,
            thread_ceiling: ThreadWorkloadCeiling::node_root(),
            workspace_input: None,
            evaluator_origin_chain: None,
            effective_caps: vec!["ryeos.read.project.live".to_string()],
            parent_delegation_caps: None,
            runtime_ref: "runtime:test/directive".to_string(),
            executor_ref: "executor:test/subprocess".to_string(),
        }
    }

    #[test]
    fn restart_recovery_accepts_a_content_verified_direct_executable() {
        let capsule = direct_capsule(DirectExecutableIdentity::CapturedContent {
            content_hash: "f".repeat(64),
        });
        capsule.validate().unwrap();
        assert_eq!(capsule.content_hash().unwrap().len(), 64);
    }

    #[test]
    fn exact_program_projection_is_path_and_placement_free_but_behavior_sensitive() {
        let (original, exact, _) =
            sealed_invocation_fixture("tool:test/run", "runtime:direct", "tool:test/executor");
        let mut relocated = original.clone();
        relocated["verified_subject"]["source_path"] = serde_json::json!("/elsewhere/subject.yaml");
        relocated["verified_subject"]["materialized_project_root"] =
            serde_json::json!("/elsewhere/project");
        relocated["verified_subject"]["shadowed"] = serde_json::json!([{
            "label":"shadow", "space":"bundle", "path":"/elsewhere/shadow.yaml"
        }]);
        relocated["verified_subject"]["probed_absent"] = serde_json::json!([{
            "path":"/elsewhere/missing.yaml", "space":"bundle", "source_root":{"kind":"bundle","name":"core"}
        }]);
        relocated["resolution_output"]["root"]["source_path"] =
            serde_json::json!("/elsewhere/root.yaml");
        relocated["resolution_output"]["step_outputs"] =
            serde_json::json!({"diagnostic_path":"/elsewhere/ignored"});
        relocated["current_site_id"] = serde_json::json!("site:fixture-b");
        relocated["origin_site_id"] = serde_json::json!("site:origin");
        relocated["target_site_id"] = serde_json::json!("site:fixture-b");
        relocated["launch_mode"] = serde_json::json!("wait");
        relocated["validate_only"] = serde_json::json!(true);
        relocated["resolved_history_policy"] = serde_json::json!({"retention":"short"});
        relocated["captured_history_policy"] = serde_json::json!({"retention":"short"});
        relocated["scheduled_fire"] = serde_json::json!({
            "schema_version": 1,
            "schedule_id": "nightly.solve",
            "fire_id": "nightly.solve@1700000000000",
            "scheduled_at_ms": 1700000000000_i64,
            "first_dispatch_at_ms": 1700000000100_i64,
            "trigger_reason": "normal",
            "schedule_spec_hash": "a".repeat(64),
        });

        assert_eq!(
            project_sealed_root_exact_program(&relocated).unwrap(),
            exact
        );

        relocated["execution_hints"] = serde_json::json!({"behavior":"changed"});
        assert_ne!(
            project_sealed_root_exact_program(&relocated).unwrap(),
            exact
        );
    }

    #[test]
    fn exact_program_projection_refuses_unclassified_sealed_fields() {
        let (mut invocation, _, _) =
            sealed_invocation_fixture("tool:test/run", "runtime:direct", "tool:test/executor");
        invocation.as_object_mut().unwrap().insert(
            "new_unclassified_field".to_string(),
            serde_json::Value::Null,
        );
        assert!(
            project_sealed_root_exact_program(&invocation)
                .unwrap_err()
                .to_string()
                .contains("must contain exactly")
        );
    }

    #[test]
    fn qualification_purpose_moves_exact_program_identity() {
        let (mut invocation, ordinary, _) =
            sealed_invocation_fixture("tool:test/run", "runtime:direct", "tool:test/executor");
        invocation["qualification"] = serde_json::json!({"selected_policy":"first"});
        let first = project_sealed_root_exact_program(&invocation).unwrap();
        assert_ne!(first, ordinary);
        invocation["qualification"] = serde_json::json!({"selected_policy":"second"});
        let second = project_sealed_root_exact_program(&invocation).unwrap();
        assert_ne!(second, first);
        invocation.as_object_mut().unwrap().remove("qualification");
        assert!(project_sealed_root_exact_program(&invocation).is_err());
    }

    #[test]
    fn product_receipt_changes_sealed_authority_without_changing_exact_program() {
        use crate::external_content::products::composition::*;
        use crate::external_content::products::transfer::ProductWitnessSource;
        let evidence = crate::external_content::products::qualification::tests::dynamic_evidence();
        let selections = evidence.verifier_root_selections.unwrap();
        let (id, selection) = selections.iter().next().unwrap();
        let raw = ProductSelectionInput {
            target: ProductSelectionTarget::Root {},
            selection: ProductSelection {
                declaration_id: id.clone(),
                witness_hash: selection.witness_hash.clone(),
                witness_source: ProductWitnessSource::LocalCapture {},
                qualification_hash: None,
                remote_testimony: None,
            },
        };
        let (mut local, _, _) =
            sealed_invocation_fixture("tool:test/run", "runtime:direct", "tool:test/executor");
        local["product_selections"] = serde_json::to_value(vec![raw]).unwrap();
        local["resolution_output"]["composed"]["derived"]
            [EXTERNAL_PRODUCT_SELECTIONS_DERIVED_KEY] = serde_json::to_value(&selections).unwrap();
        let expected = project_sealed_root_exact_program(&local).unwrap();
        let mut received = local.clone();
        let source = serde_json::json!({"kind":"received", "acceptance_hash":"a".repeat(64)});
        received["product_selections"][0]["selection"]["witness_source"] = source.clone();
        received["resolution_output"]["composed"]["derived"]
            [EXTERNAL_PRODUCT_SELECTIONS_DERIVED_KEY][id]["witness_source"] = source;
        assert_ne!(
            crate::objects::canonical_value_digest(&local).unwrap(),
            crate::objects::canonical_value_digest(&received).unwrap()
        );
        assert_eq!(
            expected,
            project_sealed_root_exact_program(&received).unwrap()
        );
        received["product_selections"][0]["selection"]["witness_source"]["acceptance_hash"] =
            serde_json::json!("bad");
        assert!(project_sealed_root_exact_program(&received).is_err());
    }

    #[test]
    fn exact_program_projection_requires_current_product_selection_field() {
        let (invocation, _, _) =
            sealed_invocation_fixture("tool:test/run", "runtime:direct", "tool:test/executor");
        assert!(invocation.get("product_selections").is_some());
        project_sealed_root_exact_program(&invocation).unwrap();

        let mut missing = invocation;
        missing
            .as_object_mut()
            .unwrap()
            .remove("product_selections");
        assert!(
            project_sealed_root_exact_program(&missing)
                .unwrap_err()
                .to_string()
                .contains("must contain exactly")
        );
    }

    #[test]
    fn exact_program_commits_resolved_ref_binding_content_identity() {
        let (mut invocation, original, _) =
            sealed_invocation_fixture("tool:test/run", "runtime:direct", "tool:test/executor");
        invocation["ref_bindings"] = serde_json::json!({"environment":"config:test/environment"});
        invocation["resolved_ref_bindings"] = serde_json::json!({
            "environment": {
                "canonical_ref":"config:test/environment",
                "source_space":"bundle",
                "effective_trust_class":"trusted_bundle",
                "resolution":{"root_raw_content_digest":"1".repeat(64)}
            }
        });
        let first = project_sealed_root_exact_program(&invocation).unwrap();
        assert_ne!(first, original);

        invocation["resolved_ref_bindings"]["environment"]["resolution"]["root_raw_content_digest"] =
            serde_json::json!("2".repeat(64));
        assert_ne!(
            project_sealed_root_exact_program(&invocation).unwrap(),
            first
        );
    }

    #[test]
    fn in_process_handler_driver_is_not_an_admitted_subprocess_capsule() {
        let mut capsule = direct_capsule(DirectExecutableIdentity::CapturedContent {
            content_hash: "f".repeat(64),
        });
        capsule.launch_driver = ExecutionLaunchDriver::InProcessHandler;
        let error = capsule.validate().unwrap_err();
        assert!(
            error
                .to_string()
                .contains("cannot carry admitted subprocess capsules")
        );
    }

    #[test]
    fn current_decoder_rejects_predecessor_epoch_before_nested_authority_decode() {
        let mut value = direct_capsule(DirectExecutableIdentity::CapturedContent {
            content_hash: "f".repeat(64),
        })
        .to_value();
        let object = value.as_object_mut().unwrap();
        object.insert(
            "schema".to_string(),
            serde_json::json!(ADMITTED_LAUNCH_CAPSULE_SCHEMA_VERSION - 1),
        );
        object.insert(
            "project_authority".to_string(),
            serde_json::json!({"authority": "predecessor_shape"}),
        );

        let error = AdmittedLaunchCapsule::from_current_value(value).unwrap_err();
        assert!(
            error
                .downcast_ref::<crate::objects::IncompatibleCurrentObjectSchema>()
                .is_some()
        );
        assert!(
            error.to_string().contains("not the exact current contract"),
            "unexpected error: {error:#}"
        );
    }

    #[test]
    fn bundle_runtime_requires_its_source_bundle_generation_identity() {
        let mut capsule = direct_capsule(DirectExecutableIdentity::CapturedContent {
            content_hash: "9".repeat(64),
        });
        let AdmittedLaunchArtifactIdentity::DirectItemExecutor {
            runtime_identity: runtime,
            ..
        } = &mut capsule.artifact_identity
        else {
            panic!("direct fixture must carry runtime identity");
        };
        runtime.runtime_bundle_manifest_hash = None;
        runtime.runtime_bundle_signer_fingerprint = None;
        let error = capsule.validate().unwrap_err();
        assert!(
            error
                .to_string()
                .contains("no complete source-bundle generation identity")
        );
    }

    #[test]
    fn current_decoder_accepts_valid_current_capsule() {
        let expected = direct_capsule(DirectExecutableIdentity::CapturedContent {
            content_hash: "f".repeat(64),
        });
        let decoded = AdmittedLaunchCapsule::from_current_value(expected.to_value()).unwrap();
        assert_eq!(decoded, expected);
    }

    #[test]
    fn compact_product_recipe_survives_managed_capsule_wire_round_trip() {
        use crate::external_content::products::{
            PRODUCT_DECLARATIONS_SCHEMA, ProductBounds, ProductDeclaration, ProductDeclarations,
            ProductRecipePurpose, ProductShape, ProductSource, ProductStorage,
            admission::{
                AdmittedProductRecipeBinding, MAX_ADMITTED_PRODUCT_RECIPE_BYTES,
                PRODUCT_RECIPE_BINDING_SCHEMA, admitted_product_recipe_from_prepared,
            },
            composition::{PRODUCT_RELATIONSHIPS_SCHEMA, ProductRelationships},
        };

        let declarations = ProductDeclarations {
            schema: PRODUCT_DECLARATIONS_SCHEMA.to_owned(),
            output_roots: Vec::new(),
            products: vec![ProductDeclaration {
                name: "runtime".to_owned(),
                source: ProductSource::RetainedProject {},
                path: "products/runtime".to_owned(),
                shape: ProductShape::Tree,
                storage: ProductStorage::Content,
                required: true,
                bounds: ProductBounds {
                    maximum_entries: 8,
                    maximum_depth: 4,
                    maximum_file_bytes: 1_024,
                    maximum_total_bytes: 4_096,
                },
                expected_manifest_hash: None,
            }],
        };
        let declarations_hash = declarations.content_hash().unwrap();
        let mut selected = None;
        for bytes in (4_000..10_000).step_by(100) {
            let parameters = serde_json::json!({"signed_manifest": "x".repeat(bytes)});
            let relationships: ProductRelationships = serde_json::from_value(serde_json::json!({
                "schema": PRODUCT_RELATIONSHIPS_SCHEMA,
                "relationships": [
                    {
                        "name": "to_graph",
                        "producer": {
                            "canonical_ref": "graph:test/producer",
                            "recipe_binding": "product_recipe",
                            "product_name": "runtime",
                            "parameters": parameters.clone()
                        },
                        "consumer": {"canonical_ref": "graph:test/consumer", "declaration_id": "subject"},
                        "required_product": {
                            "shape": "tree", "storage": "content",
                            "bounds": {"maximum_entries":8,"maximum_depth":4,"maximum_file_bytes":1024,"maximum_total_bytes":4096}
                        },
                        "qualification": {"policy_ref": null, "required_claims": []}
                    },
                    {
                        "name": "to_tool",
                        "producer": {
                            "canonical_ref": "graph:test/producer",
                            "recipe_binding": "product_recipe",
                            "product_name": "runtime",
                            "parameters": parameters
                        },
                        "consumer": {"canonical_ref": "tool:test/consumer", "declaration_id": "subject"},
                        "required_product": {
                            "shape": "tree", "storage": "content",
                            "bounds": {"maximum_entries":8,"maximum_depth":4,"maximum_file_bytes":1024,"maximum_total_bytes":4096}
                        },
                        "qualification": {"policy_ref": null, "required_claims": []}
                    }
                ]
            }))
            .unwrap();
            let candidate = AdmittedProductRecipeBinding {
                schema: PRODUCT_RECIPE_BINDING_SCHEMA.to_owned(),
                binding_name: "product_recipe".to_owned(),
                recipe_ref: "config:test/two-consumers".to_owned(),
                recipe_raw_content_digest: "a".repeat(64),
                purpose: ProductRecipePurpose::GeneralProductV1,
                declarations: declarations.clone(),
                declarations_hash: declarations_hash.clone(),
                relationships,
            };
            let expanded_bytes = lillux::canonical_json(&serde_json::to_value(&candidate).unwrap())
                .unwrap()
                .len();
            if candidate.validate().is_ok() && expanded_bytes > MAX_ADMITTED_PRODUCT_RECIPE_BYTES {
                selected = Some((candidate, parameters));
                break;
            }
        }
        let (expected, parameters) =
            selected.expect("fixture must cross only the expanded fact limit");
        let compact_fact = expected.runtime_fact_value().unwrap();
        assert!(
            lillux::canonical_json(&serde_json::to_value(&expected).unwrap())
                .unwrap()
                .len()
                > MAX_ADMITTED_PRODUCT_RECIPE_BYTES
        );
        assert!(
            lillux::canonical_json(&compact_fact).unwrap().len()
                <= MAX_ADMITTED_PRODUCT_RECIPE_BYTES
        );
        assert_eq!(
            compact_fact
                .pointer("/relationships/parameter_values/0/value")
                .unwrap(),
            &parameters
        );
        assert_eq!(
            compact_fact
                .pointer("/relationships/relationships")
                .unwrap()
                .as_array()
                .unwrap()
                .len(),
            2
        );

        let binding_record = serde_json::json!({
            "product_recipe": {
                "canonical_ref": expected.recipe_ref,
                "source_space": "project",
                "effective_trust_class": "trusted_project",
                "resolution": {
                    "root": {
                        "requested_id": expected.recipe_ref,
                        "resolved_ref": expected.recipe_ref,
                        "source_space": "project",
                        "source_root": {"kind": "project"},
                        "trust_class": "trusted_project",
                        "signer_fingerprint": "b".repeat(64),
                        "raw_content_digest": expected.recipe_raw_content_digest
                    },
                    "ancestors": [],
                    "referenced_items": [],
                    "effective_trust_class": "trusted_project",
                    "policy_facts": {}
                }
            }
        });
        let prepared_runtime_launch = serde_json::json!({
            "runtime_facts": {"product_recipe": compact_fact},
            "binding_records": binding_record
        });
        let mut capsule = managed_capsule(prepared_runtime_launch);
        capsule.sealed_invocation["resolved_ref_bindings"] = binding_record;
        capsule.exact_program =
            project_sealed_root_exact_program(&capsule.sealed_invocation).unwrap();
        capsule.exact_program_hash = lillux::sha256_hex(
            lillux::canonical_json(&capsule.exact_program)
                .unwrap()
                .as_bytes(),
        );
        capsule.validate().unwrap();

        let persisted_wire = serde_json::to_vec(&capsule).unwrap();
        let recovered = AdmittedLaunchCapsule::from_current_value(
            serde_json::from_slice(&persisted_wire).unwrap(),
        )
        .unwrap();
        let AdmittedExecutionClosure::ManagedRuntime {
            prepared_runtime_launch,
            ..
        } = &recovered.execution_closure
        else {
            panic!("recovered capsule must retain its managed runtime closure");
        };
        let recovered_recipe =
            admitted_product_recipe_from_prepared(prepared_runtime_launch, "product_recipe")
                .unwrap();
        assert_eq!(recovered_recipe, expected);
        assert_eq!(
            recovered_recipe.relationships.relationships[0]
                .consumer
                .canonical_ref,
            "graph:test/consumer"
        );
        assert_eq!(
            recovered_recipe.relationships.relationships[1]
                .consumer
                .canonical_ref,
            "tool:test/consumer"
        );
    }

    #[test]
    fn dispatch_replay_ignores_only_the_launch_budget_ids() {
        let mut authority = managed_capsule(serde_json::json!({})).launch_authority();
        authority.accounting_scope = Some(AdmittedAccountingScope {
            budget_authority_site_id: "site:test".into(),
            ledger_epoch: 7,
            execution_budget_id: "budget:first".into(),
            directive_budget_id: Some("directive:first".into()),
        });
        let replay = authority.replay_digest().unwrap();
        let mut next = authority.clone();
        let scope = next.accounting_scope.as_mut().unwrap();
        scope.execution_budget_id = "budget:second".into();
        scope.directive_budget_id = Some("directive:second".into());
        assert_ne!(authority.digest().unwrap(), next.digest().unwrap());
        assert_eq!(replay, next.replay_digest().unwrap());
        for change in 0..11 {
            let mut changed = authority.clone();
            match change {
                0 => changed.accounting_scope.as_mut().unwrap().ledger_epoch += 1,
                1 => {
                    changed
                        .accounting_scope
                        .as_mut()
                        .unwrap()
                        .budget_authority_site_id = "site:other".into()
                }
                2 => {
                    changed
                        .accounting_scope
                        .as_mut()
                        .unwrap()
                        .directive_budget_id = None
                }
                3 => changed.accounting_scope = None,
                4 => changed.effective_caps.push("ryeos.test.additional".into()),
                5 => changed.parent_delegation_caps = Some(vec!["ryeos.test.delegate".into()]),
                6 => changed.exact_program_hash = "f".repeat(64),
                7 => changed.runtime_ref = "runtime:test/other".into(),
                8 => changed.thread_ceiling = bounded_ceiling(ThreadEffectCeiling::Recorded),
                9 => changed.executor_ref = "native:test/other".into(),
                10 => {
                    changed.workspace_input = Some(WorkspaceGenerationPair {
                        snapshot_hash: "a".repeat(64),
                        output_capture_hash: None,
                    })
                }
                _ => unreachable!(),
            }
            assert_ne!(
                replay,
                changed.replay_digest().unwrap(),
                "authority change {change}"
            );
        }
        // Who evaluated the launch is lineage and does not change the answer.
        let mut other_origin = authority.clone();
        other_origin.evaluator_origin_chain = Some("graph:test/origin".into());
        assert_eq!(replay, other_origin.replay_digest().unwrap());
        // The replay identity is its own digest, never the recovery one or the
        // product-build one.
        assert_ne!(replay, authority.digest().unwrap());
        assert_ne!(replay, authority.product_build_replay_digest().unwrap());
    }

    #[test]
    fn product_replay_excludes_attempt_budget_ids_but_keeps_recovery_and_authority_exact() {
        let mut authority = managed_capsule(serde_json::json!({})).launch_authority();
        authority.accounting_scope = Some(AdmittedAccountingScope {
            budget_authority_site_id: "site:test".into(),
            ledger_epoch: 7,
            execution_budget_id: "budget:first".into(),
            directive_budget_id: Some("directive:first".into()),
        });
        let exact = authority.digest().unwrap();
        let reusable = authority.product_build_replay_digest().unwrap();
        let mut next = authority.clone();
        let scope = next.accounting_scope.as_mut().unwrap();
        scope.execution_budget_id = "budget:second".into();
        scope.directive_budget_id = Some("directive:second".into());
        assert_ne!(exact, next.digest().unwrap());
        assert_eq!(reusable, next.product_build_replay_digest().unwrap());
        for change in 0..9 {
            let mut changed = authority.clone();
            match change {
                0 => changed.accounting_scope.as_mut().unwrap().ledger_epoch += 1,
                1 => {
                    changed
                        .accounting_scope
                        .as_mut()
                        .unwrap()
                        .budget_authority_site_id = "site:other".into()
                }
                2 => {
                    changed
                        .accounting_scope
                        .as_mut()
                        .unwrap()
                        .directive_budget_id = None
                }
                3 => changed.accounting_scope = None,
                4 => changed.effective_caps.push("ryeos.test.additional".into()),
                5 => changed.parent_delegation_caps = Some(vec!["ryeos.test.delegate".into()]),
                6 => changed.exact_program_hash = "f".repeat(64),
                7 => changed.runtime_ref = "runtime:test/other".into(),
                8 => changed.thread_ceiling = bounded_ceiling(ThreadEffectCeiling::Recorded),
                _ => unreachable!(),
            }
            assert_ne!(
                reusable,
                changed.product_build_replay_digest().unwrap(),
                "authority change {change}"
            );
        }
        next.accounting_scope
            .as_mut()
            .unwrap()
            .execution_budget_id
            .clear();
        assert!(next.product_build_replay_digest().is_err());
    }

    fn bounded_ceiling(max_effect_class: ThreadEffectCeiling) -> ThreadWorkloadCeiling {
        ThreadWorkloadCeiling::Bounded {
            max_effect_class,
            workspace_access: ThreadWorkspaceCeiling::ImmutableCurrentGeneration,
        }
    }

    #[test]
    fn thread_ceiling_meet_is_never_wider_than_either_operand() {
        let unbounded = ThreadWorkloadCeiling::node_root();
        let recorded = bounded_ceiling(ThreadEffectCeiling::Recorded);
        let sealed = bounded_ceiling(ThreadEffectCeiling::Sealed);
        let live = bounded_ceiling(ThreadEffectCeiling::Live);

        assert_eq!(unbounded.meet(unbounded), unbounded);
        for narrowed in [recorded, sealed, live] {
            assert_eq!(unbounded.meet(narrowed), narrowed);
            assert_eq!(narrowed.meet(unbounded), narrowed);
            assert_eq!(narrowed.meet(narrowed), narrowed);
        }
        assert_eq!(sealed.meet(recorded), recorded);
        assert_eq!(recorded.meet(sealed), recorded);
        assert_eq!(live.meet(sealed), sealed);
        assert_eq!(sealed.meet(live), sealed);
        for left in [unbounded, recorded, sealed, live] {
            for right in [unbounded, recorded, sealed, live] {
                assert_eq!(left.meet(right), right.meet(left), "meet is commutative");
                let met = left.meet(right);
                assert_eq!(
                    met.meet(left),
                    met,
                    "meet is no wider than its left operand"
                );
                assert_eq!(
                    met.meet(right),
                    met,
                    "meet is no wider than its right operand"
                );
            }
        }
        assert!(!unbounded.is_bounded());
        assert!(recorded.is_bounded());
    }

    #[test]
    fn thread_ceiling_effect_labels_nest() {
        assert_eq!(
            ThreadEffectCeiling::Recorded.admitted_labels(),
            ["recorded"]
        );
        assert_eq!(
            ThreadEffectCeiling::Sealed.admitted_labels(),
            ["recorded", "sealed"]
        );
        assert_eq!(
            ThreadEffectCeiling::Live.admitted_labels(),
            ["live", "recorded", "sealed"]
        );
    }

    #[test]
    fn thread_ceiling_wire_form_round_trips_and_requires_its_tag() {
        for ceiling in [
            ThreadWorkloadCeiling::node_root(),
            bounded_ceiling(ThreadEffectCeiling::Sealed),
        ] {
            let value = serde_json::to_value(ceiling).unwrap();
            assert_eq!(
                serde_json::from_value::<ThreadWorkloadCeiling>(value).unwrap(),
                ceiling
            );
        }
        assert!(serde_json::from_value::<ThreadWorkloadCeiling>(serde_json::json!({})).is_err());
    }

    #[test]
    fn capsule_requires_and_commits_its_thread_ceiling() {
        let capsule = direct_capsule(DirectExecutableIdentity::CapturedContent {
            content_hash: "f".repeat(64),
        });
        let mut value = capsule.to_value();
        assert_eq!(
            AdmittedLaunchCapsule::from_current_value(value.clone()).unwrap(),
            capsule
        );
        value.as_object_mut().unwrap().remove("thread_ceiling");
        assert!(AdmittedLaunchCapsule::from_current_value(value).is_err());

        let mut narrowed = capsule.clone();
        narrowed.thread_ceiling = bounded_ceiling(ThreadEffectCeiling::Recorded);
        let round_trip = AdmittedLaunchCapsule::from_current_value(narrowed.to_value()).unwrap();
        assert_eq!(round_trip.thread_ceiling, narrowed.thread_ceiling);
        assert_ne!(
            capsule.launch_authority_digest().unwrap(),
            narrowed.launch_authority_digest().unwrap(),
            "the ceiling is part of the committed launch authority"
        );
        assert!(
            !capsule.same_continuation_admission(&narrowed).unwrap(),
            "a continuation cannot change its ceiling"
        );
        assert_eq!(
            narrowed.launch_authority().thread_ceiling,
            narrowed.thread_ceiling
        );
    }

    fn input_pair() -> WorkspaceGenerationPair {
        WorkspaceGenerationPair {
            snapshot_hash: "a".repeat(64),
            output_capture_hash: Some("b".repeat(64)),
        }
    }

    #[test]
    fn workspace_input_and_origin_chain_are_required_nullable_and_committed() {
        let capsule = direct_capsule(DirectExecutableIdentity::CapturedContent {
            content_hash: "f".repeat(64),
        });
        let value = capsule.to_value();
        assert!(value["workspace_input"].is_null());
        assert!(value["evaluator_origin_chain"].is_null());
        for field in ["workspace_input", "evaluator_origin_chain"] {
            let mut missing = capsule.to_value();
            missing.as_object_mut().unwrap().remove(field);
            assert!(
                AdmittedLaunchCapsule::from_current_value(missing).is_err(),
                "{field} is required on the wire, null or a value"
            );
        }

        let mut carrying = capsule.clone();
        carrying.workspace_input = Some(input_pair());
        carrying.evaluator_origin_chain = Some("T-session-root".to_string());
        let round_trip = AdmittedLaunchCapsule::from_current_value(carrying.to_value()).unwrap();
        assert_eq!(round_trip, carrying);
        assert_eq!(
            round_trip.launch_authority().workspace_input,
            carrying.workspace_input
        );
        assert_eq!(
            round_trip.launch_authority().evaluator_origin_chain,
            carrying.evaluator_origin_chain
        );

        let base_digest = capsule.launch_authority_digest().unwrap();
        let carrying_digest = carrying.launch_authority_digest().unwrap();
        assert_ne!(base_digest, carrying_digest);
        let mut other_pair = carrying.clone();
        other_pair
            .workspace_input
            .as_mut()
            .unwrap()
            .output_capture_hash = None;
        assert_ne!(
            carrying_digest,
            other_pair.launch_authority_digest().unwrap()
        );
        let mut other_snapshot = carrying.clone();
        other_snapshot
            .workspace_input
            .as_mut()
            .unwrap()
            .snapshot_hash = "c".repeat(64);
        assert_ne!(
            carrying_digest,
            other_snapshot.launch_authority_digest().unwrap()
        );
        let mut other_chain = carrying.clone();
        other_chain.evaluator_origin_chain = Some("T-other-root".to_string());
        assert_ne!(
            carrying_digest,
            other_chain.launch_authority_digest().unwrap()
        );

        let mut bad_hash = carrying.clone();
        bad_hash.workspace_input.as_mut().unwrap().snapshot_hash = "not-a-hash".to_string();
        assert!(bad_hash.validate().is_err());
        let mut bad_capture = carrying.clone();
        bad_capture
            .workspace_input
            .as_mut()
            .unwrap()
            .output_capture_hash = Some("short".to_string());
        assert!(bad_capture.validate().is_err());
        let mut bad_chain = carrying.clone();
        bad_chain.evaluator_origin_chain = Some(" padded".to_string());
        assert!(bad_chain.validate().is_err());
    }

    #[test]
    fn continuation_inherits_and_rebind_keeps_workspace_input_and_origin_chain() {
        let mut source = direct_capsule(DirectExecutableIdentity::CapturedContent {
            content_hash: "f".repeat(64),
        });
        source.workspace_input = Some(input_pair());
        source.evaluator_origin_chain = Some("T-session-root".to_string());
        let successor = source.clone();
        assert!(
            source
                .same_continuation_program_admission(&successor)
                .unwrap()
        );
        assert!(source.same_continuation_admission(&successor).unwrap());
        assert!(
            source
                .same_cross_site_continuation_program_admission(&successor)
                .unwrap()
        );

        let mut dropped_input = successor.clone();
        dropped_input.workspace_input = None;
        let mut changed_input = successor.clone();
        changed_input
            .workspace_input
            .as_mut()
            .unwrap()
            .snapshot_hash = "c".repeat(64);
        let mut dropped_chain = successor.clone();
        dropped_chain.evaluator_origin_chain = None;
        let mut changed_chain = successor.clone();
        changed_chain.evaluator_origin_chain = Some("T-other-root".to_string());
        for mismatched in [dropped_input, changed_input, dropped_chain, changed_chain] {
            assert!(
                !source
                    .same_continuation_program_admission(&mismatched)
                    .unwrap()
            );
            assert!(
                !source
                    .same_cross_site_continuation_program_admission(&mismatched)
                    .unwrap()
            );
        }

        let (mut rebound_source, mut rebound_successor) = rebound_pair();
        let model = rebound_names(&["model"]);
        assert!(
            rebound_source
                .same_rebound_continuation_admission(&rebound_successor, &model)
                .unwrap()
        );
        rebound_source.workspace_input = Some(input_pair());
        rebound_source.evaluator_origin_chain = Some("T-session-root".to_string());
        assert!(
            !rebound_source
                .same_rebound_continuation_admission(&rebound_successor, &model)
                .unwrap(),
            "a rebind cannot drop either field"
        );
        rebound_successor.workspace_input = rebound_source.workspace_input.clone();
        assert!(
            !rebound_source
                .same_rebound_continuation_admission(&rebound_successor, &model)
                .unwrap()
        );
        rebound_successor.evaluator_origin_chain = rebound_source.evaluator_origin_chain.clone();
        assert!(
            rebound_source
                .same_rebound_continuation_admission(&rebound_successor, &model)
                .unwrap()
        );
    }

    #[test]
    fn a_launch_with_a_workspace_input_is_refused_product_build_reuse() {
        let mut authority = managed_capsule(serde_json::json!({})).launch_authority();
        let reusable = authority.product_build_replay_digest().unwrap();
        // Lineage alone is outside the reusable digest.
        authority.evaluator_origin_chain = Some("T-session-root".to_string());
        assert_eq!(reusable, authority.product_build_replay_digest().unwrap());

        authority.workspace_input = Some(input_pair());
        let refused = authority.product_build_replay_digest().unwrap_err();
        let typed = refused
            .downcast_ref::<ProductBuildReuseRefused>()
            .expect("the refusal is typed");
        assert_eq!(typed.code(), PRODUCT_BUILD_REUSE_WORKSPACE_INPUT_REFUSED);
        // The exact digest still commits the input.
        let mut other = authority.clone();
        other.workspace_input.as_mut().unwrap().snapshot_hash = "c".repeat(64);
        assert_ne!(authority.digest().unwrap(), other.digest().unwrap());
    }

    #[test]
    fn dispatch_effect_caller_authority_excludes_stimulus_but_binds_authentication() {
        let capsule = direct_capsule(DirectExecutableIdentity::CapturedContent {
            content_hash: "f".repeat(64),
        });
        let expected = capsule.dispatch_effect_caller_authority_digest().unwrap();

        let mut changed_stimulus = capsule.clone();
        changed_stimulus.sealed_invocation["parameters"] = serde_json::json!({"other": true});
        assert_eq!(
            changed_stimulus
                .dispatch_effect_caller_authority_digest()
                .unwrap(),
            expected
        );

        for field in [
            "planning_principal",
            "handler_context",
            "current_site_id",
            "origin_site_id",
        ] {
            let mut changed = capsule.clone();
            changed.sealed_invocation[field] = serde_json::json!(format!("changed-{field}"));
            assert_ne!(
                changed.dispatch_effect_caller_authority_digest().unwrap(),
                expected,
                "{field} must move caller authority"
            );
        }
    }

    #[test]
    fn dispatch_effect_eligibility_rejects_unversioned_required_secrets() {
        let mut capsule = direct_capsule(DirectExecutableIdentity::CapturedContent {
            content_hash: "f".repeat(64),
        });
        assert!(!capsule.requires_unversioned_secret_input().unwrap());
        capsule.sealed_invocation["verified_subject"]["metadata"]["required_secrets"] =
            serde_json::json!(["OPAQUE_TOKEN"]);
        assert!(capsule.requires_unversioned_secret_input().unwrap());
    }

    #[test]
    fn durable_handoff_rejects_request_scoped_and_subject_secret_authority() {
        let mut request_scoped = direct_capsule(DirectExecutableIdentity::CapturedContent {
            content_hash: "f".repeat(64),
        });
        request_scoped.lifecycle_authority = ExecutionLifecycleAuthority::REQUEST_SCOPED;
        assert!(
            request_scoped
                .validate_durable_handoff_eligibility()
                .unwrap_err()
                .to_string()
                .contains("daemon-owned lifecycle authority")
        );

        let mut secret = direct_capsule(DirectExecutableIdentity::CapturedContent {
            content_hash: "f".repeat(64),
        });
        secret.sealed_invocation["verified_subject"]["metadata"]["required_secrets"] =
            serde_json::json!(["OPAQUE_TOKEN"]);
        secret.exact_program =
            project_sealed_root_exact_program(&secret.sealed_invocation).unwrap();
        secret.exact_program_hash = lillux::sha256_hex(
            lillux::canonical_json(&secret.exact_program)
                .unwrap()
                .as_bytes(),
        );
        assert!(
            secret
                .validate_durable_handoff_eligibility()
                .unwrap_err()
                .to_string()
                .contains("unversioned required secrets")
        );
    }

    #[test]
    fn durable_handoff_rejects_managed_runtime_secret_authority() {
        let capsule = managed_capsule(serde_json::json!({
            "required_secrets": ["RUNTIME_TOKEN"],
            "admitted_sessions": {},
        }));
        assert!(
            capsule
                .validate_durable_handoff_eligibility()
                .unwrap_err()
                .to_string()
                .contains("unversioned required secrets")
        );
    }

    #[test]
    fn continuation_program_comparison_separates_realization_rebinding() {
        let mut source = direct_capsule(DirectExecutableIdentity::NodePolicy);
        source.lifecycle_authority = ExecutionLifecycleAuthority::DAEMON_NON_RECOVERABLE;
        let mut successor = source.clone();
        successor.execution_realization_hash = "8".repeat(64);

        assert!(
            source
                .same_continuation_program_admission(&successor)
                .unwrap()
        );
        assert!(!source.same_continuation_admission(&successor).unwrap());
    }

    /// A managed capsule that seals a `model` binding and one other binding,
    /// with every prepared-launch field present. `model` and `facts` vary the
    /// bound item and what preparation derived from it.
    fn bound_capsule(model: &str, facts: &str) -> AdmittedLaunchCapsule {
        let resolved = serde_json::json!({
            "model": {
                "canonical_ref": model,
                "resolution": {
                    "root_raw_content_digest": lillux::sha256_hex(model.as_bytes())
                }
            },
            "guard": {
                "canonical_ref": "directive:test/guard",
                "resolution": {"root_raw_content_digest": "7".repeat(64)}
            }
        });
        let mut capsule = managed_capsule(serde_json::json!({
            "project_result_requirement": "none",
            "filesystem_authority_ceiling": "captured_execution",
            "network_authority_ceiling": "isolated",
            "target_requirement": null,
            "resource_authority_ceiling": "node_policy",
            "runtime_data": {"provider_snapshot": {"model_name": facts}},
            "required_secrets": [{"name": format!("{facts}_KEY")}],
            "runtime_facts": {"model_name": facts},
            "binding_records": resolved,
            "execution_dependencies": {"provider_transport": {"ref": "tool:test/transport"}},
            "content_dependencies": {},
            "evidence_attachments": [],
            "environment_contributions": {},
            "admitted_sessions": {},
            "config_contributors": [{"canonical_id": format!("config:test/{facts}")}],
            "financial_authority": {"authority_digest": facts},
            "external_effect_authority": {"authority_family": facts},
        }));
        capsule.sealed_invocation["ref_bindings"] =
            serde_json::json!({"model": model, "guard": "directive:test/guard"});
        capsule.sealed_invocation["resolved_ref_bindings"] = resolved;
        reseal_program(&mut capsule);
        capsule.validate().expect("bound capsule fixture");
        capsule
    }

    fn reseal_program(capsule: &mut AdmittedLaunchCapsule) {
        capsule.exact_program =
            project_sealed_root_exact_program(&capsule.sealed_invocation).unwrap();
        capsule.exact_program_hash = lillux::sha256_hex(
            lillux::canonical_json(&capsule.exact_program)
                .unwrap()
                .as_bytes(),
        );
    }

    fn prepared_launch(capsule: &mut AdmittedLaunchCapsule) -> &mut serde_json::Value {
        let AdmittedExecutionClosure::ManagedRuntime {
            prepared_runtime_launch,
            ..
        } = &mut capsule.execution_closure
        else {
            unreachable!()
        };
        prepared_runtime_launch
    }

    fn rebound_names(names: &[&str]) -> std::collections::BTreeSet<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    /// The source, and a successor rebound at `model` to a different item.
    fn rebound_pair() -> (AdmittedLaunchCapsule, AdmittedLaunchCapsule) {
        let source = bound_capsule("directive:test/models/first", "first");
        let mut successor = bound_capsule("directive:test/models/second", "second");
        successor.execution_realization_hash = "8".repeat(64);
        successor.sealed_invocation["parameters"] = serde_json::json!({"input": "next"});
        reseal_program(&mut successor);
        (source, successor)
    }

    #[test]
    fn rebound_continuation_accepts_a_change_at_an_allowed_name_only() {
        let (source, successor) = rebound_pair();
        let model = rebound_names(&["model"]);
        assert_ne!(source.exact_program_hash, successor.exact_program_hash);
        assert!(
            source
                .same_rebound_continuation_admission(&successor, &model)
                .unwrap()
        );
        // The ordinary continuation comparison still refuses the same pair.
        assert!(
            !source
                .same_continuation_program_admission(&successor)
                .unwrap()
        );

        // The comparison is selected by name: the unchanged binding cannot be
        // the rebound one, and naming nothing is not a rebind.
        assert!(
            !source
                .same_rebound_continuation_admission(&successor, &rebound_names(&["guard"]))
                .unwrap()
        );
        assert!(
            !source
                .same_rebound_continuation_admission(
                    &successor,
                    &rebound_names(&["guard", "model"])
                )
                .unwrap()
        );
        assert!(
            source
                .same_rebound_continuation_admission(&successor, &rebound_names(&[]))
                .is_err()
        );
        // A name the source never sealed cannot be introduced by a rebind.
        assert!(
            !source
                .same_rebound_continuation_admission(&successor, &rebound_names(&["absent"]))
                .unwrap()
        );
        // An unchanged binding is not a rebind, even with fresh preparation.
        let mut refreshed = source.clone();
        prepared_launch(&mut refreshed)["runtime_facts"] =
            serde_json::json!({"model_name": "refreshed"});
        assert!(
            !source
                .same_rebound_continuation_admission(&refreshed, &model)
                .unwrap()
        );
    }

    #[test]
    fn rebound_continuation_refuses_a_change_outside_the_named_binding() {
        let (source, successor) = rebound_pair();
        let model = rebound_names(&["model"]);
        let refused = |successor: &AdmittedLaunchCapsule| {
            successor
                .validate()
                .expect("mutated successor stays a valid capsule");
            !source
                .same_rebound_continuation_admission(successor, &model)
                .unwrap()
        };

        // Another binding, in the program and in its prepared record.
        let mut other_binding = successor.clone();
        let changed = serde_json::json!({
            "canonical_ref": "directive:test/other-guard",
            "resolution": {"root_raw_content_digest": "6".repeat(64)}
        });
        other_binding.sealed_invocation["ref_bindings"]["guard"] =
            serde_json::json!("directive:test/other-guard");
        other_binding.sealed_invocation["resolved_ref_bindings"]["guard"] = changed.clone();
        reseal_program(&mut other_binding);
        prepared_launch(&mut other_binding)["binding_records"]["guard"] = changed;
        assert!(refused(&other_binding));

        // Program identity outside the bindings.
        for (field, value) in [
            ("item_ref", serde_json::json!("directive:test/other")),
            ("execution_hints", serde_json::json!({"debug_raw": true})),
            (
                "effective_definition_digest",
                serde_json::json!("2".repeat(64)),
            ),
            (
                "resolved_result_policy",
                serde_json::json!({"retention": "none"}),
            ),
            ("verified_trust_class", serde_json::json!("trusted_project")),
        ] {
            let mut changed = successor.clone();
            changed.sealed_invocation[field] = value;
            reseal_program(&mut changed);
            assert!(refused(&changed), "program field {field}");
        }

        // Capsule authority outside the program.
        let mut caps = successor.clone();
        caps.effective_caps
            .push("ryeos.write.project.live".to_string());
        assert!(refused(&caps));
        let mut parent_caps = successor.clone();
        parent_caps.parent_delegation_caps = Some(vec!["ryeos.read.project.live".to_string()]);
        assert!(refused(&parent_caps));
        let mut accounting = successor.clone();
        accounting.accounting_scope = Some(AdmittedAccountingScope {
            budget_authority_site_id: "site:fixture-a".to_string(),
            ledger_epoch: 1,
            execution_budget_id: "budget:fresh".to_string(),
            directive_budget_id: None,
        });
        assert!(refused(&accounting));
        let mut lifecycle = successor.clone();
        lifecycle.lifecycle_authority = ExecutionLifecycleAuthority::DAEMON_NON_RECOVERABLE;
        assert!(refused(&lifecycle));
        let mut executor = successor.clone();
        let AdmittedExecutionClosure::ManagedRuntime {
            executor_blob_hash, ..
        } = &mut executor.execution_closure
        else {
            unreachable!()
        };
        *executor_blob_hash = "b".repeat(64);
        assert!(
            !source
                .same_rebound_continuation_admission(&executor, &model)
                .unwrap_or(false)
        );
    }

    #[test]
    fn rebound_continuation_refuses_widened_ceilings_and_changed_dependencies() {
        let (source, successor) = rebound_pair();
        let model = rebound_names(&["model"]);
        for (field, value) in [
            (
                "filesystem_authority_ceiling",
                serde_json::json!("node_policy"),
            ),
            (
                "network_authority_ceiling",
                serde_json::json!("node_policy"),
            ),
            ("resource_authority_ceiling", serde_json::json!("unbounded")),
            ("target_requirement", serde_json::json!({"class": "gpu"})),
            (
                "project_result_requirement",
                serde_json::json!("retained_generation"),
            ),
            (
                "execution_dependencies",
                serde_json::json!({"provider_transport": {"ref": "tool:test/other-transport"}}),
            ),
            (
                "content_dependencies",
                serde_json::json!({"weights": {"ref": "config:test/weights"}}),
            ),
            (
                "environment_contributions",
                serde_json::json!({"provider": {"target": "provider_transport"}}),
            ),
            (
                "evidence_attachments",
                serde_json::json!([{"event": "1".repeat(64)}]),
            ),
            (
                "admitted_sessions",
                serde_json::json!({"worker": "1".repeat(64)}),
            ),
            // A prepared-launch field this comparison has never classified is
            // held equal, not ignored.
            ("unclassified_later_field", serde_json::json!(true)),
        ] {
            let mut changed = successor.clone();
            prepared_launch(&mut changed)[field] = value;
            changed
                .validate()
                .expect("mutated successor stays a valid capsule");
            assert!(
                !source
                    .same_rebound_continuation_admission(&changed, &model)
                    .unwrap(),
                "prepared launch field {field}"
            );
        }

        // Exactly the classified preparer outputs may differ.
        for field in REBOUND_PREPARED_LAUNCH_FIELDS {
            let mut changed = successor.clone();
            prepared_launch(&mut changed)[*field] = serde_json::json!({"replaced": field});
            assert!(
                source
                    .same_rebound_continuation_admission(&changed, &model)
                    .unwrap(),
                "replaced prepared launch field {field}"
            );
        }
    }

    #[test]
    fn capsule_rejects_divergent_inner_and_outer_project_authority() {
        let mut capsule = direct_capsule(DirectExecutableIdentity::CapturedContent {
            content_hash: "f".repeat(64),
        });
        capsule.project_authority =
            ExecutionProjectAuthority::projectless(crate::objects::EnvironmentAuthority::Vault {
                namespace: "test".to_string(),
                recipient_principal: "operator".to_string(),
                recipient_scopes: Vec::new(),
                name_authority: crate::objects::EnvironmentNameAuthority::DeclaredRequired,
            })
            .unwrap();
        let error = capsule.validate().unwrap_err();
        assert!(
            error
                .to_string()
                .contains("sealed invocation project authority differs")
        );
    }

    #[test]
    fn current_decoder_requires_explicit_execution_closure_field() {
        let mut value = direct_capsule(DirectExecutableIdentity::CapturedContent {
            content_hash: "f".repeat(64),
        })
        .to_value();
        value
            .as_object_mut()
            .expect("capsule object")
            .remove("execution_closure");
        let error = AdmittedLaunchCapsule::from_current_value(value).unwrap_err();
        assert!(
            format!("{error:#}").contains("missing field `execution_closure`"),
            "unexpected error chain: {error:#}"
        );
    }

    #[test]
    fn current_decoder_requires_explicit_nullable_parent_delegation_ceiling() {
        let capsule = direct_capsule(DirectExecutableIdentity::CapturedContent {
            content_hash: "f".repeat(64),
        });
        let mut value = capsule.to_value();
        value
            .as_object_mut()
            .unwrap()
            .remove("parent_delegation_caps");
        let error = AdmittedLaunchCapsule::from_current_value(value).unwrap_err();
        assert!(
            format!("{error:#}").contains("parent_delegation_caps"),
            "unexpected error: {error:#}"
        );
        assert_eq!(
            AdmittedLaunchCapsule::from_current_value(capsule.to_value())
                .unwrap()
                .parent_delegation_caps,
            None
        );
    }

    #[test]
    fn capsule_parent_delegation_identity_is_canonical_and_distinct_from_runtime_caps() {
        let mut capsule = direct_capsule(DirectExecutableIdentity::CapturedContent {
            content_hash: "f".repeat(64),
        });
        capsule.parent_delegation_caps = Some(vec![
            "ryeos.read.project.live".to_string(),
            "ryeos.write.project".to_string(),
        ]);
        capsule.validate().unwrap();

        let mut duplicate = capsule.clone();
        duplicate.parent_delegation_caps = Some(vec![
            "ryeos.read.project.live".to_string(),
            "ryeos.read.project.live".to_string(),
        ]);
        assert!(duplicate.validate().is_err());

        let mut unsorted = capsule.clone();
        unsorted.parent_delegation_caps = Some(vec![
            "ryeos.write.project".to_string(),
            "ryeos.read.project.live".to_string(),
        ]);
        assert!(unsorted.validate().is_err());

        capsule.effective_caps = vec![
            "ryeos.execute.tool.echo".to_string(),
            "ryeos.get.vault.child-bundle/oauth".to_string(),
        ];
        capsule.parent_delegation_caps = Some(vec!["ryeos.execute.tool.*".to_string()]);
        capsule.validate().unwrap();
        capsule.launch_authority().validate().unwrap();
    }

    #[test]
    fn current_capsule_requires_typed_sealed_invocation_project_authority() {
        let mut missing = direct_capsule(DirectExecutableIdentity::CapturedContent {
            content_hash: "f".repeat(64),
        });
        missing
            .sealed_invocation
            .as_object_mut()
            .unwrap()
            .remove("project_authority");
        let error = missing.validate().unwrap_err();
        assert!(
            error
                .to_string()
                .contains("sealed invocation is missing project_authority")
        );

        let mut malformed = direct_capsule(DirectExecutableIdentity::CapturedContent {
            content_hash: "f".repeat(64),
        });
        malformed.sealed_invocation.as_object_mut().unwrap().insert(
            "project_authority".to_string(),
            serde_json::json!({"kind": "predecessor_shape"}),
        );
        let error = malformed.validate().unwrap_err();
        assert!(
            error
                .to_string()
                .contains("decode sealed invocation project authority")
        );
    }

    #[test]
    fn current_decoder_requires_numeric_epoch_before_typed_decode() {
        let mut value = direct_capsule(DirectExecutableIdentity::CapturedContent {
            content_hash: "f".repeat(64),
        })
        .to_value();
        value.as_object_mut().unwrap().insert(
            "schema".to_string(),
            serde_json::json!(ADMITTED_LAUNCH_CAPSULE_SCHEMA_VERSION.to_string()),
        );

        let error = AdmittedLaunchCapsule::from_current_value(value).unwrap_err();
        assert!(
            error.to_string().contains("no numeric schema"),
            "unexpected error: {error:#}"
        );
    }

    #[test]
    fn current_direct_closure_requires_explicit_project_root_authority() {
        let mut value = direct_capsule(DirectExecutableIdentity::CapturedContent {
            content_hash: "f".repeat(64),
        })
        .to_value();
        value["execution_closure"]
            .as_object_mut()
            .unwrap()
            .remove("admitted_project_root");

        let error = AdmittedLaunchCapsule::from_current_value(value).unwrap_err();
        assert!(
            format!("{error:#}").contains("admitted_project_root"),
            "unexpected error: {error:#}"
        );
    }

    #[test]
    fn content_addressed_command_requires_its_explicit_host_origin() {
        let mut value = direct_capsule(DirectExecutableIdentity::CapturedContent {
            content_hash: "f".repeat(64),
        })
        .to_value();
        value["execution_closure"]["command"]
            .as_object_mut()
            .unwrap()
            .remove("host_origin");

        let error = AdmittedLaunchCapsule::from_current_value(value).unwrap_err();
        assert!(
            format!("{error:#}").contains("host_origin"),
            "unexpected error: {error:#}"
        );
    }

    #[test]
    fn content_addressed_host_origin_must_name_the_execution_file() {
        let mut value = direct_capsule(DirectExecutableIdentity::CapturedContent {
            content_hash: "f".repeat(64),
        })
        .to_value();
        value["execution_closure"]["command"]["host_origin"] =
            serde_json::json!("/usr/bin/not-the-executor");

        let error = AdmittedLaunchCapsule::from_current_value(value).unwrap_err();
        assert!(
            format!("{error:#}").contains("host origin names a different file"),
            "unexpected error: {error:#}"
        );

        let mut value = direct_capsule(DirectExecutableIdentity::CapturedContent {
            content_hash: "f".repeat(64),
        })
        .to_value();
        value["execution_closure"]["command"]["host_origin"] =
            serde_json::json!("/usr/bin/executor");
        AdmittedLaunchCapsule::from_current_value(value)
            .expect("a host origin naming the execution file is accepted");
    }

    #[test]
    fn restart_recovery_rejects_a_node_policy_direct_executable() {
        let capsule = direct_capsule(DirectExecutableIdentity::NodePolicy);
        let error = capsule.validate().unwrap_err();
        assert!(
            error
                .to_string()
                .contains("not eligible for autonomous restart recovery")
        );
    }

    #[test]
    fn request_scoped_execution_accepts_a_node_policy_direct_executable() {
        let mut capsule = direct_capsule(DirectExecutableIdentity::NodePolicy);
        capsule.lifecycle_authority = ExecutionLifecycleAuthority::REQUEST_SCOPED;
        capsule.validate().unwrap();
    }

    #[test]
    fn source_only_root_seals_distinct_source_and_executor_manifests() {
        let root_manifest_hash = "a".repeat(64);
        let member_source_proof = bundle_executor_proof_fixture();
        let executor_manifest_hash = lillux::sha256_hex(
            lillux::canonical_json(&member_source_proof.executor_manifest_object)
                .unwrap()
                .as_bytes(),
        );
        let executor_manifest_signer_fingerprint = "5".repeat(64);
        let mut capsule = direct_capsule(DirectExecutableIdentity::BundleExecutor {
            content_hash: "f".repeat(64),
            executor_manifest_hash: executor_manifest_hash.clone(),
            executor_manifest_signer_fingerprint,
            member_source_proof,
        });
        let AdmittedLaunchArtifactIdentity::DirectItemExecutor {
            root_subject_source_identity,
            ..
        } = &mut capsule.artifact_identity
        else {
            unreachable!()
        };
        *root_subject_source_identity = DirectRootSourceIdentity::Bundle {
            manifest_hash: root_manifest_hash.clone(),
            manifest_signer_fingerprint: "6".repeat(64),
        };

        capsule.validate().unwrap();
        assert_ne!(root_manifest_hash, executor_manifest_hash);
    }

    #[test]
    fn bundle_executor_owner_must_join_the_indexed_plan_chain_and_authority() {
        let proof = bundle_executor_proof_fixture();
        let manifest_hash = lillux::sha256_hex(
            lillux::canonical_json(&proof.executor_manifest_object)
                .unwrap()
                .as_bytes(),
        );
        let mut capsule = direct_capsule(DirectExecutableIdentity::BundleExecutor {
            content_hash: "f".repeat(64),
            executor_manifest_hash: manifest_hash,
            executor_manifest_signer_fingerprint: "5".repeat(64),
            member_source_proof: proof,
        });
        capsule.validate().unwrap();

        let AdmittedLaunchArtifactIdentity::DirectItemExecutor {
            execution_plan_hash,
            ..
        } = &mut capsule.artifact_identity
        else {
            unreachable!()
        };
        let AdmittedExecutionClosure::DirectItemExecutor { execution_plan, .. } =
            &mut capsule.execution_closure
        else {
            unreachable!()
        };
        execution_plan["executor_chain"][1] = serde_json::json!("runtime:substituted");
        *execution_plan_hash =
            lillux::sha256_hex(lillux::canonical_json(execution_plan).unwrap().as_bytes());
        assert!(capsule.validate().is_err());

        let proof = bundle_executor_proof_fixture();
        let manifest_hash = lillux::sha256_hex(
            lillux::canonical_json(&proof.executor_manifest_object)
                .unwrap()
                .as_bytes(),
        );
        let mut capsule = direct_capsule(DirectExecutableIdentity::BundleExecutor {
            content_hash: "f".repeat(64),
            executor_manifest_hash: manifest_hash,
            executor_manifest_signer_fingerprint: "5".repeat(64),
            member_source_proof: proof,
        });
        let AdmittedLaunchArtifactIdentity::DirectItemExecutor {
            execution_plan_hash,
            ..
        } = &mut capsule.artifact_identity
        else {
            unreachable!()
        };
        let AdmittedExecutionClosure::DirectItemExecutor { execution_plan, .. } =
            &mut capsule.execution_closure
        else {
            unreachable!()
        };
        execution_plan["executor_authorities"][0]["signer_fingerprint"] =
            serde_json::json!("9".repeat(64));
        *execution_plan_hash =
            lillux::sha256_hex(lillux::canonical_json(execution_plan).unwrap().as_bytes());
        assert!(capsule.validate().is_err());
    }

    #[test]
    fn exact_program_hash_is_verified_not_trusted() {
        let mut capsule = direct_capsule(DirectExecutableIdentity::CapturedContent {
            content_hash: "f".repeat(64),
        });
        capsule.exact_program_hash = "0".repeat(64);
        assert!(
            capsule
                .validate()
                .unwrap_err()
                .to_string()
                .contains("mismatch")
        );
    }

    #[test]
    fn managed_recovery_requires_an_object_prepared_launch_state() {
        let capsule = managed_capsule(serde_json::json!({
            "argv": ["ryeos-directive-runtime"],
            "environment_names": ["OPENROUTER_API_KEY"],
        }));
        capsule.validate().unwrap();

        let error = managed_capsule(serde_json::Value::Null)
            .validate()
            .unwrap_err();
        assert!(error.to_string().contains("must be an object"));
    }

    #[test]
    fn managed_capsule_rejects_ref_binding_records_outside_its_exact_program() {
        let mut capsule = managed_capsule(serde_json::json!({"argv": ["worker"]}));
        let AdmittedExecutionClosure::ManagedRuntime {
            prepared_runtime_launch,
            ..
        } = &mut capsule.execution_closure
        else {
            unreachable!()
        };
        prepared_runtime_launch["binding_records"] = serde_json::json!({
            "environment": {"unexpected":"identity"}
        });
        assert!(
            capsule
                .validate()
                .unwrap_err()
                .to_string()
                .contains("binding records contradict exact program")
        );
    }

    #[test]
    fn cross_site_capsule_compare_allows_only_named_session_capsule_substitution() {
        let source = managed_capsule(serde_json::json!({
            "runtime_data": {"worker_execution":{"route_set":"hosted"}},
            "admitted_sessions": {"worker":"1".repeat(64)},
        }));
        let mut target = source.clone();
        let AdmittedExecutionClosure::ManagedRuntime {
            prepared_runtime_launch,
            ..
        } = &mut target.execution_closure
        else {
            unreachable!()
        };
        prepared_runtime_launch["admitted_sessions"]["worker"] = serde_json::json!("2".repeat(64));
        target.execution_realization_hash = "3".repeat(64);
        assert!(
            source
                .same_cross_site_continuation_program_admission(&target)
                .unwrap()
        );
        assert_eq!(
            target.admitted_persistent_session_capsules().unwrap(),
            std::collections::BTreeMap::from([("worker".into(), "2".repeat(64))])
        );

        let mut changed_parent_ceiling = source.clone();
        changed_parent_ceiling.parent_delegation_caps =
            Some(vec!["ryeos.read.project.live".to_string()]);
        assert!(
            !source
                .same_cross_site_continuation_program_admission(&changed_parent_ceiling)
                .unwrap()
        );

        let AdmittedExecutionClosure::ManagedRuntime {
            prepared_runtime_launch,
            ..
        } = &mut target.execution_closure
        else {
            unreachable!()
        };
        prepared_runtime_launch["runtime_data"]["worker_execution"]["route_set"] =
            serde_json::json!("widened");
        assert!(
            !source
                .same_cross_site_continuation_program_admission(&target)
                .unwrap()
        );
    }

    #[test]
    fn a_worker_executions_route_fixed_params_are_covered_by_the_capsule_hash() {
        let pinned = |effort: &str| {
            managed_capsule(serde_json::json!({
                "runtime_data": {"worker_execution": {
                    "route_set": "hosted",
                    "route_fixed_params": {"session.start": {"effort": effort}},
                }},
            }))
        };
        let base = pinned("high");
        assert_eq!(
            base.content_hash().unwrap(),
            pinned("high").content_hash().unwrap()
        );
        assert_ne!(
            base.content_hash().unwrap(),
            pinned("low").content_hash().unwrap()
        );
        assert!(
            !base
                .same_cross_site_continuation_program_admission(&pinned("low"))
                .unwrap()
        );
    }

    fn set_recording_depths(capsule: &mut AdmittedLaunchCapsule, depths: &[(&str, &str)]) {
        let AdmittedExecutionClosure::DirectItemExecutor {
            recording_depths, ..
        } = &mut capsule.execution_closure
        else {
            unreachable!()
        };
        *recording_depths = depths
            .iter()
            .map(|(protocol, depth)| AdmittedRecordingDepth {
                protocol: (*protocol).to_string(),
                depth: (*depth).to_string(),
            })
            .collect();
    }

    #[test]
    fn retained_recording_depths_are_covered_by_the_capsule_hash() {
        let mut base = direct_capsule(DirectExecutableIdentity::CapturedContent {
            content_hash: "f".repeat(64),
        });
        set_recording_depths(&mut base, &[("protocol:a", "structured")]);
        let mut same = base.clone();
        set_recording_depths(&mut same, &[("protocol:a", "structured")]);
        assert_eq!(base.content_hash().unwrap(), same.content_hash().unwrap());
        let mut tampered = base.clone();
        set_recording_depths(&mut tampered, &[("protocol:a", "captured")]);
        assert_ne!(
            base.content_hash().unwrap(),
            tampered.content_hash().unwrap()
        );
        let mut emptied = base.clone();
        set_recording_depths(&mut emptied, &[]);
        assert_ne!(
            base.content_hash().unwrap(),
            emptied.content_hash().unwrap()
        );
    }

    #[test]
    fn retained_recording_depths_refuse_unknown_duplicate_and_unnamed_entries() {
        let capsule = |depths: &[(&str, &str)]| {
            let mut capsule = direct_capsule(DirectExecutableIdentity::CapturedContent {
                content_hash: "f".repeat(64),
            });
            set_recording_depths(&mut capsule, depths);
            capsule
        };
        capsule(&[("protocol:a", "structured"), ("protocol:a", "captured")])
            .validate()
            .unwrap();
        assert!(
            capsule(&[("protocol:a", "verbose")])
                .validate()
                .unwrap_err()
                .to_string()
                .contains("not a known depth")
        );
        assert!(
            capsule(&[("protocol:a", "captured"), ("protocol:a", "captured")])
                .validate()
                .unwrap_err()
                .to_string()
                .contains("repeat")
        );
        assert!(capsule(&[("", "captured")]).validate().is_err());
    }

    #[test]
    fn direct_capsule_rejects_a_managed_execution_closure() {
        let mut capsule = direct_capsule(DirectExecutableIdentity::CapturedContent {
            content_hash: "f".repeat(64),
        });
        capsule.execution_closure =
            managed_capsule(serde_json::json!({"argv": ["unexpected"]})).execution_closure;
        let error = capsule.validate().unwrap_err();
        assert_eq!(
            error.to_string(),
            "admitted execution closure and artifact drivers disagree"
        );
    }
}
