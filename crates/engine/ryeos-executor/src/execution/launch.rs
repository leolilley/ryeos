use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::ffi::OsStr;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::Instant;

use anyhow::{Context as _, Result};
use rand::Rng;
use serde_json::{Value, json};

use super::arch_check;
use super::launch_claim::{
    RuntimeRecoveryClaimRotation, ThreadLaunchClaim, ThreadLaunchClaimOutcome,
};
use super::launch_envelope::{
    EnvelopeCallback, EnvelopePolicy, EnvelopeRequest, EnvelopeRoots, HardLimits, LaunchEnvelope,
    LaunchEnvelopeBuilder, RuntimeResult,
};

use super::limits::{
    LimitsConfigSnapshot, PARAM_RUN_TIMEOUT, apply_caller_limit_overrides,
    apply_execution_policy_defaults, apply_execution_policy_item_overrides,
    clamp_to_schedule_ceiling, compute_effective_limits, load_limits_config_snapshot,
    load_limits_config_snapshot_under_project_authority, merge_header_limits, policy_item_override,
};
use super::thread_meta::ThreadMeta;
use crate::dispatch_error::DispatchError;
use ryeos_app::callback_token::{
    HookDispatchAuthorization, effective_bundle_id_for_request, launch_token_ttl,
};
use ryeos_app::state::AppState;
use ryeos_app::thread_lifecycle::{ResolvedExecutionRequest, ThreadFinalizeParams};
use ryeos_app::vault::VaultReadError;
use ryeos_runtime::RuntimeJsonArrayBudget;
use ryeos_runtime::checkpoint::{
    FanoutItemStatus, checkpoint_shape_limits, validate_checkpoint_shape,
};
use ryeos_runtime::events::RuntimeEventType;
use ryeos_runtime::process_outcome::RuntimeProcessOutcome;

mod runtime_request;
mod terminal;

use runtime_request::{SpawnRuntimeParams, spawn_runtime};
use terminal::{
    fallback_finalization, fallback_finalization_with_exit, head_advance_not_applied_finalization,
    is_thread_terminal_status, reconcile_terminal_finalization, runtime_terminal_status,
};

const MAX_SIGNED_EXECUTOR_MANIFEST_REF_BYTES: u64 = 256 * 1024;
const MAX_EXECUTOR_MANIFEST_OBJECT_BYTES: u64 = 8 * 1024 * 1024;
const MAX_EXECUTOR_ITEM_SOURCE_OBJECT_BYTES: u64 = 1024 * 1024;
const MAX_NATIVE_EXECUTOR_BYTES: u64 = 512 * 1024 * 1024;

const fn native_executor_size_is_admissible(bytes: u64) -> bool {
    bytes <= MAX_NATIVE_EXECUTOR_BYTES
}

/// Typed error for native executor materialization failures.
///
/// Raised by [`materialize_native_executor_for_engine`] when the bundle CAS
/// cannot supply the requested binary. The daemon's `dispatch.rs`
/// maps this to `DispatchError::RuntimeMaterializationFailed` with
/// a 502 status — no string-classifier anywhere.
#[derive(Debug, thiserror::Error)]
pub enum MaterializationError {
    #[error("{0}")]
    Shared(Arc<MaterializationError>),
    #[error("native executor '{executor_ref}' not available: {detail}")]
    ExecutorUnavailable {
        executor_ref: String,
        detail: String,
    },
    #[error("bundle manifest error: {0}")]
    ManifestError(String),
    #[error("executor resolution failed for '{executor_ref}': {detail}")]
    ResolutionFailed {
        executor_ref: String,
        detail: String,
    },
    #[error("binary blob '{hash}' not found in system CAS")]
    BlobNotFound { hash: String },
    #[error("arch check failed for '{executor_ref}': {detail}")]
    ArchCheckFailed {
        executor_ref: String,
        detail: String,
    },
    #[error("executor materialization failed for '{executor_ref}': {detail}")]
    MaterializationFailed {
        executor_ref: String,
        detail: String,
    },
    #[error(
        "executor '{executor_ref}' failed trust check (class={trust_class:?}, fp={fingerprint:?})"
    )]
    ExecutorUntrusted {
        executor_ref: String,
        trust_class: ryeos_engine::resolution::TrustClass,
        fingerprint: Option<String>,
    },
    #[error(
        "native executor resource limit reached for {resource}: requested {requested}, \
         available {available}, limit {limit}"
    )]
    ResourceLimit {
        resource: &'static str,
        requested: u64,
        available: u64,
        limit: u64,
    },
    #[error("{0}")]
    Internal(String),
}

#[derive(Debug, Clone)]
pub struct MaterializedExecutor {
    pub path: PathBuf,
    pub content_hash: String,
    pub bundle_manifest_hash: String,
    pub bundle_signer_fingerprint: String,
    /// Exact no-follow descriptor whose identity passed materialization
    /// verification. Native launch paths must carry this handle through the
    /// isolation boundary instead of reopening `path`.
    pub verified_command: ryeos_engine::isolation::IsolationDescriptorBoundCommand,
}

#[derive(Debug, Clone)]
pub enum SecretSource {
    Metadata,
    LaunchPreparation { origin: String },
}

impl SecretSource {
    pub fn kind_for_wire(&self) -> &'static str {
        match self {
            SecretSource::Metadata => "declared",
            SecretSource::LaunchPreparation { .. } => "launch_preparation",
        }
    }

    pub fn name_for_wire(&self) -> String {
        match self {
            SecretSource::Metadata => "item metadata".to_string(),
            SecretSource::LaunchPreparation { origin } => origin.clone(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct SecretRequirement {
    pub name: String,
    pub sources: Vec<SecretSource>,
}

#[derive(Debug, Clone)]
pub struct MissingSecret {
    pub name: String,
    pub sources: Vec<SecretSource>,
}

impl MissingSecret {
    pub fn primary_source(&self) -> &SecretSource {
        &self.sources[0]
    }
}

pub(crate) fn build_secret_requirements(
    metadata_required_secrets: &[String],
) -> Vec<SecretRequirement> {
    metadata_required_secrets
        .iter()
        .map(|name| SecretRequirement {
            name: name.clone(),
            sources: vec![SecretSource::Metadata],
        })
        .collect()
}

fn merge_prepared_secret_requirements(
    requirements: &mut Vec<SecretRequirement>,
    prepared: &[super::launch_preparation::PreparedSecret],
) -> Result<(), BuildAndLaunchError> {
    for secret in prepared {
        let origin_value = serde_json::to_value(&secret.origin)?;
        let source = SecretSource::LaunchPreparation {
            origin: lillux::canonical_json(&origin_value).map_err(|error| {
                BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "canonicalize prepared secret origin: {error}"
                ))
            })?,
        };
        if let Some(existing) = requirements
            .iter_mut()
            .find(|item| item.name == secret.name)
        {
            existing.sources.push(source);
        } else {
            requirements.push(SecretRequirement {
                name: secret.name.clone(),
                sources: vec![source],
            });
        }
    }
    Ok(())
}

pub(crate) fn missing_secrets_from_requirements(
    missing_names: &[String],
    requirements: &[SecretRequirement],
) -> Vec<MissingSecret> {
    missing_names
        .iter()
        .filter_map(|name| {
            requirements
                .iter()
                .find(|req| &req.name == name)
                .map(|req| MissingSecret {
                    name: req.name.clone(),
                    sources: req.sources.clone(),
                })
        })
        .collect()
}

pub(crate) fn required_secret_missing_payload(
    item_ref: &str,
    missing: &MissingSecret,
) -> serde_json::Value {
    let source = missing.primary_source();
    crate::structured_error::StructuredErrorPayload::required_secret_missing(
        format!(
            "missing required secret `{}` for `{}`",
            missing.name, item_ref
        ),
        missing.name.clone(),
        source.kind_for_wire(),
        source.name_for_wire(),
        crate::dispatch_error::required_secret_remediation(&missing.name),
    )
    .to_value()
}

/// Typed error returned by [`build_and_launch`]. Materialization,
/// cancellation, admission, and launch-preparation failures retain stable
/// variants; unexpected infrastructure failures use `Internal`.
#[derive(Debug, thiserror::Error)]
pub enum BuildAndLaunchError {
    #[error("materialization failed: {0}")]
    Materialization(#[from] MaterializationError),
    #[error("missing required secret(s) for `{item_ref}`")]
    MissingSecrets {
        item_ref: String,
        secrets: Vec<MissingSecret>,
    },
    /// A composed permission tried to self-grant manifest runtime authority
    /// (bundle events / vault). Mapped to `DispatchError::CapabilityRejected`.
    #[error("{reason}")]
    CapabilityRejected { reason: String },
    /// A launch declares a node requirement this node's signed capability
    /// report does not meet, or cannot be judged against. Mapped to
    /// `DispatchError::NodeRequirementRefused`, keeping its code and unmet
    /// entries as data.
    #[error("{}", .0.message)]
    NodeRequirementRefused(ryeos_app::node_requirement_admission::NodeRequirementRefused),
    #[error("{0}")]
    LaunchPreparation(#[source] Box<DispatchError>),
    #[error("launch `{thread_id}` was cancelled before {stage}: {detail}")]
    LaunchCancelled {
        thread_id: String,
        stage: &'static str,
        detail: String,
    },
    /// Preserve the managed runtime's existing terminal-error payload when
    /// hosted cleanup prevents its fallback finalization. Neither a failed
    /// root nor this diagnostic establishes external occurrence settlement.
    /// The arbitrary cleanup error is deliberately not retained here: it may
    /// contain private provider diagnostics. The fixed cleanup-unproved label
    /// and existing occurrence journal carry the public uncertainty evidence.
    #[error("runtime termination retains unresolved hosted cleanup")]
    RuntimeCleanupUnresolved {
        runtime_status: ryeos_runtime::envelope::RuntimeResultStatus,
        runtime_error: Option<Value>,
    },
    #[error("{0}")]
    Internal(#[from] anyhow::Error),
}

impl From<DispatchError> for BuildAndLaunchError {
    fn from(error: DispatchError) -> Self {
        Self::LaunchPreparation(Box::new(error))
    }
}

/// Classify a `spawn_runtime` failure. A successor that settled as a deadline
/// stop keeps its typed `deadline_elapsed` refusal (a launch-preparation
/// stage), even when settlement added context to the chain; every other
/// failure is internal.
fn spawn_error_into_launch_error(error: anyhow::Error) -> BuildAndLaunchError {
    let is_deadline_elapsed = error
        .downcast_ref::<DispatchError>()
        .is_some_and(|refusal| refusal.code() == "deadline_elapsed");
    if is_deadline_elapsed {
        match error.downcast::<DispatchError>() {
            Ok(refusal) => BuildAndLaunchError::from(refusal),
            Err(error) => error.into(),
        }
    } else {
        error.into()
    }
}

impl From<ryeos_engine::error::EngineError> for BuildAndLaunchError {
    fn from(error: ryeos_engine::error::EngineError) -> Self {
        // A signed kind validator rejecting the composed definition is an
        // authoring error in launched content, not an internal fault.
        if let ryeos_engine::error::EngineError::EffectiveValidationRejected {
            canonical_ref,
            code,
            message,
        } = &error
        {
            return Self::LaunchPreparation(Box::new(DispatchError::LaunchPreparationFailed {
                code: format!("effective_validation_rejected:{code}"),
                message: format!("effective validator rejected `{canonical_ref}`: {message}"),
                classification: "configuration".to_owned(),
                binding: None,
                details: Box::new(std::collections::BTreeMap::new()),
            }));
        }
        if let ryeos_engine::error::EngineError::ConfigUntrusted { path, reason } = &error {
            return Self::LaunchPreparation(Box::new(DispatchError::LaunchPreparationFailed {
                code: "config_untrusted".to_owned(),
                message: format!("config `{path}` is not trusted: {reason}"),
                classification: "configuration".to_owned(),
                binding: None,
                details: Box::new(std::collections::BTreeMap::new()),
            }));
        }
        Self::Internal(anyhow::anyhow!(error))
    }
}

impl BuildAndLaunchError {
    /// Preserve typed launch failure classification at the dispatch boundary.
    pub(crate) fn into_dispatch_error(self, executor_ref: &str) -> DispatchError {
        match self {
            Self::LaunchPreparation(error) => *error,
            Self::MissingSecrets { item_ref, secrets } => {
                let first = secrets.first().expect("missing secret error has a secret");
                let source = first.primary_source();
                DispatchError::RequiredSecretMissing {
                    item_ref,
                    env_var: first.name.clone(),
                    source_kind: source.kind_for_wire().to_owned(),
                    source_name: source.name_for_wire(),
                    remediation: crate::dispatch_error::required_secret_remediation(&first.name),
                }
            }
            Self::CapabilityRejected { reason } => DispatchError::CapabilityRejected { reason },
            Self::NodeRequirementRefused(refused) => DispatchError::NodeRequirementRefused(refused),
            Self::LaunchCancelled { stage, .. } => DispatchError::LaunchCancelled { stage },
            Self::Materialization(error) => DispatchError::RuntimeMaterializationFailed {
                executor_ref: executor_ref.to_owned(),
                detail: error.to_string(),
            },
            error @ Self::RuntimeCleanupUnresolved { .. } => {
                DispatchError::Internal(anyhow::Error::new(error))
            }
            Self::Internal(error) => DispatchError::Internal(error),
        }
    }

    pub fn diagnostic_message(&self) -> String {
        match self {
            Self::Internal(error) => format!("{error:#}"),
            _ => self.to_string(),
        }
    }

    /// Whether a launch failed only because the node's capability report
    /// could not be read just now. This is the one failure that leaves a
    /// claimed `created` row in place for its recovery owner: the admission
    /// that raises it bounds how long it may keep recurring for one row and
    /// turns a report that stays unreadable into a final refusal.
    pub fn node_report_unreadable(&self) -> bool {
        match self {
            Self::Internal(error) => error.chain().any(|cause| {
                cause
                    .downcast_ref::<ryeos_app::node_requirement_admission::NodeReportUnreadable>()
                    .is_some()
            }),
            Self::LaunchPreparation(_)
            | Self::Materialization(_)
            | Self::MissingSecrets { .. }
            | Self::CapabilityRejected { .. }
            | Self::NodeRequirementRefused(_)
            | Self::LaunchCancelled { .. }
            | Self::RuntimeCleanupUnresolved { .. } => false,
        }
    }

    /// Whether a launch failure is an infrastructure interruption that is safe
    /// to re-drive without changing the authored execution. Keep this deliberately
    /// narrow: capability, secret, materialization, and unknown failures are
    /// deterministic until proven otherwise.
    pub fn retryable_launch_interruption(&self) -> bool {
        match self {
            Self::Internal(error) => error.chain().any(|cause| {
                cause
                    .downcast_ref::<ryeos_app::node_requirement_admission::NodeReportUnreadable>()
                    .is_some()
                    || cause.downcast_ref::<std::io::Error>().is_some_and(|io| {
                        matches!(
                            io.kind(),
                            std::io::ErrorKind::Interrupted
                                | std::io::ErrorKind::WouldBlock
                                | std::io::ErrorKind::TimedOut
                        )
                    })
            }),
            Self::Materialization(_)
            | Self::MissingSecrets { .. }
            | Self::CapabilityRejected { .. }
            | Self::NodeRequirementRefused(_)
            | Self::LaunchCancelled { .. }
            | Self::RuntimeCleanupUnresolved { .. } => false,
            Self::LaunchPreparation(error) => error.retryable(),
        }
    }
}

/// Same root audience and terminal-size validation as ordinary managed
/// fallback. Runtime payloads are open, not sanitized: preserve only the exact
/// error fallback already intended to publish, never additional process I/O.
fn retained_launch_failure(error: &BuildAndLaunchError) -> Value {
    match error {
        BuildAndLaunchError::RuntimeCleanupUnresolved {
            runtime_status,
            runtime_error,
            ..
        } => json!({
            "code": "runtime_cleanup_unresolved",
            "retryable": false,
            "runtime_status": runtime_status,
            "runtime_error": runtime_error,
            "cleanup": { "code": "cleanup_unproved" },
        }),
        BuildAndLaunchError::NodeRequirementRefused(refused) => {
            let mut failure = json!({
                "code": refused.code.as_str(),
                "message": refused.message,
            });
            if let Some(details) = refused.details() {
                failure["details"] = details;
            }
            failure
        }
        other => json!({
            "code": "launch_failure",
            "message": format!("{other:#}"),
        }),
    }
}

/// The typed failure a refused launch leaves on its thread: the refusal's own
/// code, marked as the platform's, with the child's thread in the locator.
fn launch_refusal_failure(thread_id: &str, error: &crate::dispatch_error::DispatchError) -> Value {
    let public = error.public_error();
    let failure = ryeos_runtime::RuntimeFailure::platform(
        thread_id,
        public.code(),
        "launch_refused",
        &public.to_string(),
        public.retryable(),
    );
    serde_json::to_value(failure).expect("runtime failure serializes")
}

const MAX_RETAINED_LAUNCH_ERROR_BYTES: usize = 2048;

/// Project an unexpected launch failure into the closed durable diagnostic
/// contract. Arbitrary error text remains available to bounded local tracing;
/// only explicitly typed, reviewed stage labels may enter root testimony.
fn retained_launch_preparation_error(error: &BuildAndLaunchError) -> Value {
    let mut stages = Vec::new();
    if let BuildAndLaunchError::Internal(internal) = error
        && let Some(stage) =
            internal.downcast_ref::<super::persistent_session::SessionCapsuleVerificationStage>()
    {
        stages.push(stage.stable_label());
    }
    let mut current: Option<&(dyn std::error::Error + 'static)> = Some(error);
    while let Some(cause) = current {
        if let Some(stage) =
            cause.downcast_ref::<super::persistent_session::SessionCapsuleVerificationStage>()
        {
            let label = stage.stable_label();
            if !stages.contains(&label) {
                stages.push(label);
            }
        }
        current = cause.source();
    }
    let mut retained = json!({
        "code": "launch_preparation_failed",
        "retryable": error.retryable_launch_interruption(),
    });
    if !stages.is_empty() {
        retained["stages"] = json!(stages);
    }
    if lillux::canonical_json(&retained)
        .map(|encoded| encoded.len() > MAX_RETAINED_LAUNCH_ERROR_BYTES)
        .unwrap_or(true)
    {
        retained = json!({
            "code": "launch_preparation_failed",
            "retryable": error.retryable_launch_interruption(),
        });
    }
    debug_assert!(
        lillux::canonical_json(&retained)
            .is_ok_and(|encoded| encoded.len() <= MAX_RETAINED_LAUNCH_ERROR_BYTES)
    );
    retained
}

impl From<serde_json::Error> for BuildAndLaunchError {
    fn from(e: serde_json::Error) -> Self {
        Self::Internal(anyhow::anyhow!(e))
    }
}

impl From<std::io::Error> for BuildAndLaunchError {
    fn from(e: std::io::Error) -> Self {
        Self::Internal(anyhow::anyhow!(e))
    }
}

impl From<ryeos_engine::error::EngineError> for MaterializationError {
    fn from(error: ryeos_engine::error::EngineError) -> Self {
        Self::Internal(error.to_string())
    }
}

/// Host triple for native executor resolution.
///
/// Returns the rustc target triple this daemon was compiled for (e.g.
/// `x86_64-unknown-linux-gnu`), as captured at build time by `crates/bin/daemon/build.rs`
/// from Cargo's `TARGET` environment variable. This is identical to
/// `rustc -vV | grep ^host:` for a native build, which is the convention the
/// build-bundle pipeline uses when writing `bin/<triple>/<name>` into bundle
/// manifests (see `crates/tools/core-tools/tests/bundles/build_bundle_smoke.rs` and
/// `bundles/<name>/.ryeos/bin/<triple>/`).
///
/// Using the compile-time `TARGET` (as opposed to a hand-built
/// `ARCH-VENDOR-OS` string) guarantees the daemon's lookup key matches the
/// path the bundle was built for — including the ABI segment (`gnu`, `musl`,
/// `msvc`) that hand-coding would otherwise omit.
fn host_triple() -> String {
    env!("RYEOSD_HOST_TRIPLE").to_string()
}

const BUNDLE_MANIFEST_REF: &str = "refs/bundles/manifest";
const EXECUTOR_VERIFICATION_CACHE_MAX_ENTRIES: usize = 64;
const EXECUTOR_VERIFICATION_CACHE_MAX_IN_FLIGHT: usize = 64;
const EXECUTOR_VERIFICATION_CACHE_MAX_METADATA_BYTES: usize = 1024 * 1024;
const EXECUTOR_VERIFICATION_MAX_RESIDENT_BLOB_BYTES: u64 = 1024 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ManifestRefProbe {
    bundle_root: PathBuf,
    cas_ready: bool,
    signed_ref_digest: Option<String>,
}

/// Cheap lookup identity read before deciding whether the expensive signed CAS
/// chain may be reused. Every registered bundle root participates, including
/// roots that do not publish the requested executor, preserving the mandatory
/// all-roots ambiguity check.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ExecutorVerificationProbe {
    bundle_generation_fingerprint: String,
    node_trust_fingerprint: String,
    root_trust_class: ryeos_engine::resolution::TrustClass,
    host_triple: String,
    executor_ref: String,
    manifest_refs: Vec<ManifestRefProbe>,
}

/// Full verified-chain identity retained by the cache. The probe is the lookup
/// index; this key additionally binds every authenticated object/content edge
/// that selected the executable.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct VerifiedExecutorChainKey {
    probe: ExecutorVerificationProbe,
    bundle_root: PathBuf,
    signed_manifest_ref_digest: String,
    manifest_object_hash: String,
    item_source_object_hash: String,
    blob_hash: String,
    blob_len: u64,
    mode: u32,
    signer_fingerprint: String,
}

#[derive(Debug)]
struct VerifiedNativeExecutorChain {
    key: VerifiedExecutorChainKey,
}

/// Opaque proof of the exact signed native-executor chain selected across the
/// complete registered bundle-root generation.
///
/// Callers may bind a cache key to its digest, but cannot construct or alter
/// the underlying verified chain. Materialization can therefore happen only
/// on a cache miss without reducing an early hit to registry `binary_ref`
/// metadata.
#[derive(Clone)]
pub struct VerifiedExecutorChainAttestation {
    verified: Arc<VerifiedNativeExecutorChain>,
}

impl std::fmt::Debug for VerifiedExecutorChainAttestation {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("VerifiedExecutorChainAttestation")
            .field("executor_ref", &self.verified.key.probe.executor_ref)
            .field("host_triple", &self.verified.key.probe.host_triple)
            .field("blob_hash", &self.verified.key.blob_hash)
            .finish_non_exhaustive()
    }
}

impl VerifiedExecutorChainAttestation {
    pub fn identity_digest(&self) -> Result<String, MaterializationError> {
        let key = &self.verified.key;
        let selected_root_index = key
            .probe
            .manifest_refs
            .iter()
            .position(|candidate| candidate.bundle_root == key.bundle_root)
            .ok_or_else(|| {
                MaterializationError::Internal(
                    "verified executor root is absent from its ambiguity proof".to_string(),
                )
            })?;
        let value = serde_json::json!({
            "schema_version": 1,
            "bundle_generation_fingerprint": &key.probe.bundle_generation_fingerprint,
            "node_trust_fingerprint": &key.probe.node_trust_fingerprint,
            "root_trust_class": key.probe.root_trust_class,
            "host_triple": &key.probe.host_triple,
            "executor_ref": &key.probe.executor_ref,
            "eligible_roots": key.probe.manifest_refs.iter().enumerate().map(|(index, candidate)| {
                serde_json::json!({
                    "index": index,
                    "cas_ready": candidate.cas_ready,
                    "signed_ref_digest": &candidate.signed_ref_digest,
                })
            }).collect::<Vec<_>>(),
            "selected_root_index": selected_root_index,
            "signed_manifest_ref_digest": &key.signed_manifest_ref_digest,
            "manifest_object_hash": &key.manifest_object_hash,
            "item_source_object_hash": &key.item_source_object_hash,
            "blob_hash": &key.blob_hash,
            "blob_len": key.blob_len,
            "mode": key.mode,
            "signer_fingerprint": &key.signer_fingerprint,
        });
        let canonical = lillux::canonical_json(&value)
            .map_err(|error| MaterializationError::Internal(error.to_string()))?;
        Ok(lillux::sha256_hex(canonical.as_bytes()))
    }

    pub fn matches_materialized(&self, materialized: &MaterializedExecutor) -> bool {
        let key = &self.verified.key;
        let command_identity = materialized.verified_command.identity();
        let descriptor_identity = materialized.verified_command.file_identity();
        materialized.content_hash == key.blob_hash
            && materialized.bundle_manifest_hash == key.manifest_object_hash
            && materialized.bundle_signer_fingerprint == key.signer_fingerprint
            && command_identity.source_path == materialized.path
            && command_identity.content_hash == key.blob_hash
            && lillux::matches_regular_file_identity(
                descriptor_identity.size,
                descriptor_identity.mode,
                descriptor_identity.file_type,
                key.blob_len,
                key.mode,
            )
    }
}

struct ExecutorVerificationCacheEntry {
    verified: Arc<VerifiedNativeExecutorChain>,
    last_used: u64,
    metadata_bytes: usize,
}

#[derive(Default)]
struct ExecutorVerificationCacheState {
    by_probe: HashMap<ExecutorVerificationProbe, VerifiedExecutorChainKey>,
    entries: HashMap<VerifiedExecutorChainKey, ExecutorVerificationCacheEntry>,
    in_flight: HashMap<ExecutorVerificationProbe, Arc<PendingExecutorVerification>>,
    tick: u64,
    metadata_bytes: usize,
}

struct ExecutorVerificationCache {
    state: Mutex<ExecutorVerificationCacheState>,
    blob_budget: Arc<ExecutorVerificationBlobBudget>,
}

static EXECUTOR_VERIFICATION_CACHE: OnceLock<ExecutorVerificationCache> = OnceLock::new();

fn executor_verification_cache() -> &'static ExecutorVerificationCache {
    EXECUTOR_VERIFICATION_CACHE.get_or_init(|| ExecutorVerificationCache {
        state: Mutex::new(ExecutorVerificationCacheState::default()),
        blob_budget: Arc::new(ExecutorVerificationBlobBudget::default()),
    })
}

fn verified_chain_metadata_bytes(key: &VerifiedExecutorChainKey) -> usize {
    let mut total = key.probe.bundle_generation_fingerprint.len()
        + key.probe.node_trust_fingerprint.len()
        + key.probe.host_triple.len()
        + key.probe.executor_ref.len()
        + key.bundle_root.as_os_str().as_encoded_bytes().len()
        + key.signed_manifest_ref_digest.len()
        + key.manifest_object_hash.len()
        + key.item_source_object_hash.len()
        + key.blob_hash.len()
        + key.signer_fingerprint.len()
        + std::mem::size_of::<VerifiedExecutorChainKey>();
    for manifest_ref in &key.probe.manifest_refs {
        total += manifest_ref
            .bundle_root
            .as_os_str()
            .as_encoded_bytes()
            .len()
            + manifest_ref
                .signed_ref_digest
                .as_ref()
                .map_or(0, String::len)
            + std::mem::size_of::<ManifestRefProbe>();
    }
    total
}

fn remove_cached_probe(
    state: &mut ExecutorVerificationCacheState,
    probe: &ExecutorVerificationProbe,
) {
    if let Some(key) = state.by_probe.remove(probe)
        && let Some(entry) = state.entries.remove(&key)
    {
        state.metadata_bytes = state.metadata_bytes.saturating_sub(entry.metadata_bytes);
    }
}

fn retire_other_executor_generations(
    state: &mut ExecutorVerificationCacheState,
    current_generation: &str,
) {
    let stale = state
        .entries
        .keys()
        .filter(|key| key.probe.bundle_generation_fingerprint.as_str() != current_generation)
        .cloned()
        .collect::<Vec<_>>();
    for key in stale {
        if let Some(entry) = state.entries.remove(&key) {
            state.metadata_bytes = state.metadata_bytes.saturating_sub(entry.metadata_bytes);
        }
        state.by_probe.retain(|_, indexed| indexed != &key);
    }
}

enum ExecutorVerificationCacheLookup {
    Hit(Arc<VerifiedNativeExecutorChain>),
    Wait(Arc<PendingExecutorVerification>),
    Owner(ExecutorVerificationFlight),
    Saturated,
}

struct ExecutorVerificationBlob {
    bytes: Vec<u8>,
    reserved_bytes: u64,
    budget: Arc<ExecutorVerificationBlobBudget>,
}

impl ExecutorVerificationBlob {
    fn as_slice(&self) -> &[u8] {
        &self.bytes
    }
}

impl Drop for ExecutorVerificationBlob {
    fn drop(&mut self) {
        self.budget.release(self.reserved_bytes);
    }
}

type ExecutorVerificationResult = Result<
    (
        Arc<VerifiedNativeExecutorChain>,
        Arc<ExecutorVerificationBlob>,
    ),
    Arc<MaterializationError>,
>;

struct PendingExecutorVerification {
    result: Mutex<Option<ExecutorVerificationResult>>,
    ready: Condvar,
}

impl Default for PendingExecutorVerification {
    fn default() -> Self {
        Self {
            result: Mutex::new(None),
            ready: Condvar::new(),
        }
    }
}

struct ExecutorVerificationFlight {
    probe: ExecutorVerificationProbe,
    pending: Arc<PendingExecutorVerification>,
    blob_budget: Arc<ExecutorVerificationBlobBudget>,
    reserved_blob_bytes: Option<u64>,
    complete: bool,
}

fn checked_executor_blob_reservation(current: u64, requested: u64) -> Option<u64> {
    current
        .checked_add(requested)
        .filter(|total| *total <= EXECUTOR_VERIFICATION_MAX_RESIDENT_BLOB_BYTES)
}

#[derive(Default)]
struct ExecutorVerificationBlobBudget {
    resident_bytes: Mutex<u64>,
}

impl ExecutorVerificationBlobBudget {
    fn reserve(&self, bytes: u64) -> Result<(), MaterializationError> {
        let mut resident_bytes = self
            .resident_bytes
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let available =
            EXECUTOR_VERIFICATION_MAX_RESIDENT_BLOB_BYTES.saturating_sub(*resident_bytes);
        let Some(reserved_total) = checked_executor_blob_reservation(*resident_bytes, bytes) else {
            return Err(MaterializationError::ResourceLimit {
                resource: "verification_blob_resident_bytes",
                requested: bytes,
                available,
                limit: EXECUTOR_VERIFICATION_MAX_RESIDENT_BLOB_BYTES,
            });
        };
        *resident_bytes = reserved_total;
        Ok(())
    }

    fn release(&self, bytes: u64) {
        let mut resident_bytes = self
            .resident_bytes
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *resident_bytes = resident_bytes.saturating_sub(bytes);
    }

    #[cfg(test)]
    fn resident_bytes(&self) -> u64 {
        *self
            .resident_bytes
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

impl ExecutorVerificationFlight {
    fn reserve_blob_bytes(&mut self, bytes: u64) -> Result<(), MaterializationError> {
        if self.reserved_blob_bytes.is_some() {
            return Err(MaterializationError::Internal(
                "executor verification attempted a second blob reservation".to_owned(),
            ));
        }
        self.blob_budget.reserve(bytes)?;
        self.reserved_blob_bytes = Some(bytes);
        Ok(())
    }

    fn release_blob_reservation(&mut self) {
        self.blob_budget
            .release(self.reserved_blob_bytes.take().unwrap_or(0));
    }

    fn take_blob(&mut self, bytes: Vec<u8>) -> Arc<ExecutorVerificationBlob> {
        let reserved_bytes = self
            .reserved_blob_bytes
            .take()
            .expect("executor blob publication requires a reservation");
        debug_assert_eq!(
            u64::try_from(bytes.len())
                .ok()
                .and_then(|bytes| bytes.checked_add(1)),
            Some(reserved_bytes)
        );
        Arc::new(ExecutorVerificationBlob {
            bytes,
            reserved_bytes,
            budget: Arc::clone(&self.blob_budget),
        })
    }

    fn publish(
        mut self,
        verified: VerifiedNativeExecutorChain,
        blob_bytes: Vec<u8>,
    ) -> Result<
        (
            Arc<VerifiedNativeExecutorChain>,
            Arc<ExecutorVerificationBlob>,
        ),
        Arc<MaterializationError>,
    > {
        let expected_reservation = u64::try_from(blob_bytes.len())
            .ok()
            .and_then(|bytes| bytes.checked_add(1));
        if self.reserved_blob_bytes != expected_reservation {
            return Err(self.fail(MaterializationError::Internal(
                "executor verification blob contradicts its bounded reservation".to_owned(),
            )));
        }
        let cache = executor_verification_cache();
        let mut state = cache
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        remove_cached_probe(&mut state, &self.probe);
        retire_other_executor_generations(&mut state, &self.probe.bundle_generation_fingerprint);
        state.tick = state.tick.wrapping_add(1);
        let last_used = state.tick;
        let key = verified.key.clone();
        let metadata_bytes = verified_chain_metadata_bytes(&key);
        if metadata_bytes > EXECUTOR_VERIFICATION_CACHE_MAX_METADATA_BYTES {
            let verified = Arc::new(verified);
            let blob_bytes = self.take_blob(blob_bytes);
            self.set_outcome(Ok((verified.clone(), blob_bytes.clone())));
            state.in_flight.remove(&self.probe);
            drop(state);
            self.pending.ready.notify_all();
            self.complete = true;
            return Ok((verified, blob_bytes));
        }
        while !state.entries.is_empty()
            && (state.entries.len() >= EXECUTOR_VERIFICATION_CACHE_MAX_ENTRIES
                || state.metadata_bytes.saturating_add(metadata_bytes)
                    > EXECUTOR_VERIFICATION_CACHE_MAX_METADATA_BYTES)
        {
            let Some(oldest) = state
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(key, _)| key.clone())
            else {
                break;
            };
            if let Some(entry) = state.entries.remove(&oldest) {
                state.metadata_bytes = state.metadata_bytes.saturating_sub(entry.metadata_bytes);
            }
            state.by_probe.retain(|_, indexed| indexed != &oldest);
        }
        let verified = Arc::new(verified);
        state.metadata_bytes = state.metadata_bytes.saturating_add(metadata_bytes);
        state.entries.insert(
            key.clone(),
            ExecutorVerificationCacheEntry {
                verified: verified.clone(),
                last_used,
                metadata_bytes,
            },
        );
        state.by_probe.insert(self.probe.clone(), key);
        let blob_bytes = self.take_blob(blob_bytes);
        self.set_outcome(Ok((verified.clone(), blob_bytes.clone())));
        state.in_flight.remove(&self.probe);
        drop(state);
        self.pending.ready.notify_all();
        self.complete = true;
        Ok((verified, blob_bytes))
    }

    fn fail(mut self, error: MaterializationError) -> Arc<MaterializationError> {
        let error = Arc::new(error);
        let cache = executor_verification_cache();
        let mut state = cache
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.release_blob_reservation();
        self.set_outcome(Err(error.clone()));
        if state
            .in_flight
            .get(&self.probe)
            .is_some_and(|pending| Arc::ptr_eq(pending, &self.pending))
        {
            state.in_flight.remove(&self.probe);
        }
        drop(state);
        self.pending.ready.notify_all();
        self.complete = true;
        error
    }

    fn set_outcome(&self, outcome: ExecutorVerificationResult) {
        *self
            .pending
            .result
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(outcome);
    }
}

impl Drop for ExecutorVerificationFlight {
    fn drop(&mut self) {
        if self.complete {
            return;
        }
        let cache = executor_verification_cache();
        let mut state = cache
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        self.release_blob_reservation();
        self.set_outcome(Err(Arc::new(MaterializationError::Internal(
            "executor verification fill ended without publishing its result".to_owned(),
        ))));
        if state
            .in_flight
            .get(&self.probe)
            .is_some_and(|pending| Arc::ptr_eq(pending, &self.pending))
        {
            state.in_flight.remove(&self.probe);
        }
        drop(state);
        self.pending.ready.notify_all();
    }
}

impl PendingExecutorVerification {
    fn wait(&self) -> ExecutorVerificationResult {
        let mut result = self
            .result
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        while result.is_none() {
            result = self
                .ready
                .wait(result)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
        result
            .as_ref()
            .expect("completed executor verification has an outcome")
            .clone()
    }
}

fn lookup_or_claim_executor_verification(
    probe: &ExecutorVerificationProbe,
    force_reverify: bool,
) -> ExecutorVerificationCacheLookup {
    let cache = executor_verification_cache();
    let mut state = cache
        .state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    retire_other_executor_generations(&mut state, &probe.bundle_generation_fingerprint);
    if force_reverify {
        // A repair needs authenticated blob bytes, which reusable metadata
        // entries deliberately do not retain.
        remove_cached_probe(&mut state, probe);
    } else if let Some(key) = state.by_probe.get(probe).cloned() {
        state.tick = state.tick.wrapping_add(1);
        let last_used = state.tick;
        if let Some(entry) = state.entries.get_mut(&key) {
            entry.last_used = last_used;
            return ExecutorVerificationCacheLookup::Hit(entry.verified.clone());
        }
        state.by_probe.remove(probe);
    }
    if let Some(pending) = state.in_flight.get(probe) {
        return ExecutorVerificationCacheLookup::Wait(pending.clone());
    }
    if state.in_flight.len() >= EXECUTOR_VERIFICATION_CACHE_MAX_IN_FLIGHT {
        return ExecutorVerificationCacheLookup::Saturated;
    }
    let pending = Arc::new(PendingExecutorVerification::default());
    state.in_flight.insert(probe.clone(), pending.clone());
    ExecutorVerificationCacheLookup::Owner(ExecutorVerificationFlight {
        probe: probe.clone(),
        pending,
        blob_budget: Arc::clone(&cache.blob_budget),
        reserved_blob_bytes: None,
        complete: false,
    })
}

fn read_canonical_cas_object_bounded(
    cas: &lillux::CasStore,
    hash: &str,
    max_bytes: u64,
    label: &str,
) -> Result<Option<Value>, MaterializationError> {
    let Some((file, size)) = cas.open_object(hash).map_err(|error| {
        MaterializationError::ManifestError(format!("failed to open {label} {hash}: {error}"))
    })?
    else {
        return Ok(None);
    };
    if size > max_bytes {
        return Err(MaterializationError::ManifestError(format!(
            "{label} {hash} exceeds {max_bytes} bytes"
        )));
    }
    let bytes =
        lillux::read_open_regular_file_exact_bounded(file, size, max_bytes).map_err(|error| {
            MaterializationError::ManifestError(format!("failed to read {label} {hash}: {error}"))
        })?;
    if u64::try_from(bytes.len()).ok() != Some(size) || lillux::sha256_hex(&bytes) != hash {
        return Err(MaterializationError::ManifestError(format!(
            "{label} {hash} failed content-address verification"
        )));
    }
    let value: Value = serde_json::from_slice(&bytes).map_err(|error| {
        MaterializationError::ManifestError(format!("failed to decode {label} {hash}: {error}"))
    })?;
    let canonical = lillux::canonical_json(&value).map_err(|error| {
        MaterializationError::ManifestError(format!(
            "failed to canonicalize {label} {hash}: {error}"
        ))
    })?;
    if canonical.as_bytes() != bytes {
        return Err(MaterializationError::ManifestError(format!(
            "{label} {hash} violates the canonical JSON contract"
        )));
    }
    Ok(Some(value))
}

fn read_cas_blob_bounded(
    cas: &lillux::CasStore,
    hash: &str,
    max_bytes: u64,
    executor_ref: &str,
    reservation: &mut ExecutorVerificationFlight,
) -> Result<Option<Vec<u8>>, MaterializationError> {
    let Some((file, size)) =
        cas.open_blob(hash)
            .map_err(|error| MaterializationError::BlobNotFound {
                hash: format!("{hash} (open error: {error})"),
            })?
    else {
        return Ok(None);
    };
    if size > max_bytes {
        return Err(MaterializationError::MaterializationFailed {
            executor_ref: executor_ref.to_owned(),
            detail: format!("native executor blob {hash} exceeds {max_bytes} bytes"),
        });
    }
    let allocation_bytes =
        size.checked_add(1)
            .ok_or_else(|| MaterializationError::MaterializationFailed {
                executor_ref: executor_ref.to_owned(),
                detail: "native executor blob allocation size overflow".to_owned(),
            })?;
    reservation.reserve_blob_bytes(allocation_bytes)?;
    let bytes =
        lillux::read_open_regular_file_exact_bounded(file, size, max_bytes).map_err(|error| {
            MaterializationError::MaterializationFailed {
                executor_ref: executor_ref.to_owned(),
                detail: format!("failed to read native executor blob {hash}: {error}"),
            }
        })?;
    if u64::try_from(bytes.len()).ok() != Some(size) || lillux::sha256_hex(&bytes) != hash {
        return Err(MaterializationError::MaterializationFailed {
            executor_ref: executor_ref.to_owned(),
            detail: format!("native executor blob {hash} failed content-address verification"),
        });
    }
    Ok(Some(bytes))
}

fn manifest_ref_probe(
    bundle_roots: &[PathBuf],
    bundle_generation_fingerprint: &str,
    node_trust_fingerprint: &str,
    executor_ref: &str,
    triple: &str,
    root_trust_class: ryeos_engine::resolution::TrustClass,
) -> Result<ExecutorVerificationProbe, MaterializationError> {
    let mut manifest_refs = Vec::with_capacity(bundle_roots.len());
    for bundle_root in bundle_roots {
        let ai_dir = bundle_root.join(ryeos_engine::AI_DIR);
        let objects = ai_dir.join("objects");
        let cas_ready = objects.join("blobs").is_dir() && objects.join("objects").is_dir();
        let ref_path = ai_dir.join(BUNDLE_MANIFEST_REF);
        let signed_ref_digest = lillux::read_optional_regular_file_bounded_no_follow(
            &ref_path,
            MAX_SIGNED_EXECUTOR_MANIFEST_REF_BYTES,
        )
        .map_err(|error| {
            MaterializationError::ManifestError(format!(
                "failed to read signed bundle executor manifest ref {}: {error}",
                ref_path.display()
            ))
        })?
        .map(|bytes| lillux::sha256_hex(&bytes));
        manifest_refs.push(ManifestRefProbe {
            bundle_root: bundle_root.clone(),
            cas_ready,
            signed_ref_digest,
        });
    }
    Ok(ExecutorVerificationProbe {
        bundle_generation_fingerprint: bundle_generation_fingerprint.to_owned(),
        node_trust_fingerprint: node_trust_fingerprint.to_owned(),
        root_trust_class,
        host_triple: triple.to_owned(),
        executor_ref: executor_ref.to_owned(),
        manifest_refs,
    })
}

fn verify_native_executor_chain(
    probe: &ExecutorVerificationProbe,
    bare: &str,
    trust_store: &ryeos_engine::trust::TrustStore,
    launch_timings: Option<&ryeos_app::launch_stage_timings::LaunchStageTimings>,
    reservation: &mut ExecutorVerificationFlight,
) -> Result<(VerifiedNativeExecutorChain, Vec<u8>), MaterializationError> {
    let manifest_verification_timer = launch_timings.map(|timings| {
        timings.nested(
            "background_dispatch",
            "executor_manifest_chain_verification",
        )
    });
    let mut tried_roots: Vec<PathBuf> = Vec::new();
    let mut last_resolution_error: Option<String> = None;
    let mut resolved_with: Option<(
        PathBuf,
        String,
        lillux::cas::CasStore,
        ryeos_engine::executor_resolution::ResolvedExecutor,
        ryeos_engine::executor_resolution::VerifiedExecutorManifestRef,
    )> = None;

    for manifest_probe in &probe.manifest_refs {
        if !manifest_probe.cas_ready {
            continue;
        }
        let Some(expected_ref_digest) = manifest_probe.signed_ref_digest.as_ref() else {
            continue;
        };
        let system_root = &manifest_probe.bundle_root;
        let ai_dir = system_root.join(ryeos_engine::AI_DIR);
        let objects_dir = ai_dir.join("objects");
        let ref_path = ai_dir.join(BUNDLE_MANIFEST_REF);
        let signed_ref_bytes = lillux::read_optional_regular_file_bounded_no_follow(
            &ref_path,
            MAX_SIGNED_EXECUTOR_MANIFEST_REF_BYTES,
        )
        .map_err(|error| {
            MaterializationError::ManifestError(format!(
                "failed to re-read signed bundle executor manifest ref {}: {error}",
                ref_path.display()
            ))
        })?
        .ok_or_else(|| {
            MaterializationError::ManifestError(format!(
                "signed bundle executor manifest ref {} disappeared",
                ref_path.display()
            ))
        })?;
        let live_ref_digest = lillux::sha256_hex(&signed_ref_bytes);
        if &live_ref_digest != expected_ref_digest {
            return Err(MaterializationError::ManifestError(format!(
                "signed bundle executor manifest ref {} changed during generation-checked verification",
                ref_path.display()
            )));
        }
        let signed_ref = std::str::from_utf8(&signed_ref_bytes).map_err(|error| {
            MaterializationError::ManifestError(format!(
                "signed bundle executor manifest ref {} is not UTF-8: {error}",
                ref_path.display()
            ))
        })?;
        tried_roots.push(system_root.clone());

        let verified_ref =
            match ryeos_engine::executor_resolution::verify_signed_executor_manifest_ref(
                signed_ref,
                |fingerprint| {
                    trust_store
                        .get(fingerprint)
                        .map(|signer| signer.verifying_key.clone())
                },
                probe.root_trust_class,
            ) {
                Ok(verified) => verified,
                Err(
                    ryeos_engine::executor_resolution::ExecutorResolutionError::ManifestSignerUntrusted {
                        fingerprint,
                    },
                ) => {
                    return Err(MaterializationError::ExecutorUntrusted {
                        executor_ref: bare.to_string(),
                        trust_class: ryeos_engine::resolution::TrustClass::UntrustedProject,
                        fingerprint: Some(fingerprint),
                    })
                }
                Err(error) => {
                    return Err(MaterializationError::ManifestError(format!(
                        "{}: {error}",
                        ref_path.display()
                    )))
                }
            };
        let manifest_hash = verified_ref.manifest_hash.clone();
        if !matches!(
            verified_ref.trust_class,
            ryeos_engine::resolution::TrustClass::TrustedBundle
                | ryeos_engine::resolution::TrustClass::TrustedProject
        ) {
            return Err(MaterializationError::ExecutorUntrusted {
                executor_ref: bare.to_string(),
                trust_class: verified_ref.trust_class,
                fingerprint: Some(verified_ref.signer_fingerprint.clone()),
            });
        }

        let cas = lillux::cas::CasStore::new(objects_dir);
        let manifest_value = read_canonical_cas_object_bounded(
            &cas,
            &manifest_hash,
            MAX_EXECUTOR_MANIFEST_OBJECT_BYTES,
            "bundle manifest object",
        )?
        .ok_or_else(|| {
            MaterializationError::ManifestError(format!(
                "bundle manifest object {manifest_hash} not found in system CAS"
            ))
        })?;
        let manifest_item_source_hashes =
            ryeos_engine::executor_resolution::verify_executor_manifest_object(
                &manifest_value,
                &manifest_hash,
            )
            .map_err(|error| {
                MaterializationError::ManifestError(format!(
                    "bundle executor manifest {manifest_hash} failed verification: {error}"
                ))
            })?;

        tracing::debug!(
            executor_ref = %probe.executor_ref,
            host_triple = %probe.host_triple,
            bundle_root = %system_root.display(),
            manifest_entries = manifest_item_source_hashes.len(),
            "scanning bundle manifest for native executor"
        );

        match ryeos_engine::executor_resolution::resolve_native_executor(
            &manifest_item_source_hashes,
            &probe.executor_ref,
            &probe.host_triple,
            |hash| {
                read_canonical_cas_object_bounded(
                    &cas,
                    hash,
                    MAX_EXECUTOR_ITEM_SOURCE_OBJECT_BYTES,
                    "executor item-source object",
                )
                .map_err(|error| error.to_string())
            },
        ) {
            Ok(resolved) => {
                if resolved.mode & 0o022 != 0 {
                    return Err(MaterializationError::ResolutionFailed {
                        executor_ref: bare.to_string(),
                        detail: format!(
                            "signed executor mode {:#o} is group/other writable",
                            resolved.mode
                        ),
                    });
                }
                if let Some((first_root, _, _, first_resolved, _)) = &resolved_with {
                    if first_resolved.item_source_hash != resolved.item_source_hash {
                        return Err(MaterializationError::ResolutionFailed {
                            executor_ref: bare.to_string(),
                            detail: format!(
                                "native executor identity `bin/{}/{bare}` is published by both {} and {} with differing signed item sources; bundle root order cannot select an executor",
                                probe.host_triple,
                                first_root.display(),
                                system_root.display(),
                            ),
                        });
                    }
                    // A byte-identical signed copy leaves nothing to select;
                    // the first root stays the source.
                    continue;
                }
                resolved_with = Some((
                    system_root.clone(),
                    live_ref_digest,
                    cas,
                    resolved,
                    verified_ref,
                ));
            }
            Err(
                error @ ryeos_engine::executor_resolution::ExecutorResolutionError::NotInManifest {
                    ..
                },
            ) => {
                last_resolution_error = Some(error.to_string());
            }
            Err(error) => {
                return Err(MaterializationError::ResolutionFailed {
                    executor_ref: bare.to_string(),
                    detail: error.to_string(),
                });
            }
        }
    }

    if tried_roots.is_empty() {
        return Err(MaterializationError::ExecutorUnavailable {
            executor_ref: bare.to_string(),
            detail: format!(
                "no system bundle manifest found ({BUNDLE_MANIFEST_REF}). \
                 The bundle pipeline must ship binaries for host triple '{}'.",
                probe.host_triple
            ),
        });
    }

    let (bundle_root, signed_ref_digest, cas, resolved, verified_ref) =
        resolved_with.ok_or_else(|| MaterializationError::ResolutionFailed {
            executor_ref: bare.to_string(),
            detail: last_resolution_error.unwrap_or_else(|| {
                format!(
                    "no manifest among {} system bundle root(s) lists '{}' for triple '{}'",
                    tried_roots.len(),
                    probe.executor_ref,
                    probe.host_triple
                )
            }),
        })?;
    drop(manifest_verification_timer);

    let blob_fetch_timer = launch_timings.map(|timings| {
        timings.nested(
            "background_dispatch",
            "executor_blob_fetch_hash_and_arch_check",
        )
    });
    let blob_bytes = read_cas_blob_bounded(
        &cas,
        &resolved.blob_hash,
        MAX_NATIVE_EXECUTOR_BYTES,
        bare,
        reservation,
    )?
    .ok_or_else(|| MaterializationError::BlobNotFound {
        hash: resolved.blob_hash.clone(),
    })?;
    arch_check::check_arch(&blob_bytes, std::env::consts::ARCH).map_err(|error| {
        MaterializationError::ArchCheckFailed {
            executor_ref: bare.to_string(),
            detail: error.to_string(),
        }
    })?;
    drop(blob_fetch_timer);

    tracing::info!(
        executor_ref = %probe.executor_ref,
        host_triple = %probe.host_triple,
        manifest_hash = %verified_ref.manifest_hash,
        item_source_hash = %resolved.item_source_hash,
        blob_hash = %resolved.blob_hash,
        signer_fp = %verified_ref.signer_fingerprint,
        trust_class = ?verified_ref.trust_class,
        "native executor CAS chain cryptographically verified"
    );

    let blob_len = u64::try_from(blob_bytes.len()).map_err(|_| {
        MaterializationError::MaterializationFailed {
            executor_ref: bare.to_string(),
            detail: "native executor blob length does not fit u64".to_string(),
        }
    })?;
    Ok((
        VerifiedNativeExecutorChain {
            key: VerifiedExecutorChainKey {
                probe: probe.clone(),
                bundle_root,
                signed_manifest_ref_digest: signed_ref_digest,
                manifest_object_hash: verified_ref.manifest_hash,
                item_source_object_hash: resolved.item_source_hash,
                blob_hash: resolved.blob_hash,
                blob_len,
                mode: resolved.mode,
                signer_fingerprint: verified_ref.signer_fingerprint,
            },
        },
        blob_bytes,
    ))
}

fn cached_or_verified_executor_chain(
    probe: &ExecutorVerificationProbe,
    bare: &str,
    trust_store: &ryeos_engine::trust::TrustStore,
    force_reverify: bool,
    launch_timings: Option<&ryeos_app::launch_stage_timings::LaunchStageTimings>,
) -> Result<
    (
        Arc<VerifiedNativeExecutorChain>,
        Option<Arc<ExecutorVerificationBlob>>,
    ),
    MaterializationError,
> {
    match lookup_or_claim_executor_verification(probe, force_reverify) {
        ExecutorVerificationCacheLookup::Hit(verified) => {
            emit_executor_verification_cache_metric(
                ExecutorVerificationCacheOutcome::Hit,
                ExecutorVerificationCacheReason::Ready,
            );
            tracing::debug!(
                executor_ref = %probe.executor_ref,
                bundle_generation = %probe.bundle_generation_fingerprint,
                "native executor verified-chain cache hit"
            );
            Ok((verified, None))
        }
        ExecutorVerificationCacheLookup::Owner(mut flight) => {
            emit_executor_verification_cache_metric(
                ExecutorVerificationCacheOutcome::Miss,
                ExecutorVerificationCacheReason::Cold,
            );
            let (verified, blob_bytes) = match verify_native_executor_chain(
                probe,
                bare,
                trust_store,
                launch_timings,
                &mut flight,
            ) {
                Ok(verified) => verified,
                Err(error) => return Err(MaterializationError::Shared(flight.fail(error))),
            };
            let (verified, blob_bytes) = flight
                .publish(verified, blob_bytes)
                .map_err(MaterializationError::Shared)?;
            Ok((verified, Some(blob_bytes)))
        }
        ExecutorVerificationCacheLookup::Wait(pending) => {
            emit_executor_verification_cache_metric(
                ExecutorVerificationCacheOutcome::Hit,
                ExecutorVerificationCacheReason::SingleFlight,
            );
            match pending.wait() {
                Ok((verified, blob_bytes)) => Ok((verified, Some(blob_bytes))),
                Err(error) => Err(MaterializationError::Shared(error)),
            }
        }
        ExecutorVerificationCacheLookup::Saturated => {
            emit_executor_verification_cache_metric(
                ExecutorVerificationCacheOutcome::Refusal,
                ExecutorVerificationCacheReason::PendingCapacity,
            );
            Err(MaterializationError::ResourceLimit {
                resource: "verification_in_flight",
                requested: u64::try_from(EXECUTOR_VERIFICATION_CACHE_MAX_IN_FLIGHT)
                    .unwrap_or(u64::MAX)
                    .saturating_add(1),
                available: 0,
                limit: u64::try_from(EXECUTOR_VERIFICATION_CACHE_MAX_IN_FLIGHT).unwrap_or(u64::MAX),
            })
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum ExecutorVerificationCacheOutcome {
    Hit,
    Miss,
    Refusal,
}

impl ExecutorVerificationCacheOutcome {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Hit => "hit",
            Self::Miss => "miss",
            Self::Refusal => "refusal",
        }
    }
}

#[derive(Debug, Clone, Copy)]
enum ExecutorVerificationCacheReason {
    Ready,
    SingleFlight,
    Cold,
    PendingCapacity,
}

impl ExecutorVerificationCacheReason {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::SingleFlight => "single_flight",
            Self::Cold => "cold",
            Self::PendingCapacity => "pending_capacity",
        }
    }
}

fn emit_executor_verification_cache_metric(
    outcome: ExecutorVerificationCacheOutcome,
    reason: ExecutorVerificationCacheReason,
) {
    ryeos_tracing::record_cache_metric(ryeos_tracing::CacheMetricSample {
        metric: "native_executor_verification_cache",
        namespace: None,
        outcome: outcome.as_str(),
        reason: Some(reason.as_str()),
        source_bytes: 0,
        entry_bytes: 0,
        wait_microseconds: 0,
    });
    tracing::debug!(
        target: "ryeos.metrics",
        metric = "native_executor_verification_cache",
        outcome = outcome.as_str(),
        reason = reason.as_str(),
        "native executor verification cache metric"
    );
}

/// Cache namespace identity for a native executor binary.
///
/// The executor name is part of the key even when two executors have identical
/// bytes. Otherwise materializing the second name would treat the first name's
/// `<blob_hash>` directory as corrupt and quarantine the recovery artifact.
fn executor_cache_entry_key(blob_hash: &str, bare: &str) -> String {
    lillux::cas::sha256_hex(
        format!("ryeos-native-executor-cache-v2\0{blob_hash}\0{bare}").as_bytes(),
    )
}

/// Content-addressed cache target for a native executor binary.
///
/// Returns `<cache_root>/cache/executors/<tuple_hash>/<bare>`, where the tuple
/// commits to both the verified blob hash and executor name.
fn executor_cache_target(cache_root: &Path, blob_hash: &str, bare: &str) -> PathBuf {
    cache_root
        .join("cache")
        .join("executors")
        .join(executor_cache_entry_key(blob_hash, bare))
        .join(bare)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ExecutorFileIdentity {
    device: u64,
    inode: u64,
    size: u64,
    modified_seconds: i64,
    modified_nanoseconds: i64,
    changed_seconds: i64,
    changed_nanoseconds: i64,
    mode: u32,
    file_type: u32,
}

struct ExecutorCacheLayout {
    state_root: lillux::secure_fs::PinnedDirectory,
    cache: lillux::secure_fs::PinnedDirectory,
    executors: lillux::secure_fs::PinnedDirectory,
}

struct VerifiedOpenedExecutor {
    handle: lillux::InheritedDescriptorAuthority,
    identity: ExecutorFileIdentity,
}

fn validate_secure_cache_directory(
    directory: &lillux::secure_fs::PinnedDirectory,
    executor_ref: &str,
) -> Result<(), MaterializationError> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = directory;
        return Err(MaterializationError::MaterializationFailed {
            executor_ref: executor_ref.to_string(),
            detail: "descriptor-pinned native executor cache validation requires Linux".to_string(),
        });
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt as _;

        let metadata = std::fs::metadata(directory.descriptor_path().map_err(|error| {
            MaterializationError::MaterializationFailed {
                executor_ref: executor_ref.to_string(),
                detail: format!(
                    "failed to address pinned executor cache directory {}: {error}",
                    directory.path().display()
                ),
            }
        })?)
        .map_err(|error| MaterializationError::MaterializationFailed {
            executor_ref: executor_ref.to_string(),
            detail: format!(
                "failed to inspect pinned executor cache directory {}: {error}",
                directory.path().display()
            ),
        })?;
        let daemon_uid = lillux::process_probe::effective_user_id();
        let mode = metadata.mode() & 0o7777;
        if metadata.uid() != daemon_uid || mode & 0o022 != 0 {
            return Err(MaterializationError::MaterializationFailed {
                executor_ref: executor_ref.to_string(),
                detail: format!(
                    "executor cache directory {} must be owned by daemon uid {} and not group/other writable (uid={}, mode={mode:#o})",
                    directory.path().display(),
                    daemon_uid,
                    metadata.uid(),
                ),
            });
        }
        Ok(())
    }
}

#[cfg(unix)]
fn executor_file_identity(metadata: &lillux::OpenFileIdentity) -> ExecutorFileIdentity {
    ExecutorFileIdentity {
        device: metadata.device(),
        inode: metadata.inode(),
        size: metadata.size(),
        modified_seconds: metadata.modified_seconds(),
        modified_nanoseconds: metadata.modified_nanoseconds(),
        changed_seconds: metadata.changed_seconds(),
        changed_nanoseconds: metadata.changed_nanoseconds(),
        mode: metadata.mode(),
        file_type: metadata.file_type(),
    }
}

fn validate_executor_cache_ancestors(
    layout: &ExecutorCacheLayout,
    blob_dir: &lillux::secure_fs::PinnedDirectory,
    executor_ref: &str,
) -> Result<(), MaterializationError> {
    validate_secure_cache_directory(&layout.state_root, executor_ref)?;
    validate_secure_cache_directory(&layout.cache, executor_ref)?;
    validate_secure_cache_directory(&layout.executors, executor_ref)?;
    validate_secure_cache_directory(blob_dir, executor_ref)
}

fn open_executor_cache_layout(
    cache_root: &Path,
    executor_ref: &str,
) -> Result<ExecutorCacheLayout, MaterializationError> {
    let state_root =
        lillux::secure_fs::PinnedDirectory::open_or_create(cache_root).map_err(|error| {
            MaterializationError::MaterializationFailed {
                executor_ref: executor_ref.to_string(),
                detail: format!(
                    "failed to securely open executor cache root {}: {error}",
                    cache_root.display()
                ),
            }
        })?;
    let cache = state_root
        .open_or_create_child(OsStr::new("cache"), 0o700)
        .map_err(|error| MaterializationError::MaterializationFailed {
            executor_ref: executor_ref.to_string(),
            detail: format!("failed to securely open executor cache directory: {error}"),
        })?;
    let executors = cache
        .open_or_create_child(OsStr::new("executors"), 0o700)
        .map_err(|error| MaterializationError::MaterializationFailed {
            executor_ref: executor_ref.to_string(),
            detail: format!("failed to securely open native executor cache: {error}"),
        })?;
    // Security eligibility is checked only after the complete descriptor
    // hierarchy exists.
    Ok(ExecutorCacheLayout {
        state_root,
        cache,
        executors,
    })
}

enum MaterializedArtifactInspection {
    Valid(VerifiedOpenedExecutor),
    Missing,
    Invalid(String),
}

fn verify_opened_executor_file(
    file: lillux::InheritedDescriptorAuthority,
    expected_hash: &str,
    expected_len: u64,
    expected_mode: u32,
    executor_ref: &str,
) -> Result<VerifiedOpenedExecutor, String> {
    if !native_executor_size_is_admissible(expected_len) {
        return Err(format!(
            "opened executor length {expected_len} exceeds {MAX_NATIVE_EXECUTOR_BYTES} bytes"
        ));
    }
    #[cfg(unix)]
    let before_identity = {
        let metadata = file
            .require_owned_regular()
            .map_err(|error| format!("failed to inspect opened executor: {error}"))?;
        let actual_mode = metadata.mode() & 0o7777;
        if actual_mode & !0o777 != 0 {
            return Err(format!(
                "opened executor has forbidden special permission bits ({actual_mode:#o})"
            ));
        }
        if actual_mode != expected_mode {
            return Err(format!(
                "opened executor has Unix mode {actual_mode:#o}, expected signed mode {expected_mode:#o}"
            ));
        }
        if actual_mode & 0o022 != 0 {
            return Err(format!(
                "opened executor has group/other writable mode {actual_mode:#o}"
            ));
        }
        if metadata.size() != expected_len {
            return Err(format!(
                "opened executor has length {}, expected signed blob length {expected_len}",
                metadata.size()
            ));
        }
        executor_file_identity(&metadata)
    };
    #[cfg(not(unix))]
    {
        let _ = (
            file,
            expected_hash,
            expected_len,
            expected_mode,
            executor_ref,
        );
        return Err("native executor Unix validation is unavailable on this platform".to_string());
    }

    let observation = file
        .regular_file_observation()
        .map_err(|error| error.to_string())?;
    if observation.size() != expected_len {
        return Err("opened executor length changed before hashing".to_owned());
    }
    let actual_hash = file
        .digest_regular_file_stable_exact(&observation)
        .map_err(|error| format!("failed to hash opened executor: {error}"))?;
    if actual_hash != expected_hash {
        return Err(format!(
            "opened executor failed its content-address check for {executor_ref}"
        ));
    }
    #[cfg(unix)]
    {
        let after_metadata = file
            .require_owned_regular()
            .map_err(|error| error.to_string())?;
        if after_metadata.mode() & 0o7777 != expected_mode || after_metadata.size() != expected_len
        {
            return Err("opened executor security metadata changed while hashing".to_string());
        }
        let after_identity = executor_file_identity(&after_metadata);
        if before_identity != after_identity {
            return Err("opened executor identity changed while hashing".to_string());
        }
        Ok(VerifiedOpenedExecutor {
            handle: file,
            identity: after_identity,
        })
    }
}

fn inspect_materialized_executor(
    layout: &ExecutorCacheLayout,
    verified: &VerifiedNativeExecutorChain,
    bare: &str,
) -> MaterializedArtifactInspection {
    let entry_key = executor_cache_entry_key(&verified.key.blob_hash, bare);
    let blob_dir = match layout
        .executors
        .open_child_directory(OsStr::new(&entry_key))
    {
        Ok(Some(directory)) => directory,
        Ok(None) => {
            return match layout.executors.open_entry(OsStr::new(&entry_key), false) {
                Ok(None) => MaterializedArtifactInspection::Missing,
                Ok(Some(_)) => MaterializedArtifactInspection::Invalid(
                    "content-addressed executor entry is not a directory".to_string(),
                ),
                Err(error) => MaterializedArtifactInspection::Invalid(format!(
                    "content-addressed executor entry is malformed: {error}"
                )),
            };
        }
        Err(error) => {
            return MaterializedArtifactInspection::Invalid(format!(
                "failed to securely open content-addressed executor directory: {error}"
            ));
        }
    };
    if let Err(error) = validate_executor_cache_ancestors(layout, &blob_dir, bare) {
        return MaterializedArtifactInspection::Invalid(error.to_string());
    }
    let file = match blob_dir.open_inherited_regular(OsStr::new(bare), false) {
        Ok(Some(file)) => file,
        Ok(None) => {
            return MaterializedArtifactInspection::Invalid(
                "materialized executor file is missing".to_string(),
            );
        }
        Err(error) => {
            return MaterializedArtifactInspection::Invalid(format!(
                "materialized executor is not a regular non-symlink file: {error}"
            ));
        }
    };
    #[cfg(unix)]
    {
        let metadata = match file.require_owned_regular() {
            Ok(metadata) => metadata,
            Err(error) => {
                return MaterializedArtifactInspection::Invalid(format!(
                    "failed to stat materialized executor descriptor: {error}"
                ));
            }
        };
        let actual_mode = metadata.mode() & 0o7777;
        if actual_mode & 0o022 != 0 {
            return MaterializedArtifactInspection::Invalid(format!(
                "materialized executor descriptor is not a daemon-owned, non-group/other-writable regular file (uid={}, mode={actual_mode:#o})",
                metadata.owner()
            ));
        }
    }
    let verification = verify_opened_executor_file(
        file,
        &verified.key.blob_hash,
        verified.key.blob_len,
        verified.key.mode,
        bare,
    );
    match verification {
        Ok(opened) => MaterializedArtifactInspection::Valid(opened),
        Err(detail) => MaterializedArtifactInspection::Invalid(detail),
    }
}

/// Reopen the exact native executor already admitted into a managed launch
/// capsule. The capsule's content hash is the authority: recovery must not
/// resolve the executor name through a newer installed bundle generation.
///
/// The executor cache is populated only after full bundle-chain verification
/// and is content-addressed by the admitted blob hash. We nevertheless reopen
/// it through the descriptor-pinned hierarchy and hash every byte again before
/// returning a launch handle.
fn materialize_admitted_native_executor(
    executor_ref: &str,
    cas_root: &Path,
    isolation: &ryeos_engine::isolation::IsolationRuntime,
    content_hash: &str,
    bundle_manifest_hash: &str,
    bundle_signer_fingerprint: &str,
) -> Result<MaterializedExecutor, MaterializationError> {
    let bare = executor_ref.strip_prefix("native:").ok_or_else(|| {
        MaterializationError::ExecutorUnavailable {
            executor_ref: executor_ref.to_string(),
            detail: "executor_ref is not a native executor".to_string(),
        }
    })?;
    let mut components = Path::new(bare).components();
    if bare.is_empty()
        || !matches!(components.next(), Some(std::path::Component::Normal(_)))
        || components.next().is_some()
    {
        return Err(MaterializationError::ExecutorUnavailable {
            executor_ref: executor_ref.to_string(),
            detail: "native executor id must be one normal filename component".to_string(),
        });
    }
    for (label, hash) in [
        ("admitted executor content hash", content_hash),
        (
            "admitted executor bundle manifest hash",
            bundle_manifest_hash,
        ),
    ] {
        if hash.len() != 64
            || !hash
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(MaterializationError::Internal(format!(
                "{label} is not a canonical SHA-256 hash"
            )));
        }
    }

    let cas_directory = lillux::PinnedDirectory::open(cas_root)
        .map_err(|error| MaterializationError::MaterializationFailed {
            executor_ref: executor_ref.to_string(),
            detail: format!("failed to open admitted executor CAS root: {error}"),
        })?
        .ok_or_else(|| MaterializationError::BlobNotFound {
            hash: content_hash.to_string(),
        })?;
    let cas = lillux::CasStore::from_pinned_root(cas_directory);
    let (blob, blob_size) = cas
        .open_blob(content_hash)
        .map_err(|error| MaterializationError::MaterializationFailed {
            executor_ref: executor_ref.to_string(),
            detail: format!("failed to open admitted executor blob: {error}"),
        })?
        .ok_or_else(|| MaterializationError::BlobNotFound {
            hash: content_hash.to_string(),
        })?;
    if !native_executor_size_is_admissible(blob_size) {
        return Err(MaterializationError::MaterializationFailed {
            executor_ref: executor_ref.to_string(),
            detail: format!(
                "admitted native executor blob exceeds {MAX_NATIVE_EXECUTOR_BYTES} bytes"
            ),
        });
    }
    let path = lillux::cas::shard_path(cas.root(), "blobs", content_hash, "");
    let verified_command = isolation
        .bind_admitted_verified_command(
            ryeos_engine::isolation::IsolationVerifiedCode {
                source_path: path.clone(),
                content_hash: content_hash.to_string(),
            },
            blob,
        )
        .map_err(|error| MaterializationError::MaterializationFailed {
            executor_ref: executor_ref.to_string(),
            detail: format!("failed to bind admitted executor blob: {error}"),
        })?;
    Ok(MaterializedExecutor {
        path,
        content_hash: content_hash.to_string(),
        bundle_manifest_hash: bundle_manifest_hash.to_string(),
        bundle_signer_fingerprint: bundle_signer_fingerprint.to_string(),
        verified_command,
    })
}

fn stage_managed_executor_blob(
    state: &AppState,
    executor: &MaterializedExecutor,
) -> Result<(String, super::PendingCasPublication), BuildAndLaunchError> {
    #[cfg(not(unix))]
    {
        let _ = (state, executor);
        return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
            "managed executor admission requires Unix descriptor identity"
        )));
    }
    #[cfg(unix)]
    let bytes = {
        let descriptor = executor.verified_command.executable();
        let before = descriptor.file_identity().map_err(|error| {
            BuildAndLaunchError::Internal(anyhow::anyhow!(
                "inspect managed executor before CAS admission: {error}"
            ))
        })?;
        let admitted = executor.verified_command.file_identity();
        let admitted = ExecutorFileIdentity {
            device: admitted.device,
            inode: admitted.inode,
            size: admitted.size,
            modified_seconds: admitted.modified_seconds,
            modified_nanoseconds: admitted.modified_nanoseconds,
            changed_seconds: admitted.changed_seconds,
            changed_nanoseconds: admitted.changed_nanoseconds,
            mode: admitted.mode,
            file_type: admitted.file_type,
        };
        if executor_file_identity(&before) != admitted {
            return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                "managed executor descriptor identity changed before CAS admission"
            )));
        }
        if !native_executor_size_is_admissible(before.size()) {
            return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                "managed executor exceeds {MAX_NATIVE_EXECUTOR_BYTES} bytes"
            )));
        }
        let (bytes, _) = descriptor
            .read_regular_file_stable_bounded(MAX_NATIVE_EXECUTOR_BYTES)
            .map_err(|error| {
                BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "read managed executor for CAS admission: {error}"
                ))
            })?;
        let after = descriptor.file_identity().map_err(|error| {
            BuildAndLaunchError::Internal(anyhow::anyhow!(
                "reinspect managed executor after CAS admission read: {error}"
            ))
        })?;
        if executor_file_identity(&before) != executor_file_identity(&after)
            || lillux::sha256_hex(&bytes) != executor.content_hash
        {
            return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                "managed executor changed while entering the admitted CAS closure"
            )));
        }
        bytes
    };

    let authority = super::pinned_state_authority(state).map_err(BuildAndLaunchError::Internal)?;
    let guard = authority
        .acquire_shared_guard()
        .map_err(BuildAndLaunchError::Internal)?;
    authority
        .ensure_guard(&guard)
        .map_err(BuildAndLaunchError::Internal)?;
    let _permit = state
        .write_barrier
        .acquire_with_timeout(ryeos_app::write_barrier::ONLINE_WRITE_PERMIT_TIMEOUT)
        .map_err(|error| {
            BuildAndLaunchError::Internal(anyhow::anyhow!(
                "cannot acquire managed executor CAS write permit: {error}"
            ))
        })?;
    let cas = authority
        .cas_store()
        .map_err(BuildAndLaunchError::Internal)?;
    let mut staged_roots = authority
        .require_recovery()
        .map_err(BuildAndLaunchError::Internal)?
        .begin_staged_cas_roots_admitted(&guard, "managed-executor-admission")
        .map_err(BuildAndLaunchError::Internal)?;
    let hash = staged_roots
        .store_blob_admitted(&guard, &cas, &bytes)
        .map_err(BuildAndLaunchError::Internal)?;
    if hash != executor.content_hash {
        return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
            "managed executor CAS hash contradicts verified executable identity"
        )));
    }
    Ok((
        hash,
        super::PendingCasPublication::new(authority, staged_roots),
    ))
}

fn ensure_admitted_executor_signer_trusted(
    trust_store: &ryeos_engine::trust::TrustStore,
    executor_ref: &str,
    signer_fingerprint: &str,
) -> Result<(), MaterializationError> {
    if trust_store.is_trusted(signer_fingerprint) {
        return Ok(());
    }
    Err(MaterializationError::ExecutorUntrusted {
        executor_ref: executor_ref.to_string(),
        trust_class: ryeos_engine::resolution::TrustClass::TrustedBundle,
        fingerprint: Some(signer_fingerprint.to_string()),
    })
}

enum QuarantinedExecutorEntry {
    Directory {
        name: String,
        directory: lillux::secure_fs::PinnedDirectory,
    },
    Regular {
        name: String,
        file: std::fs::File,
    },
}

impl QuarantinedExecutorEntry {
    fn remove(
        self,
        executors: &lillux::secure_fs::PinnedDirectory,
        executor_ref: &str,
    ) -> Result<(), MaterializationError> {
        match self {
            Self::Directory { name, directory } => {
                directory.remove_contents_recursive().map_err(|error| {
                    MaterializationError::MaterializationFailed {
                        executor_ref: executor_ref.to_string(),
                        detail: format!("failed to empty executor quarantine {name}: {error}"),
                    }
                })?;
                if !executors
                    .remove_empty_child_if_same(OsStr::new(&name), &directory)
                    .map(|receipt| receipt.is_some())
                    .map_err(|error| MaterializationError::MaterializationFailed {
                        executor_ref: executor_ref.to_string(),
                        detail: format!("failed to remove executor quarantine {name}: {error}"),
                    })?
                {
                    return Err(MaterializationError::MaterializationFailed {
                        executor_ref: executor_ref.to_string(),
                        detail: format!("executor quarantine {name} remained non-empty"),
                    });
                }
            }
            Self::Regular { name, file } => {
                executors
                    .remove_if_same(OsStr::new(&name), &file)
                    .map_err(|error| MaterializationError::MaterializationFailed {
                        executor_ref: executor_ref.to_string(),
                        detail: format!("failed to remove executor quarantine {name}: {error}"),
                    })?;
            }
        }
        Ok(())
    }
}

fn quarantine_materialized_executor(
    layout: &ExecutorCacheLayout,
    blob_hash: &str,
    executor_ref: &str,
) -> Result<Option<QuarantinedExecutorEntry>, MaterializationError> {
    let entry_key = executor_cache_entry_key(blob_hash, executor_ref);
    let source = layout
        .executors
        .open_entry(OsStr::new(&entry_key), false)
        .map_err(|error| MaterializationError::MaterializationFailed {
            executor_ref: executor_ref.to_string(),
            detail: format!("failed to pin corrupt executor cache entry: {error}"),
        })?;
    let Some(source) = source else {
        return Ok(None);
    };
    let quarantine_name = format!(
        ".quarantine.{blob_hash}.{}.{}",
        std::process::id(),
        rand::thread_rng().r#gen::<u64>()
    );
    let quarantined = match source {
        lillux::PinnedDirectoryEntry::Directory(directory) => {
            match layout.executors.rename_child_directory_noreplace(
                OsStr::new(&entry_key),
                OsStr::new(&quarantine_name),
                &directory,
            ) {
                Ok(()) => {}
                Err(error) if error.namespace_committed() => {}
                Err(error) => {
                    return Err(MaterializationError::MaterializationFailed {
                        executor_ref: executor_ref.to_string(),
                        detail: format!(
                            "failed to quarantine corrupt executor cache entry: {error}"
                        ),
                    });
                }
            }
            QuarantinedExecutorEntry::Directory {
                name: quarantine_name,
                directory,
            }
        }
        lillux::PinnedDirectoryEntry::Regular(file) => {
            match layout.executors.rename_regular_child_noreplace_atomic(
                OsStr::new(&entry_key),
                OsStr::new(&quarantine_name),
                &file,
            ) {
                Ok(()) => {}
                Err(error) if error.namespace_committed() => {}
                Err(error) => {
                    return Err(MaterializationError::MaterializationFailed {
                        executor_ref: executor_ref.to_string(),
                        detail: format!(
                            "failed to quarantine corrupt executor cache entry: {error}"
                        ),
                    });
                }
            }
            QuarantinedExecutorEntry::Regular {
                name: quarantine_name,
                file,
            }
        }
    };
    Ok(Some(quarantined))
}

fn remove_staging_directory(
    executors: &lillux::secure_fs::PinnedDirectory,
    staging_name: &str,
    staging: &lillux::secure_fs::PinnedDirectory,
) -> anyhow::Result<()> {
    staging.remove_contents_recursive()?;
    if !executors
        .remove_empty_child_if_same(OsStr::new(staging_name), staging)
        .map(|receipt| receipt.is_some())?
    {
        anyhow::bail!("executor staging directory remained non-empty");
    }
    Ok(())
}

fn publish_verified_executor_blob(
    layout: &ExecutorCacheLayout,
    verified: &VerifiedNativeExecutorChain,
    bare: &str,
    blob_bytes: &[u8],
) -> Result<VerifiedOpenedExecutor, MaterializationError> {
    if lillux::cas::sha256_hex(blob_bytes) != verified.key.blob_hash
        || u64::try_from(blob_bytes.len()).ok() != Some(verified.key.blob_len)
        || !native_executor_size_is_admissible(verified.key.blob_len)
    {
        return Err(MaterializationError::MaterializationFailed {
            executor_ref: bare.to_string(),
            detail: "verified executor bytes changed before cache publication".to_string(),
        });
    }
    let staging_name = format!(
        ".staging.{}.{}.{}",
        verified.key.blob_hash,
        std::process::id(),
        rand::thread_rng().r#gen::<u64>()
    );
    let staging = layout
        .executors
        .create_child(OsStr::new(&staging_name), 0o700)
        .map_err(|error| MaterializationError::MaterializationFailed {
            executor_ref: bare.to_string(),
            detail: format!("failed to create executor staging directory: {error}"),
        })?;
    validate_secure_cache_directory(&staging, bare)?;
    let mut staged_file = staging
        .open_regular_create(OsStr::new(bare), true, true, verified.key.mode)
        .map_err(|error| MaterializationError::MaterializationFailed {
            executor_ref: bare.to_string(),
            detail: format!("failed to create staged executor: {error}"),
        })?;
    lillux::set_open_regular_file_mode(&staged_file, verified.key.mode).map_err(|error| {
        MaterializationError::MaterializationFailed {
            executor_ref: bare.to_string(),
            detail: format!("failed to apply signed executor mode: {error}"),
        }
    })?;
    staged_file
        .write_all(blob_bytes)
        .and_then(|()| staged_file.sync_all())
        .map_err(|error| MaterializationError::MaterializationFailed {
            executor_ref: bare.to_string(),
            detail: format!("failed to write staged executor: {error}"),
        })?;
    drop(staged_file);
    let staged_file = staging
        .open_inherited_regular(OsStr::new(bare), false)
        .map_err(|error| MaterializationError::MaterializationFailed {
            executor_ref: bare.to_string(),
            detail: format!("failed to reopen staged executor: {error}"),
        })?
        .ok_or_else(|| MaterializationError::MaterializationFailed {
            executor_ref: bare.to_string(),
            detail: "staged executor disappeared before verification".to_string(),
        })?;
    let verified_staged_file = verify_opened_executor_file(
        staged_file,
        &verified.key.blob_hash,
        verified.key.blob_len,
        verified.key.mode,
        bare,
    )
    .map_err(|detail| MaterializationError::MaterializationFailed {
        executor_ref: bare.to_string(),
        detail: format!("staged executor verification failed: {detail}"),
    })?;
    validate_executor_cache_ancestors(layout, &staging, bare)?;
    staging
        .sync_tree()
        .map_err(|error| MaterializationError::MaterializationFailed {
            executor_ref: bare.to_string(),
            detail: format!("failed to sync staged executor tree: {error}"),
        })?;

    let publication = layout.executors.rename_child_directory_noreplace(
        OsStr::new(&staging_name),
        OsStr::new(&executor_cache_entry_key(&verified.key.blob_hash, bare)),
        &staging,
    );
    match publication {
        // The staged file was fully hashed through its open descriptor, and
        // this primitive proves the same pinned staging-directory inode was
        // moved without replacement. No second target-path read is needed on
        // the won branch.
        Ok(()) => Ok(verified_staged_file),
        Err(error) => {
            if !error.namespace_committed() {
                let _ = remove_staging_directory(&layout.executors, &staging_name, &staging);
            }
            match inspect_materialized_executor(layout, verified, bare) {
                MaterializedArtifactInspection::Valid(opened) => {
                    tracing::debug!(
                        executor_ref = bare,
                        "native executor publish lost benign race; verified winner"
                    );
                    Ok(opened)
                }
                MaterializedArtifactInspection::Missing => {
                    Err(MaterializationError::MaterializationFailed {
                        executor_ref: bare.to_string(),
                        detail: format!(
                            "executor publication failed and no race winner exists: {error}"
                        ),
                    })
                }
                MaterializedArtifactInspection::Invalid(winner_error) => {
                    Err(MaterializationError::MaterializationFailed {
                        executor_ref: bare.to_string(),
                        detail: format!(
                            "executor publication failed and race winner was invalid: {error}; {winner_error}"
                        ),
                    })
                }
            }
        }
    }
}

fn repair_materialized_executor(
    layout: &ExecutorCacheLayout,
    mut verified: Arc<VerifiedNativeExecutorChain>,
    bare: &str,
    mut blob_bytes: Option<Arc<ExecutorVerificationBlob>>,
    probe: &ExecutorVerificationProbe,
    trust_store: &ryeos_engine::trust::TrustStore,
    launch_timings: Option<&ryeos_app::launch_stage_timings::LaunchStageTimings>,
) -> Result<(Arc<VerifiedNativeExecutorChain>, VerifiedOpenedExecutor), MaterializationError> {
    let namespace_lock = layout.executors.lock_exclusive().map_err(|error| {
        MaterializationError::MaterializationFailed {
            executor_ref: bare.to_string(),
            detail: format!("failed to lock executor cache namespace: {error}"),
        }
    })?;
    namespace_lock
        .ensure_protects(&layout.executors)
        .map_err(|error| MaterializationError::MaterializationFailed {
            executor_ref: bare.to_string(),
            detail: format!("executor cache lock identity mismatch: {error}"),
        })?;
    if let MaterializedArtifactInspection::Valid(opened) =
        inspect_materialized_executor(layout, &verified, bare)
    {
        return Ok((verified, opened));
    }
    // Remove the suspect namespace entry before any expensive fallback work.
    // If chain verification or publication fails, the bad target remains
    // quarantined and therefore cannot be selected by a later launch.
    let quarantine = quarantine_materialized_executor(layout, &verified.key.blob_hash, bare)?;
    if blob_bytes.is_none() {
        // The namespace lock serializes repairs before the cache is invalidated,
        // so exactly one repairer performs this mandatory full-chain fallback.
        let refreshed =
            cached_or_verified_executor_chain(probe, bare, trust_store, true, launch_timings)?;
        verified = refreshed.0;
        blob_bytes = refreshed.1;
    }
    let blob_bytes =
        blob_bytes
            .as_ref()
            .ok_or_else(|| MaterializationError::MaterializationFailed {
                executor_ref: bare.to_string(),
                detail:
                    "single-flight full executor re-verification produced no trusted blob bytes"
                        .to_string(),
            })?;
    let opened = publish_verified_executor_blob(layout, &verified, bare, blob_bytes.as_slice())?;
    if let Some(quarantine) = quarantine {
        quarantine.remove(&layout.executors, bare)?;
    }
    tracing::info!(
        executor_ref = bare,
        blob_hash = %verified.key.blob_hash,
        "native executor cache entry repaired from fully verified CAS chain"
    );
    Ok((verified, opened))
}

struct NativeExecutorMaterializationContext<'a> {
    bundle_roots: &'a [PathBuf],
    cache_root: &'a Path,
    trust_store: &'a ryeos_engine::trust::TrustStore,
    root_trust_class: ryeos_engine::resolution::TrustClass,
    bundle_generation_fingerprint: &'a str,
    node_trust_fingerprint: &'a str,
    launch_timings: Option<&'a ryeos_app::launch_stage_timings::LaunchStageTimings>,
}

fn materialize_native_executor_in_generation(
    executor_ref: &str,
    context: NativeExecutorMaterializationContext<'_>,
) -> Result<MaterializedExecutor, MaterializationError> {
    let NativeExecutorMaterializationContext {
        bundle_roots,
        cache_root,
        trust_store,
        root_trust_class,
        bundle_generation_fingerprint,
        node_trust_fingerprint,
        launch_timings,
    } = context;
    let bare = executor_ref.strip_prefix("native:").ok_or_else(|| {
        MaterializationError::ExecutorUnavailable {
            executor_ref: executor_ref.to_string(),
            detail: "executor_ref is not a native executor".into(),
        }
    })?;
    let mut components = Path::new(bare).components();
    if bare.is_empty()
        || !matches!(components.next(), Some(std::path::Component::Normal(_)))
        || components.next().is_some()
    {
        return Err(MaterializationError::ExecutorUnavailable {
            executor_ref: executor_ref.to_string(),
            detail: "native executor id must be one normal filename component".to_string(),
        });
    }

    let triple = host_triple();
    let manifest_probe_timer = launch_timings
        .map(|timings| timings.nested("background_dispatch", "executor_manifest_ref_probe"));
    let probe = manifest_ref_probe(
        bundle_roots,
        bundle_generation_fingerprint,
        node_trust_fingerprint,
        executor_ref,
        &triple,
        root_trust_class,
    )?;
    drop(manifest_probe_timer);
    let (mut verified, verified_blob_bytes) =
        cached_or_verified_executor_chain(&probe, bare, trust_store, false, launch_timings)?;
    let materialized_file_timer = launch_timings.map(|timings| {
        timings.nested(
            "background_dispatch",
            "executor_materialized_file_verify_or_repair",
        )
    });
    let layout = open_executor_cache_layout(cache_root, bare)?;
    let target_path = executor_cache_target(cache_root, &verified.key.blob_hash, bare);
    let opened = match inspect_materialized_executor(&layout, &verified, bare) {
        MaterializedArtifactInspection::Valid(opened) => {
            tracing::debug!(
                executor_ref,
                target = %target_path.display(),
                "native executor materialized-file identity verified"
            );
            opened
        }
        MaterializedArtifactInspection::Missing | MaterializedArtifactInspection::Invalid(_) => {
            let repaired = repair_materialized_executor(
                &layout,
                verified,
                bare,
                verified_blob_bytes,
                &probe,
                trust_store,
                launch_timings,
            )?;
            verified = repaired.0;
            repaired.1
        }
    };
    drop(materialized_file_timer);

    Ok(MaterializedExecutor {
        path: executor_cache_target(cache_root, &verified.key.blob_hash, bare),
        content_hash: verified.key.blob_hash.clone(),
        bundle_manifest_hash: verified.key.manifest_object_hash.clone(),
        bundle_signer_fingerprint: verified.key.signer_fingerprint.clone(),
        verified_command: ryeos_engine::isolation::IsolationDescriptorBoundCommand::new(
            ryeos_engine::isolation::IsolationVerifiedCode {
                source_path: executor_cache_target(cache_root, &verified.key.blob_hash, bare),
                content_hash: verified.key.blob_hash.clone(),
            },
            opened.handle,
            ryeos_engine::isolation::IsolationDescriptorFileIdentity {
                device: opened.identity.device,
                inode: opened.identity.inode,
                size: opened.identity.size,
                modified_seconds: opened.identity.modified_seconds,
                modified_nanoseconds: opened.identity.modified_nanoseconds,
                changed_seconds: opened.identity.changed_seconds,
                changed_nanoseconds: opened.identity.changed_nanoseconds,
                mode: opened.identity.mode,
                file_type: opened.identity.file_type,
            },
        ),
    })
}

/// Resolve and materialize an executor while holding the exact installed
/// bundle-generation guard owned by `engine`.
pub fn materialize_native_executor_for_engine(
    engine: &ryeos_engine::engine::Engine,
    bundle_roots: &[PathBuf],
    executor_ref: &str,
    cache_root: &Path,
    root_trust_class: ryeos_engine::resolution::TrustClass,
    launch_timings: Option<&ryeos_app::launch_stage_timings::LaunchStageTimings>,
) -> Result<MaterializedExecutor, MaterializationError> {
    engine.debug_assert_executor_cache_generation_identity();
    engine.with_checked_bundle_generation(|_| {
        if bundle_roots != engine.bundle_roots.as_slice() {
            return Err(MaterializationError::Internal(
                "executor verification requires the complete registered bundle-root generation"
                    .to_string(),
            ));
        }
        let bundle_generation_fingerprint = engine.registered_bundle_generation_fingerprint();
        let node_trust_fingerprint = engine.node_trust_store.fingerprint();
        materialize_native_executor_in_generation(
            executor_ref,
            NativeExecutorMaterializationContext {
                bundle_roots,
                cache_root,
                trust_store: &engine.node_trust_store,
                root_trust_class,
                bundle_generation_fingerprint: &bundle_generation_fingerprint,
                node_trust_fingerprint: &node_trust_fingerprint,
                launch_timings,
            },
        )
    })
}

/// Verify the exact executor chain without opening or repairing the
/// materialized executable cache entry.
pub fn verify_native_executor_chain_attestation_for_engine(
    engine: &ryeos_engine::engine::Engine,
    bundle_roots: &[PathBuf],
    executor_ref: &str,
    root_trust_class: ryeos_engine::resolution::TrustClass,
    launch_timings: Option<&ryeos_app::launch_stage_timings::LaunchStageTimings>,
) -> Result<VerifiedExecutorChainAttestation, MaterializationError> {
    engine.debug_assert_executor_cache_generation_identity();
    engine.with_checked_bundle_generation(|_| {
        if bundle_roots != engine.bundle_roots.as_slice() {
            return Err(MaterializationError::Internal(
                "executor verification requires the complete registered bundle-root generation"
                    .to_string(),
            ));
        }
        let bare = executor_ref.strip_prefix("native:").ok_or_else(|| {
            MaterializationError::ExecutorUnavailable {
                executor_ref: executor_ref.to_string(),
                detail: "executor_ref is not a native executor".into(),
            }
        })?;
        let mut components = Path::new(bare).components();
        if bare.is_empty()
            || !matches!(components.next(), Some(std::path::Component::Normal(_)))
            || components.next().is_some()
        {
            return Err(MaterializationError::ExecutorUnavailable {
                executor_ref: executor_ref.to_string(),
                detail: "native executor id must be one normal filename component".to_string(),
            });
        }
        let bundle_generation_fingerprint = engine.registered_bundle_generation_fingerprint();
        let node_trust_fingerprint = engine.node_trust_store.fingerprint();
        let triple = host_triple();
        let probe = manifest_ref_probe(
            bundle_roots,
            &bundle_generation_fingerprint,
            &node_trust_fingerprint,
            executor_ref,
            &triple,
            root_trust_class,
        )?;
        let (verified, _) = cached_or_verified_executor_chain(
            &probe,
            bare,
            &engine.node_trust_store,
            false,
            launch_timings,
        )?;
        Ok(VerifiedExecutorChainAttestation { verified })
    })
}

/// Build the verified config loader used by generic execution-limit policy.
/// Launch-preparer snapshots use the stricter engine-owned loader instead.
fn build_verified_loader_for_thread(
    engine_roots: &ryeos_engine::item_resolution::ResolutionRoots,
    node_config_root: Option<&Path>,
    trusted_signers: &[ryeos_engine::trust::TrustedSignerEntry],
) -> anyhow::Result<ryeos_runtime::verified_loader::VerifiedLoader> {
    let project_root = engine_roots
        .authoritative_project_root()?
        .map(Path::to_path_buf);
    let bundle_roots = engine_roots
        .authoritative_bundle_roots()?
        .into_iter()
        .map(Path::to_path_buf)
        .collect();
    match project_root {
        Some(project_root) => ryeos_runtime::verified_loader::VerifiedLoader::new_with_node_config(
            project_root,
            node_config_root.map(Path::to_path_buf),
            bundle_roots,
            trusted_signers,
        )
        .map(|loader| loader.with_logical_project_of(engine_roots)),
        None => ryeos_runtime::verified_loader::VerifiedLoader::new_projectless_with_node_config(
            node_config_root.map(Path::to_path_buf),
            bundle_roots,
            trusted_signers,
        ),
    }
}

fn build_verified_loader_for_thread_under_project_authority(
    engine_roots: &ryeos_engine::item_resolution::ResolutionRoots,
    node_config_root: Option<&Path>,
    trusted_signers: &[ryeos_engine::trust::TrustedSignerEntry],
    project_materialization: &ryeos_state::PinnedProjectMaterialization,
) -> anyhow::Result<ryeos_runtime::verified_loader::VerifiedLoader> {
    let project_root = engine_roots
        .authoritative_project_root()?
        .map(Path::to_path_buf)
        .ok_or_else(|| anyhow::anyhow!("admitted execution controls have no project root"))?;
    if project_root != project_materialization.path() {
        anyhow::bail!(
            "execution-control project root differs from admitted project materialization"
        );
    }
    let bundle_roots = engine_roots
        .authoritative_bundle_roots()?
        .into_iter()
        .map(Path::to_path_buf)
        .collect();
    ryeos_runtime::verified_loader::VerifiedLoader::new_with_node_config(
        project_root,
        node_config_root.map(Path::to_path_buf),
        bundle_roots,
        trusted_signers,
    )
    .map(|loader| loader.with_logical_project_of(engine_roots))
}

fn load_limits_snapshot_under_current_authority(
    roots: &ryeos_engine::item_resolution::ResolutionRoots,
    node_config_root: Option<&Path>,
    trusted_signers: &[ryeos_engine::trust::TrustedSignerEntry],
    project_materialization: Option<&ryeos_state::PinnedProjectMaterialization>,
    declaration: &ryeos_engine::runtime_registry::RuntimeLimitsDecl,
) -> anyhow::Result<LimitsConfigSnapshot> {
    match project_materialization {
        Some(materialization) => {
            let loader = build_verified_loader_for_thread_under_project_authority(
                roots,
                node_config_root,
                trusted_signers,
                materialization,
            )?;
            load_limits_config_snapshot_under_project_authority(
                &loader,
                materialization,
                declaration,
            )
        }
        None => {
            let loader =
                build_verified_loader_for_thread(roots, node_config_root, trusted_signers)?;
            load_limits_config_snapshot(&loader, declaration)
        }
    }
}

#[derive(Debug, Clone)]
struct ExecutionControlSnapshot {
    policy: ryeos_engine::execution_policy::ResolvedExecutionPolicy,
    limits: LimitsConfigSnapshot,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExecutionControlProofStatus {
    Current,
    MutableAuthorityChanged,
    ImmutableAuthorityMismatch,
}

impl ExecutionControlSnapshot {
    fn estimated_bytes(&self) -> usize {
        self.policy
            .dependency_proof()
            .estimated_bytes()
            .saturating_add(
                self.policy
                    .loaded_layers
                    .iter()
                    .map(|layer| layer.path.as_os_str().as_encoded_bytes().len())
                    .sum::<usize>(),
            )
            .saturating_add(
                serde_json::to_vec(&self.limits.config)
                    .map(|bytes| bytes.len())
                    .unwrap_or(usize::MAX),
            )
            .saturating_add(
                self.limits
                    .dependency_proof
                    .as_ref()
                    .map(|proof| proof.estimated_bytes())
                    .unwrap_or(0),
            )
    }
}

fn execution_control_cache()
-> &'static crate::resolved_config_cache::SnapshotCache<ExecutionControlSnapshot> {
    static CACHE: OnceLock<crate::resolved_config_cache::SnapshotCache<ExecutionControlSnapshot>> =
        OnceLock::new();
    CACHE.get_or_init(crate::resolved_config_cache::SnapshotCache::default)
}

fn execution_control_snapshot_status(
    snapshot: &ExecutionControlSnapshot,
    roots: &ryeos_engine::item_resolution::ResolutionRoots,
    node_config_root: Option<&Path>,
    trusted_signers: &[ryeos_engine::trust::TrustedSignerEntry],
    project_materialization: Option<&ryeos_state::PinnedProjectMaterialization>,
) -> ExecutionControlProofStatus {
    let project = project_materialization.map(|materialization| {
        (
            materialization.path(),
            materialization as &dyn ryeos_engine::project_content::AuthoritativeProjectContent,
        )
    });
    let policy_status = match snapshot
        .policy
        .dependency_proof()
        .revalidate_under_authority_status(roots, project)
    {
        ryeos_engine::execution_policy::ExecutionPolicyProofStatus::Current => {
            ExecutionControlProofStatus::Current
        }
        ryeos_engine::execution_policy::ExecutionPolicyProofStatus::MutableAuthorityChanged => {
            ExecutionControlProofStatus::MutableAuthorityChanged
        }
        ryeos_engine::execution_policy::ExecutionPolicyProofStatus::ImmutableAuthorityMismatch => {
            ExecutionControlProofStatus::ImmutableAuthorityMismatch
        }
    };
    if policy_status == ExecutionControlProofStatus::ImmutableAuthorityMismatch {
        return policy_status;
    }
    let current_signers_digest = ryeos_engine::trust::trusted_signers_digest(trusted_signers);
    let Some(limits_proof) = snapshot.limits.dependency_proof.as_ref() else {
        return policy_status;
    };
    let limits_status = if let Some(materialization) = project_materialization {
        if !limits_proof.trusted_signers_match(&current_signers_digest) {
            ExecutionControlProofStatus::MutableAuthorityChanged
        } else {
            match limits_proof.revalidate_under_project_authority_status(
                    Some(materialization.path()),
                    node_config_root,
                    project.map(|(_, content)| content),
                ) {
                ryeos_runtime::verified_loader::ConfigDependencyProofStatus::Current => {
                    ExecutionControlProofStatus::Current
                }
                ryeos_runtime::verified_loader::ConfigDependencyProofStatus::MutableAuthorityChanged => {
                    ExecutionControlProofStatus::MutableAuthorityChanged
                }
                ryeos_runtime::verified_loader::ConfigDependencyProofStatus::ImmutableAuthorityMismatch => {
                    ExecutionControlProofStatus::ImmutableAuthorityMismatch
                }
            }
        }
    } else {
        if build_verified_loader_for_thread(roots, node_config_root, trusted_signers).is_err() {
            return combine_execution_control_status(
                policy_status,
                ExecutionControlProofStatus::MutableAuthorityChanged,
            );
        }
        if limits_proof.trusted_signers_match(&current_signers_digest)
            && limits_proof.revalidate_mutable_against(
                roots.authoritative_project_root().ok().flatten(),
                node_config_root,
                true,
            )
        {
            ExecutionControlProofStatus::Current
        } else {
            ExecutionControlProofStatus::MutableAuthorityChanged
        }
    };
    combine_execution_control_status(policy_status, limits_status)
}

fn combine_execution_control_status(
    left: ExecutionControlProofStatus,
    right: ExecutionControlProofStatus,
) -> ExecutionControlProofStatus {
    use ExecutionControlProofStatus::{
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

fn execution_control_snapshot_is_current(
    snapshot: &ExecutionControlSnapshot,
    roots: &ryeos_engine::item_resolution::ResolutionRoots,
    node_config_root: Option<&Path>,
    trusted_signers: &[ryeos_engine::trust::TrustedSignerEntry],
    project_materialization: Option<&ryeos_state::PinnedProjectMaterialization>,
) -> anyhow::Result<bool> {
    match execution_control_snapshot_status(
        snapshot,
        roots,
        node_config_root,
        trusted_signers,
        project_materialization,
    ) {
        ExecutionControlProofStatus::Current => Ok(true),
        ExecutionControlProofStatus::MutableAuthorityChanged => Ok(false),
        ExecutionControlProofStatus::ImmutableAuthorityMismatch => {
            anyhow::bail!("execution control contradicts its immutable admitted authority")
        }
    }
}

async fn load_execution_control_snapshot_cached(
    engine: &ryeos_engine::engine::Engine,
    roots: &ryeos_engine::item_resolution::ResolutionRoots,
    request_snapshot: &ryeos_engine::engine::EffectiveRequestSnapshot,
    item_ref: &ryeos_engine::canonical_ref::CanonicalRef,
    subject_authority: &ryeos_engine::contracts::SubjectResolutionAuthority,
    node_config_root: Option<&Path>,
    trusted_signers: &[ryeos_engine::trust::TrustedSignerEntry],
    project_materialization: Option<&ryeos_state::PinnedProjectMaterialization>,
    runtime_limits: &ryeos_engine::runtime_registry::RuntimeLimitsDecl,
) -> anyhow::Result<Arc<ExecutionControlSnapshot>> {
    let generation = engine.registered_bundle_generation_fingerprint();
    let generation_epoch = engine.registered_bundle_generation_epoch();
    let root_identity = roots
        .ordered
        .iter()
        .map(|root| {
            serde_json::json!({
                "label": root.label,
                "space": root.space,
                "live_path": matches!(
                    subject_authority,
                    ryeos_engine::contracts::SubjectResolutionAuthority::LiveFs
                )
                .then(|| root.ai_root.clone()),
            })
        })
        .collect::<Vec<_>>();
    let trusted_signers_digest = ryeos_engine::trust::trusted_signers_digest(trusted_signers);
    let key_value = serde_json::json!({
        "schema_version": 2,
        "item_ref": item_ref.to_string(),
        "subject_authority": subject_authority,
        "request_engine_generation_identity": request_snapshot.request_engine_generation_identity,
        "registry_fingerprint": request_snapshot.registry_fingerprint,
        "effective_trust_identity": request_snapshot.effective_trust_identity,
        "trusted_signers_digest": trusted_signers_digest,
        "node_config_layer": node_config_root.is_some(),
        "runtime_limits": runtime_limits,
        "roots": root_identity,
    });
    let canonical = lillux::canonical_json(&key_value)?;
    let key = crate::resolved_config_cache::SnapshotCacheKey {
        namespace: "execution_control",
        retirement_scope: item_ref.to_string(),
        generation,
        generation_epoch,
        identity: lillux::sha256_hex(canonical.as_bytes()),
    };
    let mut retries = 0_usize;
    loop {
        match execution_control_cache().begin(key.clone()) {
            crate::resolved_config_cache::Lookup::Hit { value, entry_bytes } => {
                if execution_control_snapshot_is_current(
                    &value,
                    roots,
                    node_config_root,
                    trusted_signers,
                    project_materialization,
                )? {
                    crate::resolved_config_cache::emit_metric(
                        key.namespace,
                        crate::resolved_config_cache::CacheOutcome::Hit,
                        crate::resolved_config_cache::CacheReason::Ready,
                        entry_bytes,
                        0,
                    );
                    return Ok(value);
                }
                crate::resolved_config_cache::emit_metric(
                    key.namespace,
                    crate::resolved_config_cache::CacheOutcome::Eviction,
                    crate::resolved_config_cache::CacheReason::StaleProof,
                    entry_bytes,
                    0,
                );
                execution_control_cache().discard_if_same(&key, &value);
            }
            crate::resolved_config_cache::Lookup::Wait { pending } => {
                let wait_started = Instant::now();
                let Some(value) = pending.wait().await.map_err(|error| {
                    anyhow::Error::new(crate::dispatch_error::DispatchError::Shared(error))
                })?
                else {
                    retries = retries.saturating_add(1);
                    if retries >= 3 {
                        anyhow::bail!(
                            "execution control authority changed repeatedly while waiting"
                        );
                    }
                    continue;
                };
                if execution_control_snapshot_is_current(
                    &value,
                    roots,
                    node_config_root,
                    trusted_signers,
                    project_materialization,
                )? {
                    crate::resolved_config_cache::emit_metric(
                        key.namespace,
                        crate::resolved_config_cache::CacheOutcome::Hit,
                        crate::resolved_config_cache::CacheReason::SingleFlight,
                        0,
                        wait_started.elapsed().as_millis().min(u64::MAX as u128) as u64,
                    );
                    return Ok(value);
                }
                crate::resolved_config_cache::emit_metric(
                    key.namespace,
                    crate::resolved_config_cache::CacheOutcome::Eviction,
                    crate::resolved_config_cache::CacheReason::StaleProof,
                    0,
                    wait_started.elapsed().as_millis().min(u64::MAX as u128) as u64,
                );
                execution_control_cache().discard_if_same(&key, &value);
            }
            crate::resolved_config_cache::Lookup::Build(fill) => {
                let load_roots = roots.clone();
                let load_item_ref = item_ref.clone();
                let load_parsers = request_snapshot.parser_dispatcher.clone();
                let load_kinds = engine.kinds.clone();
                let load_trust = request_snapshot.trust_store.clone();
                let load_project_materialization = project_materialization.cloned();
                let load_node_config_root = node_config_root.map(Path::to_path_buf);
                let load_trusted_signers = trusted_signers.to_vec();
                let load_runtime_limits = runtime_limits.clone();
                let loaded = tokio::task::spawn_blocking(move || {
                    let policy = ryeos_engine::execution_policy::ExecutionPolicyResolver::new(
                        ryeos_engine::config_loading::ConfigLoadContext {
                            roots: &load_roots,
                            parsers: &load_parsers,
                            kinds: &load_kinds,
                            trust_store: &load_trust,
                            project_authority: load_project_materialization.as_ref().map(
                                |materialization| {
                                    (
                                        materialization.path(),
                                        materialization
                                            as &dyn ryeos_engine::project_content::AuthoritativeProjectContent,
                                    )
                                },
                            ),
                        },
                    )
                    .resolve_for_item(&load_item_ref)?;
                    let limits = load_limits_snapshot_under_current_authority(
                        &load_roots,
                        load_node_config_root.as_deref(),
                        &load_trusted_signers,
                        load_project_materialization.as_ref(),
                        &load_runtime_limits,
                    )?;
                    Ok::<_, anyhow::Error>(ExecutionControlSnapshot { policy, limits })
                })
                .await
                .map_err(|error| {
                    anyhow::anyhow!("execution control snapshot worker failed: {error}")
                })
                .and_then(|result| result);
                let snapshot = match loaded {
                    Ok(snapshot) => snapshot,
                    Err(error) => {
                        let error =
                            fill.fail(crate::dispatch_error::DispatchError::Internal(error));
                        return Err(anyhow::Error::new(
                            crate::dispatch_error::DispatchError::Shared(error),
                        ));
                    }
                };
                let snapshot_is_current = match execution_control_snapshot_is_current(
                    &snapshot,
                    roots,
                    node_config_root,
                    trusted_signers,
                    project_materialization,
                ) {
                    Ok(current) => current,
                    Err(error) => {
                        let error =
                            fill.fail(crate::dispatch_error::DispatchError::Internal(error));
                        return Err(anyhow::Error::new(
                            crate::dispatch_error::DispatchError::Shared(error),
                        ));
                    }
                };
                if !snapshot_is_current {
                    retries = retries.saturating_add(1);
                    if retries >= 3 {
                        let error = fill.fail(crate::dispatch_error::DispatchError::Internal(
                            anyhow::anyhow!(
                                "execution control authority changed repeatedly while loading"
                            ),
                        ));
                        return Err(anyhow::Error::new(
                            crate::dispatch_error::DispatchError::Shared(error),
                        ));
                    }
                    fill.cancel();
                    continue;
                }
                let estimated_bytes = snapshot.estimated_bytes();
                crate::resolved_config_cache::emit_metric(
                    key.namespace,
                    crate::resolved_config_cache::CacheOutcome::Miss,
                    crate::resolved_config_cache::CacheReason::Cold,
                    estimated_bytes,
                    0,
                );
                return Ok(fill.complete(snapshot, estimated_bytes));
            }
            crate::resolved_config_cache::Lookup::Bypass => {
                crate::resolved_config_cache::emit_metric(
                    key.namespace,
                    crate::resolved_config_cache::CacheOutcome::Bypass,
                    crate::resolved_config_cache::CacheReason::PendingCapacity,
                    0,
                    0,
                );
                let policy = ryeos_engine::execution_policy::ExecutionPolicyResolver::new(
                    ryeos_engine::config_loading::ConfigLoadContext {
                        roots,
                        parsers: &request_snapshot.parser_dispatcher,
                        kinds: &engine.kinds,
                        trust_store: &request_snapshot.trust_store,
                        project_authority: project_materialization.map(|materialization| {
                            (
                                materialization.path(),
                                materialization
                                    as &dyn ryeos_engine::project_content::AuthoritativeProjectContent,
                            )
                        }),
                    },
                )
                .resolve_for_item(item_ref)?;
                let limits = load_limits_snapshot_under_current_authority(
                    roots,
                    node_config_root,
                    trusted_signers,
                    project_materialization,
                    runtime_limits,
                )?;
                let snapshot = Arc::new(ExecutionControlSnapshot { policy, limits });
                if execution_control_snapshot_is_current(
                    &snapshot,
                    roots,
                    node_config_root,
                    trusted_signers,
                    project_materialization,
                )? {
                    return Ok(snapshot);
                }
            }
        }
        retries = retries.saturating_add(1);
        if retries >= 3 {
            anyhow::bail!("execution control authority changed repeatedly while loading");
        }
    }
}

/// The stop policy a managed launch records at attachment. A policy already
/// on the row is kept: a same-node continuation seeds its source's policy and
/// a same-thread relaunch keeps its own. A row without one (a fresh launch,
/// or a remote handoff successor, whose seed carries no node-local policy)
/// records what this node's signed execution config resolves.
fn attach_stop_policy(
    recorded: Option<ryeos_engine::contracts::CancellationMode>,
    resolved: &ryeos_engine::execution_policy::ResolvedExecutionPolicy,
) -> ryeos_engine::contracts::CancellationMode {
    recorded.unwrap_or_else(|| resolved.stop_policy())
}

pub struct NativeLaunchResult {
    pub thread: Value,
    pub result: Value,
    /// Daemon-owned durable dispatch evidence. Present for an executed or
    /// replayed awaited managed effect; ordinary managed launches remain None.
    pub dispatch: Option<ryeos_runtime::callback_contract::RuntimeDispatchEvidence>,
    /// Exact terminal project generation committed by the authoritative
    /// thread finalization. `None` when terminal policy publishes no project
    /// generation, including projectless and discard execution.
    pub result_project_snapshot_hash: Option<String>,
}

/// Spawn gate for a resolved launch: the root, every ancestor and every
/// referenced item must come from a space and carry a trust class its own
/// kind admits under current node policy, and the folded class may never be
/// unsigned. A referenced item reaches the launch's context, so it is held to
/// the same lists as a launch root of its kind (operator admission included).
/// Refusals stay typed launch-policy errors all the way to the HTTP boundary.
pub(crate) fn enforce_effective_trust(
    kinds: &ryeos_engine::kind_registry::KindRegistry,
    node_policy: &ryeos_node_runtime::node_policy::NodePolicySnapshot,
    resolution: &ryeos_engine::resolution::ResolutionOutput,
    item_ref: &str,
    kind: &str,
) -> std::result::Result<(), DispatchError> {
    use super::launch_trust_gate::{LaunchTrustPosition, LaunchTrustSubject, enforce_launch_trust};
    enforce_launch_trust(
        kinds,
        node_policy,
        LaunchTrustSubject {
            item_ref,
            kind,
            space: resolution.root.source_space,
            class: resolution.root.trust_class,
            position: LaunchTrustPosition::Root,
        },
        None,
    )?;
    let ancestors = resolution
        .ancestors
        .iter()
        .map(|item| (item, LaunchTrustPosition::Ancestor(&item.resolved_ref)));
    let references = resolution
        .referenced_items
        .iter()
        .map(|item| (item, LaunchTrustPosition::Reference(&item.resolved_ref)));
    for (item, position) in ancestors.chain(references) {
        let item_kind = ryeos_engine::canonical_ref::CanonicalRef::parse(&item.resolved_ref)
            .map_err(|error| {
                DispatchError::InvalidRef(item.resolved_ref.clone(), error.to_string())
            })?
            .kind;
        enforce_launch_trust(
            kinds,
            node_policy,
            LaunchTrustSubject {
                item_ref: &item.resolved_ref,
                kind: &item_kind,
                space: item.source_space,
                class: item.trust_class,
                position,
            },
            None,
        )?;
    }
    refuse_unsigned_effective_trust(resolution.effective_trust_class, item_ref, kind)
}

/// Refuse an unsigned folded trust class. This is the whole check only where
/// nothing is launched (read-only projections); every launch path uses
/// [`enforce_effective_trust`].
pub(crate) fn refuse_unsigned_effective_trust(
    trust_class: ryeos_engine::resolution::TrustClass,
    item_ref: &str,
    kind: &str,
) -> std::result::Result<(), DispatchError> {
    if matches!(trust_class, ryeos_engine::resolution::TrustClass::Unsigned) {
        return Err(effective_trust_unsigned_error(item_ref, kind));
    }
    Ok(())
}

/// The typed refusal for an unsigned root, ancestor or folded reference.
pub(crate) fn effective_trust_unsigned_error(item_ref: &str, kind: &str) -> DispatchError {
    DispatchError::LaunchPolicyForbidden {
        code: "effective_trust_unsigned".to_owned(),
        message: format!(
            "refusing to launch `{item_ref}` ({kind}): its root, an ancestor or a referenced item \
             is unsigned; unsigned work is never admitted"
        ),
        binding: None,
    }
}

/// Conventional name of the launcher-facing capability list inside
/// `KindComposedView::policy_facts`. Kinds wire this name through
/// their `composer_config.policy_facts[].name` so the launcher reads
/// caps without naming the underlying field path. Adding a new
/// policy fact = adding a new constant here AND a matching
/// `policy_facts` entry in the kind schema; no engine algorithm
/// change required.
pub const POLICY_FACT_EFFECTIVE_CAPS: &str = "effective_caps";

/// Derive effective capabilities from the composed view by reading
/// the conventional `effective_caps` policy fact. Kinds without a
/// permission model leave the fact unset → empty caps (deny-all),
/// which is the correct posture for kinds the launcher should never
/// be granting tool access on its behalf.
pub(crate) fn derive_effective_caps(
    composed: &ryeos_engine::resolution::KindComposedView,
) -> Vec<String> {
    composed.policy_fact_string_seq(POLICY_FACT_EFFECTIVE_CAPS)
}

fn admitted_hook_dispatch_authorizations(
    plan: &ryeos_engine::hooks::EffectiveHookPlan,
) -> Result<Vec<HookDispatchAuthorization>> {
    plan.validate().map_err(|error| anyhow::anyhow!(error))?;
    let mut authorizations = Vec::new();
    for (layer, body) in plan.iter_layers() {
        for hook in &body.hooks {
            let contract = plan.event_contracts.get(&hook.event).ok_or_else(|| {
                anyhow::anyhow!("hook `{}` has no captured event contract", hook.id)
            })?;
            authorizations.push(HookDispatchAuthorization {
                owner_kind: plan.owner_kind.clone(),
                hook_id: hook.id.clone(),
                event: hook.event.clone(),
                layer,
                result_mode: hook.result,
                context_contract: contract.context_contract.clone(),
                dispatch_caps: body.dispatch_caps.clone(),
            });
        }
    }
    Ok(authorizations)
}

fn admitted_effect_dispatch_authorizations(
    resolution: &ryeos_engine::resolution::ResolutionOutput,
    effective_definition_digest: &str,
) -> Result<Vec<ryeos_effect_contract::AdmittedEffectAuthorization>> {
    let Some(value) = resolution
        .composed
        .derived
        .get(ryeos_effect_contract::EFFECT_AUTHORIZATIONS_DERIVED_KEY)
    else {
        return Ok(Vec::new());
    };
    let projections = serde_json::from_value::<
        Vec<ryeos_effect_contract::EffectAuthorizationProjection>,
    >(value.clone())
    .context("decode admitted effect authorization projections")?;
    ryeos_effect_contract::validate_authorization_projections(&projections)?;
    projections
        .into_iter()
        .map(|projection| {
            let authorization = ryeos_effect_contract::AdmittedEffectAuthorization {
                authorization_id: projection.authorization_id,
                source_definition_ref: resolution.root.resolved_ref.clone(),
                source_effective_definition_digest: effective_definition_digest.to_string(),
                policy_digest: projection.policy_digest,
                action_contract_digest: projection.action_contract_digest,
                class: projection.class,
            };
            authorization.validate()?;
            Ok(authorization)
        })
        .collect()
}

/// How a managed runtime launch should treat checkpoint state. One axis (distinct
/// from `reconcile::ResumeKind`, which is the dispatch route). Encoding the three
/// legal cases as an enum makes the illegal "both machine-continuation AND
/// same-thread" state unrepresentable.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckpointResumeMode {
    /// Fresh launch / operator follow-up: cold start, no resume env.
    None,
    /// Autonomous machine continuation successor: copy the PREDECESSOR's
    /// checkpoint into this (new) thread's dir, then inject `RYEOS_RESUME=1`.
    MachineContinuation,
    /// Same-thread crash recovery: resume from this thread's OWN checkpoint
    /// (already in its dir — no copy), then inject `RYEOS_RESUME=1`.
    SameThread,
    /// Machine continuation whose state was restored by an authoritative layer
    /// above the managed runtime. Cold-start the runtime without copying its
    /// predecessor checkpoint or injecting `RYEOS_RESUME=1`.
    ExternallyRestoredContinuation,
}

impl CheckpointResumeMode {
    fn injects_resume_env(self) -> bool {
        matches!(self, Self::MachineContinuation | Self::SameThread)
    }

    fn copies_predecessor_checkpoint(self) -> bool {
        matches!(self, Self::MachineContinuation)
    }
}

/// A runtime that replays its chain events on continuation (directive) writes
/// no native checkpoint, so its machine successor cold-starts: copying a
/// checkpoint that was never written would fail the launch, and
/// `RYEOS_RESUME=1` would make it replay its own empty thread as a crash
/// recovery instead of its predecessor.
fn effective_checkpoint_resume_mode(
    mode: CheckpointResumeMode,
    replay_continuation: bool,
) -> CheckpointResumeMode {
    if replay_continuation && mode == CheckpointResumeMode::MachineContinuation {
        CheckpointResumeMode::ExternallyRestoredContinuation
    } else {
        mode
    }
}

fn machine_continuation_checkpoint_resume_mode(
    metadata: &ryeos_app::launch_metadata::RuntimeLaunchMetadata,
    successor_thread_id: &str,
) -> Result<CheckpointResumeMode, BuildAndLaunchError> {
    match metadata.continuation_runtime_bootstrap {
        Some(
            ryeos_app::launch_metadata::ContinuationRuntimeBootstrap::PredecessorNativeCheckpoint,
        ) => Ok(CheckpointResumeMode::MachineContinuation),
        Some(ryeos_app::launch_metadata::ContinuationRuntimeBootstrap::ExternallyRestoredState) => {
            Ok(CheckpointResumeMode::ExternallyRestoredContinuation)
        }
        None => Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
            "machine continuation {successor_thread_id} has no durable runtime-state bootstrap"
        ))),
    }
}

/// How first admission reconciles freshly resolved capability sources, plus any
/// extra equality assertion a recovery caller carries. Once an admitted capsule
/// exists, its exact capability closure wins and live sources are never reopened.
#[derive(Clone, Copy)]
pub enum CapabilityPolicy<'a> {
    /// Root admission: a thread never holds capability its caller did not lend.
    /// Every composed *declared* cap (the item's own `requires.capabilities.declared`
    /// plus its `extends` ancestors) must be covered by `caller_scopes`; the
    /// thread then runs with exactly `declared ∪ runtime_manifest` — never the
    /// caller's full scopes. Manifest runtime authority is minted from the signed
    /// bundle manifest and needs no caller coverage. Recovery/continuation
    /// instead preserves the admitted capsule verbatim.
    RootAdmission { caller_scopes: &'a [String] },
    /// Continuation / native-resume: the live composed caps MUST equal the caps
    /// the predecessor captured (no silent privilege drift); run with them.
    ExactPinned(&'a [String]),
    /// Detached follow child: source-aware bounding against the parent's
    /// authority. Each child-*declared* (caller-delegated) grant must be implied
    /// by `parent_effective_caps` and is kept at the child's own exact shape;
    /// child-owned *manifest runtime* authority is preserved verbatim (the parent
    /// need not hold it); and the parent must imply the child's execute cap
    /// (admission). A follow child is a delegated deputy of the parent, so it may
    /// never hold delegated authority the parent lacks — but it keeps the runtime
    /// authority its own signed manifest grants.
    FollowChildHybrid { parent_effective_caps: &'a [String] },
}

/// Union the two live cap sources into the single set a non-source-aware policy
/// reasons over (sorted + de-duplicated).
fn union_cap_sources(declared: Vec<String>, runtime_manifest: Vec<String>) -> Vec<String> {
    declared
        .into_iter()
        .chain(runtime_manifest)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// The scopes a principal lends to the work it launches: a local principal's
/// grant scopes, or a delegated principal's delegated scopes.
pub fn principal_caller_scopes(
    principal: &ryeos_engine::contracts::EffectivePrincipal,
) -> &[String] {
    match principal {
        ryeos_engine::contracts::EffectivePrincipal::Local(principal) => &principal.scopes,
        ryeos_engine::contracts::EffectivePrincipal::Delegated(principal) => {
            &principal.delegated_scopes
        }
    }
}

/// The covering authority recorded on a thread: the acting principal plus the
/// digest of the authorized-key grant it authenticated under (`None` for a
/// caller that is not grant-backed). Scheduled fires carry the grant hash their
/// schedule pinned through the same handler context.
pub fn covering_authority_for(
    acting_principal: &str,
    handler_context: Option<&ryeos_app::handler_context::HandlerContext>,
) -> ryeos_app::launch_metadata::CoveringAuthority {
    ryeos_app::launch_metadata::CoveringAuthority {
        principal: acting_principal.to_owned(),
        grant_digest: handler_context
            .and_then(|context| context.authenticated_grant_authority.as_ref())
            .map(|authority| authority.principal_grant_hash.clone()),
    }
}

/// Record the covering authority on a root launch's metadata unless it already
/// carries one: a continuation keeps the authority that covered its seed, and a
/// fresh root records its caller. Every launch driver must pass through this so
/// that revoking an authorized-key grant can find the live threads it covered.
pub(crate) fn with_root_covering_authority(
    metadata: ryeos_app::launch_metadata::RuntimeLaunchMetadata,
    acting_principal: &str,
    handler_context: Option<&ryeos_app::handler_context::HandlerContext>,
) -> ryeos_app::launch_metadata::RuntimeLaunchMetadata {
    if metadata.covering_authority.is_some() {
        return metadata;
    }
    metadata.with_covering_authority(covering_authority_for(acting_principal, handler_context))
}

/// Typed 403 refusal naming the item, the caller, every uncovered cap, and the cure.
fn caller_capability_not_covered_error(
    item_ref: &str,
    caller_principal: &str,
    uncovered: &[String],
) -> DispatchError {
    let caps = uncovered
        .iter()
        .map(|cap| format!("`{cap}`"))
        .collect::<Vec<_>>()
        .join(", ");
    DispatchError::LaunchPolicyForbidden {
        code: "caller_capability_not_covered".to_owned(),
        message: format!(
            "caller `{caller_principal}` does not hold every capability `{item_ref}` declares: \
             uncovered {caps}. A thread never holds authority its caller did not lend; \
             grant the caller {caps} (a route principal holds what its signed route lists under \
             `authority.capabilities`, within its bundle manifest's \
             `runtime_authority.route_capabilities`; a schedule holds its registered \
             `capabilities`), or narrow the item's `requires.capabilities.declared`"
        ),
        binding: None,
    }
}

/// Judge each ref binding's execute capability by the one check of the
/// acting key's live grant, at the owner the launch runs as. A refusal names
/// the binding under `ref_binding_unauthorized`.
fn admit_ref_binding_capabilities(
    params: &BuildAndLaunchParams<'_>,
    thread_id: &str,
    principal_capabilities: &[String],
    prepared: &super::launch_preparation::PreparedRuntimeLaunch,
) -> Result<(), BuildAndLaunchError> {
    for (name, record) in &prepared.binding_records {
        let canonical = ryeos_engine::canonical_ref::CanonicalRef::parse(&record.canonical_ref)
            .map_err(|error| {
                BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "ref binding `{name}` records a ref that does not parse: {error}"
                ))
            })?;
        let required = ryeos_runtime::authorizer::canonical_cap(
            &canonical.kind,
            &canonical.bare_id,
            "execute",
        );
        ryeos_app::launch_authority::admit_launch_capabilities(
            params.state,
            params.acting_principal,
            params.handler_context,
            &[thread_id],
            std::slice::from_ref(&required),
            principal_capabilities,
        )
        .map_err(|refusal| match refusal {
            ryeos_app::launch_authority::LaunchRefusal::Refused { code, message } => {
                BuildAndLaunchError::LaunchPreparation(Box::new(
                    DispatchError::LaunchPolicyForbidden {
                        code: "ref_binding_unauthorized".to_owned(),
                        message: format!(
                            "ref binding `{name}` is not authorized: {code}: {message}"
                        ),
                        binding: Some(name.clone()),
                    },
                ))
            }
            ryeos_app::launch_authority::LaunchRefusal::Unavailable(reason) => {
                BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "judge ref binding `{name}`: {reason}"
                ))
            }
        })?;
    }
    Ok(())
}

/// The launch gate shared by both spawn families and method threads: the one
/// check of the acting key's live grant over the inputs the path built with
/// [`ryeos_app::launch_authority::LaunchInputs::for_launch`] (the launch's
/// delegated capabilities, without the runtime authority a signed manifest
/// mints, and the launched item's own execute capability), for every key. A
/// refusal is a typed launch-policy refusal, so the thread ends with the
/// check's code before any process contact.
pub(crate) fn admit_launch_gate(
    state: &AppState,
    launch: &ryeos_app::launch_authority::LaunchInputs,
    item_ref: &str,
) -> Result<(), BuildAndLaunchError> {
    ryeos_app::launch_authority::admit_launch(state, launch).map_err(|refusal| match refusal {
        ryeos_app::launch_authority::LaunchRefusal::Refused { code, message } => {
            BuildAndLaunchError::LaunchPreparation(Box::new(DispatchError::LaunchPolicyForbidden {
                code: code.to_owned(),
                message: format!("launch of `{item_ref}` refused: {message}"),
                binding: None,
            }))
        }
        ryeos_app::launch_authority::LaunchRefusal::Unavailable(reason) => {
            BuildAndLaunchError::Internal(anyhow::anyhow!("launch authority unavailable: {reason}"))
        }
    })
}

fn caller_capability_not_covered(
    item_ref: &str,
    caller_principal: &str,
    uncovered: &[String],
) -> BuildAndLaunchError {
    BuildAndLaunchError::LaunchPreparation(Box::new(caller_capability_not_covered_error(
        item_ref,
        caller_principal,
        uncovered,
    )))
}

/// Refuse, before any thread exists, a root launch whose caller does not cover
/// every capability the composed item declares: the same judgement root
/// admission makes at launch, run on the exact admitted resolution so a
/// synchronous caller learns of the refusal instead of an accepted-then-failed
/// thread. Reserved or malformed declarations are refused here as launch
/// would refuse them.
pub fn preflight_root_caller_coverage(
    composed: &ryeos_engine::resolution::KindComposedView,
    caller_scopes: &[String],
    caller_principal: &str,
    item_ref: &str,
) -> Result<(), DispatchError> {
    require_declared_caps_covered(
        derive_effective_caps(composed),
        caller_scopes,
        caller_principal,
        item_ref,
    )
}

/// Refuse unless `caller_scopes` cover every cap in `declared` (an item's
/// composed `requires.capabilities.declared`). Reserved and malformed
/// declarations are refused as launch refuses them.
pub fn require_declared_caps_covered(
    declared: Vec<String>,
    caller_scopes: &[String],
    caller_principal: &str,
    item_ref: &str,
) -> Result<(), DispatchError> {
    ryeos_bundle::runtime_authority::reject_disallowed_composed_grants(&declared).map_err(
        |error| DispatchError::CapabilityRejected {
            reason: error.to_string(),
        },
    )?;
    let uncovered = uncovered_by_caller(caller_scopes, &declared);
    if uncovered.is_empty() {
        return Ok(());
    }
    Err(caller_capability_not_covered_error(
        item_ref,
        caller_principal,
        &uncovered,
    ))
}

/// The capabilities the composed item at `item_ref` declares, resolved from the
/// engine without a launch. This is the declaration root admission will judge,
/// read for callers that must refuse a mismatch before the launch exists (a
/// schedule registration).
pub fn composed_declared_caps(
    engine: &ryeos_engine::engine::Engine,
    plan_context: &ryeos_engine::contracts::PlanContext,
    item_ref: &ryeos_engine::canonical_ref::CanonicalRef,
    materialized_project_root: Option<PathBuf>,
) -> Result<Vec<String>, ryeos_engine::error::EngineError> {
    let resolved = engine.resolve(plan_context, item_ref)?;
    let attestation = engine.verify_attested(plan_context, resolved)?;
    let closure = engine.resolve_verified_resolution_closure(
        plan_context,
        &attestation,
        materialized_project_root,
    )?;
    let (resolution, _, _) = closure.into_parts();
    Ok(derive_effective_caps(&resolution.composed))
}

/// Every cap in `caps` that no caller scope covers, sorted and de-duplicated.
fn uncovered_by_caller<'c>(
    caller_scopes: &[String],
    caps: impl IntoIterator<Item = &'c String>,
) -> Vec<String> {
    caps.into_iter()
        .filter(|cap| {
            !caller_scopes
                .iter()
                .any(|scope| ryeos_state::capability::pattern_covers(scope, cap))
        })
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// Root admission: refuse unless the caller covers every declared cap, then run
/// with exactly `declared ∪ runtime_manifest` (see [`CapabilityPolicy::RootAdmission`]).
fn apply_root_admission(
    caller_scopes: &[String],
    caller_principal: &str,
    declared: Vec<String>,
    runtime_manifest: Vec<String>,
    item_ref: &str,
) -> Result<Vec<String>, BuildAndLaunchError> {
    let uncovered = uncovered_by_caller(caller_scopes, &declared);
    if !uncovered.is_empty() {
        return Err(caller_capability_not_covered(
            item_ref,
            caller_principal,
            &uncovered,
        ));
    }
    // A state home opens only for a caller whose own grant carries the `use`
    // capability of that namespace; the minted access cap is the item's side.
    for cap in &runtime_manifest {
        if let Some((bundle_id, namespace, _)) =
            ryeos_bundle::runtime_authority::parse_bundle_state_access_cap(cap)
        {
            ryeos_app::bundle_state_home::authorize_caller(
                caller_scopes,
                &bundle_id,
                &namespace,
                caller_principal,
            )
            .map_err(state_home_launch_error)?;
        }
    }
    Ok(union_cap_sources(declared, runtime_manifest))
}

/// Map a state home refusal onto the typed launch refusal carrying its code.
fn state_home_launch_error(
    refusal: ryeos_bundle::runtime_authority::StateHomeRefusal,
) -> BuildAndLaunchError {
    BuildAndLaunchError::LaunchPreparation(Box::new(state_home_dispatch_error(&refusal)))
}

/// The typed dispatch refusal for a state home refusal: its code, its message
/// naming the fix, and the class a caller maps to a status.
pub(crate) fn state_home_dispatch_error(
    refusal: &ryeos_bundle::runtime_authority::StateHomeRefusal,
) -> DispatchError {
    use ryeos_bundle::runtime_authority::StateHomeRefusal;

    let code = refusal.code().to_owned();
    let message = refusal.to_string();
    let prepared = |classification: &str| DispatchError::LaunchPreparationFailed {
        code: code.clone(),
        message: message.clone(),
        classification: classification.to_owned(),
        binding: None,
        details: Box::default(),
    };
    match refusal {
        StateHomeRefusal::Undeclared { .. } => prepared("configuration"),
        StateHomeRefusal::NamespaceInvalid { .. } => prepared("caller"),
        StateHomeRefusal::NamespaceDenied { .. } => DispatchError::LaunchPolicyForbidden {
            code,
            message,
            binding: None,
        },
        StateHomeRefusal::Unavailable { .. } => prepared("unavailable"),
    }
}

/// Open the one bundle state namespace a launch's sealed capabilities name.
fn open_launch_bundle_state_home(
    state: &AppState,
    engine: &ryeos_engine::engine::Engine,
    effective_caps: &[String],
) -> Result<Option<ryeos_engine::isolation::IsolationBundleStateHome>, BuildAndLaunchError> {
    ryeos_app::bundle_state_home::open_for_sealed_caps(
        &state.config.app_root,
        &state.identity,
        &engine.registered_bundle_generation_fingerprint(),
        effective_caps,
    )
    .map_err(state_home_launch_error)
}

/// Operator follow-up gate: the sender must cover every sealed cap the
/// follow-up will run with. Caps in the manifest runtime-authority namespace
/// are minted from the signed bundle manifest (a composed item can never
/// declare them), so they need no sender coverage.
fn require_sender_covers_sealed_caps(
    sender: &ryeos_engine::contracts::EffectivePrincipal,
    sealed_caps: &[String],
    item_ref: &str,
) -> Result<(), BuildAndLaunchError> {
    let uncovered = uncovered_by_caller(
        principal_caller_scopes(sender),
        sealed_caps.iter().filter(|cap| {
            !ryeos_bundle::runtime_authority::composed_grant_overlaps_manifest_runtime_authority(
                cap,
            )
        }),
    );
    if uncovered.is_empty() {
        return Ok(());
    }
    let sender_fingerprint = match sender {
        ryeos_engine::contracts::EffectivePrincipal::Local(principal) => {
            principal.fingerprint.as_str()
        }
        ryeos_engine::contracts::EffectivePrincipal::Delegated(principal) => {
            principal.caller_fingerprint.as_str()
        }
    };
    Err(caller_capability_not_covered(
        item_ref,
        sender_fingerprint,
        &uncovered,
    ))
}

/// Apply a [`CapabilityPolicy`] to the freshly-resolved cap sources, returning the
/// caps the launch should actually run with (callback token + envelope + launch
/// metadata all consume the result).
fn apply_capability_policy(
    declared: Vec<String>,
    runtime_manifest: Vec<String>,
    policy: CapabilityPolicy<'_>,
    item_ref: &str,
    caller_principal: &str,
) -> Result<Vec<String>, BuildAndLaunchError> {
    match policy {
        CapabilityPolicy::RootAdmission { caller_scopes } => apply_root_admission(
            caller_scopes,
            caller_principal,
            declared,
            runtime_manifest,
            item_ref,
        ),
        CapabilityPolicy::ExactPinned(captured) => {
            let composed = union_cap_sources(declared, runtime_manifest);
            let recomputed: BTreeSet<&str> = composed.iter().map(String::as_str).collect();
            let captured_set: BTreeSet<&str> = captured.iter().map(String::as_str).collect();
            if recomputed != captured_set {
                return Err(BuildAndLaunchError::CapabilityRejected {
                    reason: format!(
                        "continuation capability drift for `{item_ref}`: the live item resolves \
                         to a different capability set than the predecessor captured — refusing \
                         to launch with changed authority (snapshot-pinned continuation not yet \
                         implemented)"
                    ),
                });
            }
            Ok(composed)
        }
        CapabilityPolicy::FollowChildHybrid {
            parent_effective_caps,
        } => apply_follow_child_hybrid(
            parent_effective_caps,
            declared,
            runtime_manifest,
            item_ref,
            caller_principal,
        ),
    }
}

/// Recover the exact capability closure sealed at first admission.
///
/// `ExactPinned` is an additional consistency assertion supplied by native
/// resume/continuation metadata. `RootAdmission` and `FollowChildHybrid`
/// have already been evaluated before the capsule was persisted, so replaying
/// either policy would re-enter mutable item/manifest authority and is
/// deliberately forbidden.
fn recover_admitted_effective_caps(
    admitted: &[String],
    policy: CapabilityPolicy<'_>,
    item_ref: &str,
) -> Result<Vec<String>, BuildAndLaunchError> {
    if let CapabilityPolicy::ExactPinned(captured) = policy {
        let admitted_set: BTreeSet<&str> = admitted.iter().map(String::as_str).collect();
        let captured_set: BTreeSet<&str> = captured.iter().map(String::as_str).collect();
        if admitted_set != captured_set {
            return Err(BuildAndLaunchError::CapabilityRejected {
                reason: format!(
                    "recovery capability identity for `{item_ref}` differs from its admitted \
                     execution capsule"
                ),
            });
        }
    }
    Ok(admitted.to_vec())
}

/// Source-aware capability bounding for a detached follow child (see
/// [`CapabilityPolicy::FollowChildHybrid`]).
///
/// Parent coverage uses conservative capability-pattern containment: a parent
/// `ryeos.execute.tool.*` covers a child-declared
/// `ryeos.execute.tool.echo`, but the child keeps its own exact `tool.echo`
/// shape — the parent's wildcard is never copied onto the child.
fn apply_follow_child_hybrid(
    parent_effective_caps: &[String],
    declared: Vec<String>,
    runtime_manifest: Vec<String>,
    item_ref: &str,
    caller_principal: &str,
) -> Result<Vec<String>, BuildAndLaunchError> {
    let mut effective: BTreeSet<String> = BTreeSet::new();

    // Delegated authority: every child-declared grant must be covered by the
    // parent, judged by the same check, and refused with the same typed code
    // and message, as a root launch whose caller lacks it. A kept grant stays
    // at the child's exact shape (never widened to the parent's wildcard).
    let uncovered = uncovered_by_caller(parent_effective_caps, &declared);
    if !uncovered.is_empty() {
        return Err(caller_capability_not_covered(
            item_ref,
            caller_principal,
            &uncovered,
        ));
    }
    effective.extend(declared);

    // A state home is the exception: it was opened for the parent's caller, and
    // a follow child has no caller of its own to present the `use` cap. The
    // child may keep only a namespace the parent itself already held.
    for cap in &runtime_manifest {
        if let Some((bundle_id, namespace, _)) =
            ryeos_bundle::runtime_authority::parse_bundle_state_access_cap(cap)
            && !parent_effective_caps.contains(cap)
        {
            return Err(state_home_launch_error(
                ryeos_bundle::runtime_authority::StateHomeRefusal::NamespaceDenied {
                    bundle_id,
                    namespace,
                    caller: "the follow child's parent launch".to_owned(),
                },
            ));
        }
    }

    // Child-owned manifest runtime authority (bundle-events / runtime-vault),
    // minted from the child's OWN signed manifest, is preserved verbatim — the
    // parent need not (and usually does not) hold it.
    effective.extend(runtime_manifest);

    Ok(effective.into_iter().collect())
}

pub struct BuildAndLaunchParams<'a> {
    pub state: &'a AppState,
    pub lifecycle_authority: ryeos_state::objects::ExecutionLifecycleAuthority,
    /// Optional request-local daemon timing trace. Observability only: this is
    /// neither persisted nor part of launch authority.
    pub launch_timings: Option<ryeos_app::launch_stage_timings::LaunchStageTimings>,
    /// The serving runtime's canonical ref (`runtime:<name>`) for a managed
    /// runtime-registry launch (directive / graph); `None` for direct subprocess
    /// launches. Persisted into the `ResumeContext` so a continuation successor
    /// reattaches the same runtime identity rather than re-resolving the default.
    pub runtime_ref: Option<&'a str>,
    pub acting_principal: &'a str,
    /// Exact ingress-authenticated handler authority when one admitted this
    /// execution. Absence remains absence across recovery and callbacks.
    pub handler_context: Option<&'a ryeos_app::handler_context::HandlerContext>,
    pub resolved: &'a ResolvedExecutionRequest,
    pub project_path: &'a Path,
    pub provenance: &'a ryeos_app::execution_provenance::ExecutionProvenance,
    pub parameters: &'a Value,
    pub metadata_required_secrets: &'a [String],
    pub pre_minted_thread_id: Option<&'a str>,
    /// Thread facets committed with a fresh root thread as its first events.
    pub initial_facets: std::collections::BTreeMap<String, String>,
    /// Chained-resume turn (see `DispatchRequest::previous_thread_id`).
    pub previous_thread_id: Option<&'a str>,
    /// Trusted parent execution context carried out-of-band from schema-driven
    /// dispatch. Present for callback-dispatched child launches; absent for
    /// roots and same-braid continuations.
    pub parent_execution_context: Option<&'a crate::dispatch::ParentExecutionContext>,
    /// Exact effect grant selected from the signed caller Graph capability.
    /// Public/root callers cannot populate this authority.
    pub effect_authority: Option<&'a ryeos_effect_contract::PreparedEffectDispatchAuthority>,
    /// Machine continuation: fold the chain and resume with NO new stimulus.
    /// `false` for fresh launches and operator follow-ups (which inject their
    /// `parameters` as the opening stimulus); `true` only for an autonomous
    /// limit-cutoff successor, whose `parameters` are the source's originals and
    /// are already in the folded chain.
    pub suppress_stimulus: bool,
    /// How the run-half reconciles the freshly-resolved caps against any captured
    /// authority — see [`CapabilityPolicy`].
    pub capability_policy: CapabilityPolicy<'a>,
    /// How this managed launch treats checkpoint state — see
    /// [`CheckpointResumeMode`]. Drives `RYEOS_RESUME=1` injection and predecessor
    /// copy-forward, and only for replay-aware (`native_resume`) kinds.
    pub checkpoint_resume_mode: CheckpointResumeMode,
    /// Exact checkpoint directory retained across daemon-owned preparation
    /// such as follow-result splicing. When present, launch verifies that the
    /// namespace still names this inode and continues with this authority.
    pub pre_pinned_checkpoint_authority: Option<Arc<lillux::PinnedDirectory>>,
    /// A machine continuation uses `resume_attempts` to bound the pre-attach
    /// auto-launch window. Once its new process is durably attached, that
    /// budget has completed its job and must be cleared before the successor's
    /// independent same-thread crash-recovery policy takes ownership.
    ///
    /// This is launch-protocol state, not item-kind behavior. Fresh roots,
    /// operator/follow launches, and same-thread native resumes leave it false.
    pub rearm_native_resume_budget_after_attach: bool,
    /// Optional acknowledgement seam for launch surfaces that must not expose
    /// a thread ID until the frozen authority has crossed into a successfully
    /// scheduled spawn task. Synchronous and reconcile paths leave this absent.
    pub launch_handoff: Option<&'a LaunchHandoff>,
}

/// One-shot readiness signal for an acknowledged subprocess launch.
///
/// Pre-handoff failures publish a structured error; cancellation/panic closes
/// the receiver. The dispatch task's typed error remains authoritative.
/// Managed-envelope, method-runtime, and terminal-subprocess launchers publish
/// success only after their exact execution authority is owned by a scheduled
/// task.
#[derive(Debug, Clone)]
pub struct LaunchHandoff {
    sender: Arc<Mutex<Option<tokio::sync::oneshot::Sender<LaunchHandoffResult>>>>,
}

#[derive(Debug, Clone)]
pub struct LaunchHandoffFailure {
    pub code: String,
    pub message: String,
    pub status: u16,
    pub body: Value,
    /// The owner-curable refusal this failure is, when the dispatch error
    /// was one, so a caller can record its fixed code without reading text.
    pub refusal: Option<super::launch_refusal::LaunchPreparationRefusal>,
}

pub type LaunchHandoffResult = std::result::Result<String, LaunchHandoffFailure>;

impl LaunchHandoff {
    pub fn channel() -> (Self, tokio::sync::oneshot::Receiver<LaunchHandoffResult>) {
        let (sender, receiver) = tokio::sync::oneshot::channel();
        (
            Self {
                sender: Arc::new(Mutex::new(Some(sender))),
            },
            receiver,
        )
    }

    fn publish_result(&self, result: LaunchHandoffResult) {
        let sender = self
            .sender
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some(sender) = sender {
            let _ = sender.send(result);
        }
    }

    pub(crate) fn publish(&self, thread_id: String) {
        self.publish_result(Ok(thread_id));
    }

    pub(crate) fn publish_failure(
        &self,
        code: impl Into<String>,
        message: impl Into<String>,
        status: u16,
        retryable: bool,
    ) {
        let code = code.into();
        let message = message.into();
        self.publish_result(Err(LaunchHandoffFailure {
            body: json!({
                "code": code.clone(),
                "error": message.clone(),
                "retryable": retryable,
            }),
            code,
            message,
            status,
            refusal: None,
        }));
    }

    pub(crate) fn publish_dispatch_failure(&self, error: &DispatchError) {
        self.publish_result(Err(LaunchHandoffFailure {
            code: error.code().to_owned(),
            message: error.to_string(),
            status: error.http_status().as_u16(),
            body: crate::structured_error::dispatch_error_value(error),
            refusal: super::launch_refusal::LaunchPreparationRefusal::of_dispatch(error),
        }));
    }

    pub(crate) fn is_pending(&self) -> bool {
        self.sender
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_some()
    }
}

/// Per-attempt launch authority produced immediately before persistence.
///
/// This value is deliberately in-memory only. Admission preparation is a
/// separate pass and can never construct this type; restart/reconcile paths
/// recompute it from reconstructed provenance instead of loading persisted
/// runtime behavior.
struct PreparedManagedLaunchAuthority {
    effective_program: ryeos_engine::effective_program::FinalizedEffectiveProgram,
    prepared_launch: super::launch_preparation::PreparedRuntimeLaunch,
    secret_env: ryeos_engine::contracts::DeliveredSecretEnv,
    effective_caps: Vec<String>,
    selected_runtime: ryeos_engine::runtime_registry::VerifiedRuntime,
    verified_protocol: ryeos_engine::protocols::VerifiedProtocol,
    materialized_executor: MaterializedExecutor,
    checkpoint_dir: Option<PathBuf>,
    checkpoint_authority: Option<Arc<lillux::PinnedDirectory>>,
    is_resume: bool,
    launch_metadata: Option<ryeos_app::launch_metadata::RuntimeLaunchMetadata>,
    pending_project_snapshot: Option<super::CapturedProjectGeneration>,
    pending_executor_blob: Option<super::PendingCasPublication>,
    pending_external_realization: Option<super::PendingCasPublication>,
    pending_session_publications: Option<super::persistent_session::AdmittedSessionPublications>,
    augmentation_audits: Vec<crate::augmentations::LaunchAugmentationAudit>,
    /// Which proof in this node's current capability report met each entry
    /// of the admitted program's `requires`, recorded in the launch audit.
    node_requirements_met_by: ryeos_app::node_requirement_admission::RequirementsMet,
    /// True when this preparation minted the accounting scope (fresh
    /// admission) rather than copying a frozen one forward. Only a freshly
    /// minted scope may create ledger accounts — a missing account for a
    /// recovered scope is fail-closed, never re-created from limits.
    freshly_minted_accounting_scope: bool,
    /// Node-selected only after exact effect replay has been ruled out.
    selected_resources: Option<ryeos_app::execution_resources::SelectedExecutionResources>,
}

/// Whether the exact authority audit for this launch is already part of the
/// thread's signed birth commit or must be appended for this claimed attempt.
/// Keeping this typed prevents an existing `created` successor from silently
/// taking the fresh-birth path (or a fresh root from duplicating its audit).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LaunchAuditDisposition {
    CommittedAtBirth,
    AppendForAttempt,
}

fn launch_audit_records(
    resolved: &ResolvedExecutionRequest,
    resolution: &ryeos_engine::resolution::ResolutionOutput,
    prepared_launch: &super::launch_preparation::PreparedRuntimeLaunch,
    augmentation_audits: &[crate::augmentations::LaunchAugmentationAudit],
    node_requirements_met_by: &ryeos_app::node_requirement_admission::RequirementsMet,
) -> Result<Vec<ryeos_app::state_store::NewEventRecord>, BuildAndLaunchError> {
    let mut records = [
        (
            RuntimeEventType::AsLaunchedResolution,
            serde_json::to_value(resolution.as_launched_digest())?,
        ),
        (
            RuntimeEventType::AsLaunchedRefBindings,
            json!({
                "ref_bindings": resolved.ref_bindings.clone(),
                "records": prepared_launch.binding_records.clone(),
            }),
        ),
        (
            RuntimeEventType::RuntimeLaunchFacts,
            launch_runtime_facts_payload(&prepared_launch.runtime_facts, node_requirements_met_by),
        ),
    ]
    .into_iter()
    .map(
        |(event_type, payload)| ryeos_app::state_store::NewEventRecord {
            event_type: event_type.as_str().to_owned(),
            storage_class: event_type.storage_class().as_str().to_owned(),
            payload,
        },
    )
    .collect::<Vec<_>>();
    records.extend(augmentation_audits.iter().map(|audit| {
        ryeos_app::state_store::NewEventRecord {
            event_type: audit.event_type.as_str().to_owned(),
            storage_class: audit.event_type.storage_class().as_str().to_owned(),
            payload: audit.payload.clone(),
        }
    }));
    Ok(records)
}

/// The `runtime_launch_facts` audit payload: the prepared runtime facts and
/// which proof in this node's report met each admitted requirement entry.
fn launch_runtime_facts_payload(
    runtime_facts: &BTreeMap<String, Value>,
    node_requirements_met_by: &ryeos_app::node_requirement_admission::RequirementsMet,
) -> Value {
    json!({
        "facts": runtime_facts,
        "node_requirements_met_by": node_requirements_met_by,
    })
}

fn sealed_ref_binding_records(
    prepared_launch: &super::launch_preparation::PreparedRuntimeLaunch,
) -> Result<BTreeMap<String, Value>> {
    prepared_launch
        .binding_records
        .iter()
        .map(|(name, record)| {
            serde_json::to_value(record)
                .map(|value| (name.clone(), value))
                .with_context(|| format!("serialize admitted ref binding record `{name}`"))
        })
        .collect()
}

fn mint_budget_id(prefix: &str) -> String {
    let random_bytes: [u8; 16] = rand::random();
    let hex = lillux::sha256_hex(&random_bytes);
    format!("{prefix}-{}", &hex[..16])
}

/// A continuation or recovery that carries financial authority cannot be
/// admitted on a node whose accounting ledger is unavailable. An operator can
/// reach this by continuing a paid thread, so it is a typed refusal.
pub(crate) const ACCOUNTING_LEDGER_UNAVAILABLE: &str = "accounting_ledger_unavailable";
/// A finite hard spend limit needs a mechanically proven spend bound.
pub(crate) const HARD_SPEND_BOUND_INELIGIBLE: &str = "hard_spend_bound_ineligible";

fn accounting_ledger_unavailable(authority_digest: &str) -> DispatchError {
    DispatchError::LaunchPolicyForbidden {
        code: ACCOUNTING_LEDGER_UNAVAILABLE.to_owned(),
        message: format!(
            "accounting ledger is unavailable; a recovered launch carrying financial \
             authority {authority_digest} cannot be admitted"
        ),
        binding: None,
    }
}

/// The refusal of a launch whose finite hard spend limit meets a sealed
/// financial authority with no proven spend bound. It names the route when
/// the sealed authority does, and the two ways out.
fn hard_spend_bound_ineligible(
    spend_limit: &str,
    spend_bound: &str,
    route: Option<(&str, &str)>,
) -> DispatchError {
    let route = match route {
        Some((provider, model)) => format!(" (provider `{provider}`, model `{model}`)"),
        None => String::new(),
    };
    DispatchError::LaunchPolicyForbidden {
        code: HARD_SPEND_BOUND_INELIGIBLE.to_owned(),
        message: format!(
            "hard spend limit {spend_limit} requires a mechanically proven spend bound; this \
             route's sealed financial authority is `{spend_bound}` and is ineligible for hard \
             spend. This route{route} has no signed spend tariff; choose a model with one in \
             `ryeos setup`, or run without spend_usd"
        ),
        binding: None,
    }
}

/// Resolve the immutable accounting scope for a launch whose runtime declares
/// a financial authority.
///
/// - An already-admitted continuation or recovery carries its frozen scope
///   forward exactly (no allowance reset).
/// - A paid callback-dispatched descendant inherits the parent's execution
///   budget authority and mints only its own narrower directive-item scope;
///   a scope from another accounting authority site or ledger epoch is
///   rejected before child admission.
/// - A fresh top-level execution mints a new execution budget identity from
///   the local accounting authority.
///
/// Runtimes without a financial authority get no scope; a paid launch with no
/// available accounting ledger fails closed here.
fn resolve_accounting_scope(
    params: &BuildAndLaunchParams<'_>,
    metadata_template: Option<&ryeos_app::launch_metadata::RuntimeLaunchMetadata>,
    prepared_launch: &super::launch_preparation::PreparedRuntimeLaunch,
) -> Result<(Option<ryeos_state::objects::AdmittedAccountingScope>, bool), BuildAndLaunchError> {
    if let Some(existing) = metadata_template.and_then(|template| template.accounting_scope.clone())
    {
        // A recovered/continuation scope still requires the ledger whenever
        // the launch carries financial authority — otherwise the refusal
        // shifts from admission to the first reserve, burning a full
        // launch/relaunch cycle for the identical fail-closed outcome a
        // fresh launch gets right here.
        if let (None, Some(financial_authority)) = (
            params.state.accounting.as_ref(),
            prepared_launch.financial_authority.as_ref(),
        ) {
            return Err(BuildAndLaunchError::from(accounting_ledger_unavailable(
                &financial_authority.authority_digest,
            )));
        }
        return Ok((Some(existing), false));
    }
    // EVERY managed execution owns an execution budget scope (plan §5.1) —
    // not just paying runtimes. A graph parent performs no direct paid work
    // yet its execution account is exactly what its paid descendants must
    // share; without it two parallel children each observe the full parent
    // maximum. The financial authority decides only whether a narrower
    // directive-item scope exists and whether a missing ledger is fatal.
    let accounting = match (
        params.state.accounting.as_ref(),
        &prepared_launch.financial_authority,
    ) {
        (Some(accounting), _) => accounting,
        (None, Some(financial_authority)) => {
            return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                "accounting ledger is unavailable; a launch carrying financial authority {} \
                 cannot be admitted",
                financial_authority.authority_digest
            )));
        }
        // No ledger and no direct paid work: run unscoped (a paid descendant
        // would fail its own admission on this node anyway).
        (None, None) => return Ok((None, false)),
    };
    let (site_id, ledger_epoch) = accounting.site_identity();
    let execution_budget_id = match params
        .parent_execution_context
        .and_then(|context| context.accounting_scope.as_ref())
    {
        Some(parent) => {
            if parent.budget_authority_site_id != site_id || parent.ledger_epoch != ledger_epoch {
                return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "paid descendant is bound to accounting authority {}/{} but this node \
                     serves {}/{}; cross-site or cross-epoch paid fan-out is rejected before \
                     child admission",
                    parent.budget_authority_site_id,
                    parent.ledger_epoch,
                    site_id,
                    ledger_epoch
                )));
            }
            parent.execution_budget_id.clone()
        }
        None => mint_budget_id("B"),
    };
    // Only a runtime that pays directly gets a narrower directive-item
    // account; scope-owning non-paying runtimes (graph, knowledge) carry the
    // execution identity alone.
    let directive_budget_id = prepared_launch
        .financial_authority
        .as_ref()
        .map(|_| mint_budget_id("D"));
    Ok((
        Some(ryeos_state::objects::AdmittedAccountingScope {
            budget_authority_site_id: site_id,
            ledger_epoch,
            execution_budget_id,
            directive_budget_id,
        }),
        true,
    ))
}

/// Resolve the workload ceiling a managed launch seals.
///
/// - A continuation, recovery or follow successor carries the ceiling sealed
///   with its original launch, narrowed by its parent context if it has one.
/// - A callback-dispatched child takes its parent context's ceiling, which the
///   spawning path already narrowed from the calling thread's.
/// - Only a launch with neither is a root launch, and only it is unbounded.
///
/// The value never comes from action params or any runtime-supplied field.
fn resolve_thread_ceiling(
    params: &BuildAndLaunchParams<'_>,
    metadata_template: Option<&ryeos_app::launch_metadata::RuntimeLaunchMetadata>,
) -> ryeos_state::objects::ThreadWorkloadCeiling {
    resolve_launch_ceiling(params.parent_execution_context, metadata_template)
}

/// The origin chain a managed launch seals. A launch that already has a sealed
/// identity (a follow or detached child, a continuation, a recovery) carries
/// that value unchanged; a fresh launch records the stamp of the execution that
/// made it, from its parent context or its service call, and none when no
/// execution did.
fn resolve_evaluator_origin_chain(
    params: &BuildAndLaunchParams<'_>,
    metadata_template: Option<&ryeos_app::launch_metadata::RuntimeLaunchMetadata>,
) -> Option<String> {
    match metadata_template.and_then(|template| template.resume_context.as_ref()) {
        Some(resume) => resume.evaluator_origin_chain.clone(),
        None => crate::dispatch::ParentExecutionContext::launch_origin(
            params.parent_execution_context,
            params.handler_context,
        ),
    }
}

fn resolve_launch_ceiling(
    parent_execution_context: Option<&crate::dispatch::ParentExecutionContext>,
    metadata_template: Option<&ryeos_app::launch_metadata::RuntimeLaunchMetadata>,
) -> ryeos_state::objects::ThreadWorkloadCeiling {
    let sealed = metadata_template
        .and_then(|template| template.resume_context.as_ref())
        .map(|resume| resume.thread_ceiling);
    let inherited = parent_execution_context.map(|parent| parent.thread_ceiling);
    combine_launch_ceilings(sealed, inherited)
}

/// Judge the external-effect authority a launch sealed against the ceiling it
/// runs under: the one pass every fresh, resumed, continued and recovered
/// managed launch goes through before anything is sealed or spawned.
fn judge_launch_effect_under_ceiling(
    parent_execution_context: Option<&crate::dispatch::ParentExecutionContext>,
    metadata_template: Option<&ryeos_app::launch_metadata::RuntimeLaunchMetadata>,
    authority: Option<&ryeos_effect_contract::AdmittedExternalEffectAuthority>,
) -> Result<(), BuildAndLaunchError> {
    ryeos_app::callback_token::authorize_thread_ceiling_launch_effect(
        &resolve_launch_ceiling(parent_execution_context, metadata_template),
        authority,
    )
    .map_err(|refusal| {
        BuildAndLaunchError::from(DispatchError::LaunchPolicyForbidden {
            code: refusal.code.to_owned(),
            message: refusal.message,
            binding: None,
        })
    })
}

/// The ceiling a launch runs under, from the one sealed with its original
/// launch and the one inherited from its parent context. The launch's own
/// augmentation workers run under this same value.
fn combine_launch_ceilings(
    sealed: Option<ryeos_state::objects::ThreadWorkloadCeiling>,
    inherited: Option<ryeos_state::objects::ThreadWorkloadCeiling>,
) -> ryeos_state::objects::ThreadWorkloadCeiling {
    match (sealed, inherited) {
        (Some(sealed), Some(inherited)) => sealed.meet(inherited),
        (Some(ceiling), None) | (None, Some(ceiling)) => ceiling,
        (None, None) => ryeos_state::objects::ThreadWorkloadCeiling::node_root(),
    }
}

/// The share of the tree's run deadline this launch leaves to its ancestors.
///
/// A thread seals it once, at its first launch: a continuation, resume or
/// follow successor copies the sealed value exactly, so a continued child
/// never loses the window its parent reserved. A fresh root holds nothing
/// back; a fresh child takes the hold-back its parent's reserve rule gives at
/// `now_ms`. A tree without a recorded deadline holds nothing back.
fn resolve_deadline_hold_back_ms(
    params: &BuildAndLaunchParams<'_>,
    metadata_template: Option<&ryeos_app::launch_metadata::RuntimeLaunchMetadata>,
    scope: Option<&ryeos_state::objects::AdmittedAccountingScope>,
    now_ms: i64,
) -> Result<u64, BuildAndLaunchError> {
    if let Some(sealed) = metadata_template.and_then(|template| template.deadline_hold_back_ms) {
        return Ok(sealed);
    }
    let Some(parent) = parent_limits_from_context(params.parent_execution_context)? else {
        return Ok(0);
    };
    let (Some(scope), Some(accounting)) = (scope, params.state.accounting.as_ref()) else {
        return Ok(0);
    };
    let tree_deadline_at_ms = accounting
        .execution_resource_budget_snapshot(&scope.execution_budget_id)
        .map_err(|error| {
            BuildAndLaunchError::Internal(anyhow::anyhow!(
                "execution budget deadline lookup failed: {error:#}"
            ))
        })?
        .and_then(|budget| budget.deadline_at_ms);
    Ok(tree_deadline_at_ms
        .map(|deadline| parent.deadline.child_hold_back_ms(deadline, now_ms))
        .unwrap_or(0))
}

/// How a launch binds the thread's deadline reserve.
#[derive(Debug, PartialEq, Eq)]
enum ReserveBinding {
    /// The thread already sealed this reserve; the computed one is ignored.
    Sealed(u64),
    /// Nothing sealed yet: seal this launch's computed reserve, once.
    SealNow(u64),
}

fn reserve_binding(sealed_ms: Option<u64>, computed_ms: u64) -> ReserveBinding {
    match sealed_ms {
        Some(sealed) => ReserveBinding::Sealed(sealed),
        None => ReserveBinding::SealNow(computed_ms),
    }
}

fn capture_managed_descriptor_document(
    path: &Path,
    expected_content_hash: &str,
    expected_signer: &str,
    trust_store: &ryeos_engine::trust::TrustStore,
) -> Result<String, BuildAndLaunchError> {
    let bytes = lillux::read_regular_file_bounded_no_follow(
        path,
        ryeos_state::objects::admitted_launch_capsule::MAX_ADMITTED_DESCRIPTOR_BYTES,
    )
    .map_err(|error| {
        BuildAndLaunchError::Internal(anyhow::anyhow!(
            "read admitted descriptor {}: {error}",
            path.display()
        ))
    })?;
    let document = String::from_utf8(bytes).map_err(|error| {
        BuildAndLaunchError::Internal(anyhow::anyhow!(
            "admitted descriptor {} is not UTF-8: {error}",
            path.display()
        ))
    })?;
    let header =
        lillux::signature::parse_signature_line(document.lines().next().unwrap_or(""), "#", None)
            .ok_or_else(|| {
            BuildAndLaunchError::Internal(anyhow::anyhow!(
                "admitted descriptor {} has no valid signature header",
                path.display()
            ))
        })?;
    let body = lillux::signature::strip_signature_lines(&document);
    let observed_hash = lillux::signature::content_hash(&body);
    if observed_hash != expected_content_hash
        || header.content_hash != expected_content_hash
        || header.signer_fingerprint != expected_signer
    {
        return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
            "admitted descriptor {} contradicts its admitted content digest",
            path.display()
        )));
    }
    let signer = trust_store.get(expected_signer).ok_or_else(|| {
        BuildAndLaunchError::Internal(anyhow::anyhow!(
            "admitted descriptor signer is no longer trusted: {expected_signer}"
        ))
    })?;
    if !lillux::signature::verify_line_signature(
        lillux::signature::envelope::LineDomain::Item,
        &header.timestamp,
        expected_content_hash,
        &header.signer_fingerprint,
        &header.signature_b64,
        &signer.verifying_key,
    ) {
        return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
            "admitted descriptor signature does not verify"
        )));
    }
    Ok(document)
}

pub(crate) fn verify_admitted_signed_descriptor_document(
    document: &str,
    expected_content_hash: &str,
    expected_signer: &str,
    trust_store: &ryeos_engine::trust::TrustStore,
) -> Result<String, BuildAndLaunchError> {
    ryeos_app::admitted_program_trust::verify_admitted_signed_descriptor_document(
        document,
        expected_content_hash,
        expected_signer,
        trust_store,
    )
    .map_err(BuildAndLaunchError::Internal)
}

/// Judge the `requires` block of the admitted program against this node's
/// current signed capability report. It runs for every launch that executes
/// on this node, whatever authority the launch was prepared from, so a
/// capsule admitted elsewhere or on an earlier report never carries a
/// guarantee this node no longer proves.
///
/// Only a [`NodeRequirementRefused`] is a capability refusal. Any other
/// failure, a report that could not be read now among them, is returned as
/// an internal error carrying its typed cause, so a recovered execution is
/// left recoverable rather than finalized on a fact the node never stated.
/// The launches of `row` meet an unreadable report for a bounded window
/// only; past it the unreadability is itself a refusal, so no recovery owner
/// re-drives the row forever. On admission it returns which proof met each
/// entry, for the launch audit.
///
/// [`NodeRequirementRefused`]: ryeos_app::node_requirement_admission::NodeRequirementRefused
fn admit_launch_node_requirements(
    node: &impl ryeos_app::node_requirement_admission::NodeCapabilitySource,
    row: &str,
    item_ref: &str,
    requires: Option<&serde_json::Value>,
) -> Result<ryeos_app::node_requirement_admission::RequirementsMet, BuildAndLaunchError> {
    let Some(requires) = requires else {
        return Ok(ryeos_app::node_requirement_admission::RequirementsMet::new());
    };
    let requires = ryeos_bundle::runtime_authority::parse_runtime_requires_block(requires)
        .map_err(|reason| BuildAndLaunchError::CapabilityRejected { reason })?;
    ryeos_app::node_requirement_admission::bound_unreadable_report_retries(
        row,
        ryeos_app::node_requirement_admission::admit_item_requirements_met_by(
            node, item_ref, &requires,
        ),
    )
    .map_err(|error| {
        match error.downcast_ref::<ryeos_app::node_requirement_admission::NodeRequirementRefused>()
        {
            Some(refused) => BuildAndLaunchError::NodeRequirementRefused(refused.clone()),
            None => BuildAndLaunchError::Internal(error),
        }
    })
}

async fn prepare_managed_launch_authority(
    params: &BuildAndLaunchParams<'_>,
    thread_id: &str,
    metadata_template: Option<&ryeos_app::launch_metadata::RuntimeLaunchMetadata>,
    transferred_continuation_capsule: Option<&ryeos_state::objects::AdmittedLaunchCapsule>,
) -> Result<PreparedManagedLaunchAuthority, BuildAndLaunchError> {
    Box::pin(prepare_managed_launch_authority_in_mode(
        params,
        thread_id,
        metadata_template,
        transferred_continuation_capsule,
        None,
    ))
    .await
}

/// The managed launch authority pass, with an explicit re-prepare mode.
///
/// `rebind_names` is `None` for every launch but one: the first preparation
/// of an operator rebind successor. There it names the ref bindings the
/// operator replaced, and the pass prepares the binding-derived part of the
/// launch again instead of reusing the source capsule's. Runtime, protocol
/// and executor still come from the source capsule. A rebound successor that
/// already exists is prepared like any other admitted row, from its own
/// rooted capsule, and never enters this mode.
async fn prepare_managed_launch_authority_in_mode(
    params: &BuildAndLaunchParams<'_>,
    thread_id: &str,
    metadata_template: Option<&ryeos_app::launch_metadata::RuntimeLaunchMetadata>,
    transferred_continuation_capsule: Option<&ryeos_state::objects::AdmittedLaunchCapsule>,
    rebind_names: Option<&BTreeSet<String>>,
) -> Result<PreparedManagedLaunchAuthority, BuildAndLaunchError> {
    // The acting key's live grant and the launched item are judged before
    // anything below writes, materializes, stages or spawns (launch
    // augmentations start helper processes). The launch's delegated
    // capabilities are judged again once they are composed.
    admit_launch_gate(
        params.state,
        &ryeos_app::launch_authority::LaunchInputs::for_launch(
            params.state,
            params.acting_principal,
            params.handler_context,
            Some(&params.resolved.resolved_item.canonical_ref),
            &[],
            &[thread_id],
        ),
        &params.resolved.item_ref,
    )?;
    // Allocated before any reader of the state root, and only for a launch
    // that proceeds; validation-only requests never reach here.
    params
        .provenance
        .ensure_read_only_runtime_state(&params.state.config.runtime_root().cache())
        .map_err(BuildAndLaunchError::Internal)?;
    let engine = params.provenance.request_engine();
    let root_admission = params.resolved.root_admission.as_ref().ok_or_else(|| {
        BuildAndLaunchError::Internal(anyhow::anyhow!(
            "managed launch is missing exact admitted resolution authority"
        ))
    })?;
    let subject_resolution_authority = root_admission.resolution_subject_authority().clone();
    let resolution_project_root = root_admission.resolution_workspace();
    let engine_roots = engine.resolution_roots(
        resolution_project_root.map(Path::to_path_buf),
        root_admission
            .verified_subject()
            .resolved
            .logical_project
            .clone(),
    );
    let bundle_roots: Vec<PathBuf> = engine_roots
        .authoritative_bundle_roots()
        .map_err(|error| BuildAndLaunchError::Internal(anyhow::anyhow!(error)))?
        .into_iter()
        .map(Path::to_path_buf)
        .collect();
    let persisted_admitted_capsule = params
        .state
        .state_store
        .admitted_launch_capsule(thread_id)
        .map_err(BuildAndLaunchError::Internal)?;
    // A continuation can be prepared before its successor row exists. Its
    // immutable execution authority comes from the predecessor's CAS capsule,
    // never from the operational metadata seed. The seed is checked against
    // that authority before descriptor validation or credential access.
    let continuation_source = metadata_template
        .and_then(|metadata| metadata.continuation_source_thread_id.as_deref())
        .or(params.previous_thread_id);
    if persisted_admitted_capsule.is_some() && transferred_continuation_capsule.is_some() {
        return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
            "managed continuation cannot combine local and transferred launch authority"
        )));
    }
    if transferred_continuation_capsule.is_some() && continuation_source.is_none() {
        return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
            "transferred continuation authority has no exact source placement"
        )));
    }
    let inherited_admitted_capsule = if persisted_admitted_capsule.is_none()
        && transferred_continuation_capsule.is_none()
    {
        continuation_source
            .map(|source_thread_id| {
                params
                    .state
                    .state_store
                    .admitted_launch_capsule(source_thread_id)
                    .map_err(BuildAndLaunchError::Internal)?
                    .ok_or_else(|| {
                        BuildAndLaunchError::Internal(anyhow::anyhow!(
                            "continuation source {source_thread_id} has no authoritative admitted launch capsule"
                        ))
                    })
            })
            .transpose()?
    } else {
        None
    };
    let authoritative_admitted_capsule = persisted_admitted_capsule
        .as_ref()
        .or(transferred_continuation_capsule)
        .or(inherited_admitted_capsule.as_ref());
    // An operator rebind re-prepares part of what its source admitted, so its
    // seed cannot equal the source capsule and is not a sealable capsule yet.
    // The permission to rebind is read here, from the runtime descriptor
    // sealed in the source capsule, before anything is resolved or read; the
    // capsule comparison runs after preparation, once the successor's own
    // capsule exists.
    if let Some(names) = rebind_names {
        let source = super::launch_rebind::rebind_source_capsule(
            persisted_admitted_capsule.as_ref(),
            transferred_continuation_capsule,
            inherited_admitted_capsule.as_ref(),
            metadata_template.is_some(),
        )
        .map_err(BuildAndLaunchError::Internal)?;
        ryeos_app::state_store::require_rebindable(source, names).map_err(|error| {
            BuildAndLaunchError::from(super::launch_rebind::rebind_refused_by(
                super::launch_rebind::REBIND_NOT_PERMITTED,
                &format!("{error:#}"),
                names,
            ))
        })?;
        // Preparation below runs the launch preparer registered for this
        // runtime now. Its output is only what the sealed executor was
        // admitted to consume while the installed runtime descriptor is the
        // sealed one, so an upgraded or removed runtime refuses the rebind
        // before any preparer runs.
        let ryeos_state::objects::AdmittedLaunchArtifactIdentity::ManagedRuntime {
            runtime_ref: sealed_runtime_ref,
            runtime_content_hash: sealed_runtime_content_hash,
            ..
        } = &source.artifact_identity
        else {
            return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                "operator rebind found a non-managed admitted artifact identity"
            )));
        };
        let installed_runtime_content_hash =
            ryeos_engine::canonical_ref::CanonicalRef::parse(sealed_runtime_ref)
                .ok()
                .and_then(|canonical| engine.runtimes.lookup_by_ref(&canonical))
                .map(|runtime| runtime.raw_content_digest.as_str());
        super::launch_rebind::require_sealed_runtime_installed(
            sealed_runtime_ref,
            sealed_runtime_content_hash,
            installed_runtime_content_hash,
            names,
        )
        .map_err(BuildAndLaunchError::from)?;
    }
    let admission_seed = if rebind_names.is_some() {
        None
    } else {
        metadata_template
    };
    if let (Some(authoritative), Some(template)) = (authoritative_admitted_capsule, admission_seed)
    {
        let template_capsule = template
            .admitted_launch_capsule()
            .map_err(BuildAndLaunchError::Internal)?
            .ok_or_else(|| {
                BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "continuation metadata seed has no admitted launch capsule"
                ))
            })?;
        let admission_matches = if transferred_continuation_capsule.is_some() {
            authoritative
                .same_cross_site_continuation_program_admission(&template_capsule)
                .map_err(BuildAndLaunchError::Internal)?
        } else {
            authoritative
                .same_continuation_admission(&template_capsule)
                .map_err(BuildAndLaunchError::Internal)?
        };
        if !admission_matches {
            return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                "operational launch metadata differs from its authoritative CAS admission"
            )));
        }
    }
    let admitted_capsule = authoritative_admitted_capsule;
    // Inheritance: a fresh child seals its dispatching parent's exact
    // realization set unless it authors its own declaration. Resolved from
    // the parent's durable capsule — never from operational metadata — and
    // fail-closed: a dispatching parent without an admitted capsule is
    // broken lineage, not an empty inheritance. Recovered launches read
    // their own sealed set instead, so nothing is resolved here for them.
    let inherited_external_realizations = if admitted_capsule.is_none() {
        params
            .parent_execution_context
            .map(|parent| {
                params
                    .state
                    .state_store
                    .admitted_launch_capsule(&parent.parent_thread_id)
                    .map_err(BuildAndLaunchError::Internal)?
                    .ok_or_else(|| {
                        BuildAndLaunchError::Internal(anyhow::anyhow!(
                            "dispatching parent {} has no authoritative admitted launch capsule",
                            parent.parent_thread_id
                        ))
                    })?
                    .external_realization_set()
                    .map_err(BuildAndLaunchError::Internal)
            })
            .transpose()?
            .flatten()
    } else {
        None
    };
    let recovery_trust_store = admitted_capsule
        .is_some()
        .then(|| root_admission.current_policy_trust_store())
        .transpose()
        .map_err(BuildAndLaunchError::Internal)?;
    let effective_request_snapshot = if admitted_capsule.is_some() {
        None
    } else {
        Some(
            match root_admission.admitted_request_snapshot() {
                Some(admitted) => engine.effective_request_snapshot_under_admitted_authority(
                    resolution_project_root.ok_or_else(|| {
                        anyhow::anyhow!(
                            "admitted pinned request snapshot has no execution project root"
                        )
                    })?,
                    admitted,
                ),
                None if subject_resolution_authority
                    .operational_generation()
                    .is_some() =>
                {
                    return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                        "fresh content-addressed managed launch has no admitted request snapshot"
                    )));
                }
                None => engine
                    .effective_request_snapshot(
                        resolution_project_root,
                        &subject_resolution_authority,
                    )
                    .map(Arc::new),
            }
            .map_err(|error| anyhow::anyhow!("effective request snapshot: {error}"))?,
        )
    };

    // Launch preparation begins from the exact admitted resolution closure.
    // Re-reading the canonical ref here would let an edit between admission
    // and spawn replace, reject, or otherwise reinterpret an already-admitted
    // program. Current trust/revocation policy may narrow the sealed authority,
    // but source bytes never substitute after this boundary.
    let mut resolution = params
        .resolved
        .root_admission
        .as_ref()
        .ok_or_else(|| {
            BuildAndLaunchError::Internal(anyhow::anyhow!(
                "managed launch is missing exact admitted resolution authority"
            ))
        })?
        .resolution_output()
        .clone();
    if resolution.root.raw_content_digest != params.resolved.root_raw_content_digest {
        return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
            "launch root raw-content digest drift for `{}`: resolved={}, launch={}",
            params.resolved.item_ref,
            params.resolved.root_raw_content_digest,
            resolution.root.raw_content_digest,
        )));
    }
    enforce_effective_trust(
        &params.state.engine.kinds,
        &params.state.node_policy,
        &resolution,
        &params.resolved.item_ref,
        &params.resolved.resolved_item.kind,
    )?;
    // The node guarantees the admitted program declares are judged against
    // this node's current signed capability report for every launch that
    // will run here: a fresh one, a local recovery or continuation of an
    // admitted capsule, and a continuation transferred from another site.
    // An earlier admission proves only what the node that made it held at
    // that time, so no capsule origin skips the judgement.
    let node_requirements_met_by = admit_launch_node_requirements(
        params.state,
        thread_id,
        &params.resolved.item_ref,
        resolution.composed.composed.get("requires"),
    )?;

    let (selected_runtime, verified_protocol, admitted_prepared_launch, current_managed_selection) =
        if let Some(capsule) = admitted_capsule.as_ref() {
            let ryeos_state::objects::AdmittedLaunchArtifactIdentity::ManagedRuntime {
                runtime_ref,
                runtime_content_hash,
                runtime_signer_fingerprint,
                protocol_ref,
                protocol_content_hash,
                protocol_signer_fingerprint,
                ..
            } = &capsule.artifact_identity
            else {
                return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "managed recovery found a non-managed admitted artifact identity"
                )));
            };
            let ryeos_state::objects::AdmittedExecutionClosure::ManagedRuntime {
                prepared_runtime_launch,
                runtime_descriptor_document,
                protocol_descriptor_document,
                executor_blob_hash: _,
            } = &capsule.execution_closure
            else {
                return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "managed recovery found a non-managed admitted execution closure"
                )));
            };
            for (label, signer) in [
                ("runtime", runtime_signer_fingerprint),
                ("protocol", protocol_signer_fingerprint),
            ] {
                if !engine.node_trust_store.is_trusted(signer) {
                    return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                        "admitted managed {label} signer is no longer trusted: {signer}"
                    )));
                }
            }
            let runtime_body = verify_admitted_signed_descriptor_document(
                runtime_descriptor_document,
                runtime_content_hash,
                runtime_signer_fingerprint,
                &engine.node_trust_store,
            )?;
            let runtime_yaml: ryeos_engine::runtime_registry::RuntimeYaml =
                serde_yaml::from_str(&runtime_body).map_err(|error| {
                    BuildAndLaunchError::Internal(anyhow::anyhow!(
                        "decode admitted runtime descriptor: {error}"
                    ))
                })?;
            let canonical_runtime_ref =
                ryeos_engine::canonical_ref::CanonicalRef::parse(runtime_ref).map_err(|error| {
                    BuildAndLaunchError::Internal(anyhow::anyhow!(
                        "decode admitted runtime ref: {error}"
                    ))
                })?;
            ryeos_engine::runtime_registry::validate_admitted_runtime_descriptor(
                &canonical_runtime_ref,
                &runtime_yaml,
            )
            .map_err(|error| {
                BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "validate admitted runtime descriptor: {error}"
                ))
            })?;
            let selected_runtime = ryeos_engine::runtime_registry::VerifiedRuntime {
                canonical_ref: canonical_runtime_ref,
                raw_content_digest: runtime_content_hash.clone(),
                signer_fingerprint: runtime_signer_fingerprint.clone(),
                yaml: runtime_yaml,
                trust_class: ryeos_engine::resolution::TrustClass::TrustedBundle,
                bundle_root: PathBuf::new(),
                descriptor_path: PathBuf::new(),
            };
            let protocol_body = verify_admitted_signed_descriptor_document(
                protocol_descriptor_document,
                protocol_content_hash,
                protocol_signer_fingerprint,
                &engine.node_trust_store,
            )?;
            let descriptor: ryeos_engine::protocols::ProtocolDescriptor =
                serde_yaml::from_str(&protocol_body).map_err(|error| {
                    BuildAndLaunchError::Internal(anyhow::anyhow!(
                        "decode admitted protocol descriptor: {error}"
                    ))
                })?;
            ryeos_engine::protocols::validate_admitted_protocol_descriptor(
                protocol_ref,
                &descriptor,
            )
            .map_err(|error| {
                BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "validate admitted protocol descriptor: {error}"
                ))
            })?;
            // A resume, continuation or recovery re-admits the depth against the
            // runtime retained in the same closure, before anything is spawned.
            // A runtime that delegates its depth to the launched worker is
            // admitted against the worker retained in the prepared launch below.
            if selected_runtime.yaml.recording_depth_judged_by.is_none() {
                ryeos_engine::protocols::admit_recording_depth(
                    protocol_ref,
                    &descriptor,
                    &selected_runtime.yaml.recording_depths,
                )
                .map_err(|error| {
                    BuildAndLaunchError::from(DispatchError::RecordingDepthUnavailable {
                        reason: error.to_string(),
                    })
                })?;
            }
            let verified_protocol = ryeos_engine::protocols::VerifiedProtocol {
                canonical_ref: protocol_ref.clone(),
                raw_content_digest: protocol_content_hash.clone(),
                signer_fingerprint: protocol_signer_fingerprint.clone(),
                descriptor,
                trust_class: ryeos_engine::resolution::TrustClass::TrustedBundle,
                bundle_root: PathBuf::new(),
                descriptor_path: PathBuf::new(),
            };
            crate::dispatch::validate_admitted_callback_runtime_protocol(
                &verified_protocol,
                &selected_runtime.canonical_ref,
            )
            .map_err(BuildAndLaunchError::from)?;
            let prepared =
                serde_json::from_value::<super::launch_preparation::PreparedRuntimeLaunch>(
                    prepared_runtime_launch.clone(),
                )
                .map_err(|error| {
                    BuildAndLaunchError::Internal(anyhow::anyhow!(
                        "decode admitted prepared runtime launch: {error}"
                    ))
                })?;
            super::launch_preparation::admit_prepared_worker_depth(
                &selected_runtime.yaml,
                &engine.protocols,
                &prepared,
            )
            .map_err(BuildAndLaunchError::from)?;
            (selected_runtime, verified_protocol, Some(prepared), None)
        } else {
            let selection = ryeos_app::thread_lifecycle::managed_runtime_identity::resolve_current_managed_runtime_selection(
            engine,
            params.runtime_ref,
            &params.resolved.resolved_item.kind,
        )
            .map_err(|error| {
                BuildAndLaunchError::from(DispatchError::LaunchPreparationFailed {
                    code: "runtime_launch_contract_unavailable".to_owned(),
                    message: error.to_string(),
                    classification: "configuration".to_owned(),
                    binding: None,
                    details: Box::new(BTreeMap::new()),
                })
            })?;
            (
                selection.runtime.clone(),
                selection.protocol.clone(),
                None,
                Some(selection),
            )
        };
    let runtime_binary =
        crate::dispatch::strip_binary_ref_prefix(&selected_runtime.yaml.binary_ref)
            .map_err(|error| BuildAndLaunchError::Internal(anyhow::anyhow!(error)))?;
    if selected_runtime.yaml.serves != params.resolved.resolved_item.kind {
        return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
            "admitted runtime '{}' serves kind '{}', not launched kind '{}'",
            selected_runtime.canonical_ref,
            selected_runtime.yaml.serves,
            params.resolved.resolved_item.kind,
        )));
    }
    let executor_ref = format!("native:{runtime_binary}");
    if let Some(selection) = current_managed_selection.as_ref()
        && selection.executor_ref != executor_ref
    {
        return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
            "managed executor ref derivation disagrees with verified runtime selection: launch={executor_ref}, selected={}",
            selection.executor_ref
        )));
    }
    if selected_runtime.trust_class != ryeos_engine::resolution::TrustClass::TrustedBundle
        || verified_protocol.trust_class != ryeos_engine::resolution::TrustClass::TrustedBundle
    {
        return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
            "managed runtime and protocol artifact identity requires installed TrustedBundle provenance"
        )));
    }

    // Parent executor verification/materialization does not consume the
    // augmentation projection. Start it on the blocking pool before polling
    // augmentation, then join both legs. Runtime preparation below reads
    // `resolution.composed.derived`, so it remains strictly post-join.
    let materialization_engine = (*engine).clone();
    let materialization_bundle_roots = bundle_roots.clone();
    let materialization_executor_ref = executor_ref.clone();
    let materialization_cache_root = params
        .state
        .config
        .app_root
        .join(ryeos_engine::AI_DIR)
        .join("state");
    let admitted_executor_cas_root = params
        .state
        .state_store
        .cas_root()
        .map_err(BuildAndLaunchError::Internal)?;
    let materialization_isolation = Arc::clone(&params.state.isolation);
    let materialization_timings = params.launch_timings.clone();
    let materialization_managed_selection = current_managed_selection.clone();
    let admitted_executor_identity = admitted_capsule
        .as_ref()
        .map(|capsule| match &capsule.artifact_identity {
            ryeos_state::objects::AdmittedLaunchArtifactIdentity::ManagedRuntime {
                executor_ref,
                executor_content_hash,
                executor_bundle_manifest_hash,
                executor_bundle_signer_fingerprint,
                ..
            } => {
                let ryeos_state::objects::AdmittedExecutionClosure::ManagedRuntime {
                    executor_blob_hash,
                    ..
                } = &capsule.execution_closure
                else {
                    return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                        "managed recovery found a non-managed admitted execution closure"
                    )));
                };
                Ok((
                    executor_ref.clone(),
                    executor_content_hash.clone(),
                    executor_bundle_manifest_hash.clone(),
                    executor_bundle_signer_fingerprint.clone(),
                    executor_blob_hash.clone(),
                ))
            }
            ryeos_state::objects::AdmittedLaunchArtifactIdentity::DirectItemExecutor { .. } => {
                Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "managed recovery found a non-managed admitted artifact identity"
                )))
            }
        })
        .transpose()?;
    let materialization_queue_timer = materialization_timings.as_ref().map(|timings| {
        timings.nested(
            "background_dispatch",
            "executor_materialization_blocking_queue_wait",
        )
    });
    let materialization_handle = tokio::task::spawn_blocking(move || {
        drop(materialization_queue_timer);
        let _materialization_work_timer = materialization_timings.as_ref().map(|timings| {
            timings.nested(
                "background_dispatch",
                "executor_materialization_blocking_work",
            )
        });
        if let Some((
            admitted_executor_ref,
            admitted_content_hash,
            admitted_manifest_hash,
            admitted_signer_fingerprint,
            admitted_blob_hash,
        )) = admitted_executor_identity
        {
            if admitted_executor_ref != materialization_executor_ref {
                return Err(MaterializationError::ResolutionFailed {
                    executor_ref: materialization_executor_ref,
                    detail: format!(
                        "installed executor ref differs from admitted managed executor {admitted_executor_ref}"
                    ),
                });
            }
            ensure_admitted_executor_signer_trusted(
                &materialization_engine.node_trust_store,
                &admitted_executor_ref,
                &admitted_signer_fingerprint,
            )?;
            if admitted_blob_hash != admitted_content_hash {
                return Err(MaterializationError::MaterializationFailed {
                    executor_ref: admitted_executor_ref,
                    detail: "admitted executor blob contradicts artifact identity".to_string(),
                });
            }
            materialize_admitted_native_executor(
                &admitted_executor_ref,
                &admitted_executor_cas_root,
                materialization_isolation.as_ref(),
                &admitted_content_hash,
                &admitted_manifest_hash,
                &admitted_signer_fingerprint,
            )
            .map(|materialized| (materialized, None, None))
        } else {
            let selection = materialization_managed_selection.as_ref().ok_or_else(|| {
                MaterializationError::Internal(
                    "fresh managed executor materialization has no current runtime selection"
                        .to_string(),
                )
            })?;
            materialization_engine.with_checked_bundle_generation(|_| {
                let current_identity = ryeos_app::thread_lifecycle::managed_runtime_identity::resolve_current_managed_executor_identity(
                    &materialization_engine,
                    selection,
                )
                .map_err(|error| MaterializationError::ResolutionFailed {
                    executor_ref: materialization_executor_ref.clone(),
                    detail: error.to_string(),
                })?;
                let attestation = verify_native_executor_chain_attestation_for_engine(
                    &materialization_engine,
                    &materialization_bundle_roots,
                    &materialization_executor_ref,
                    ryeos_engine::resolution::TrustClass::TrustedBundle,
                    materialization_timings.as_ref(),
                )?;
                let materialized = materialize_native_executor_for_engine(
                    &materialization_engine,
                    &materialization_bundle_roots,
                    &materialization_executor_ref,
                    &materialization_cache_root,
                    ryeos_engine::resolution::TrustClass::TrustedBundle,
                    materialization_timings.as_ref(),
                )?;
                if !attestation.matches_materialized(&materialized) {
                    return Err(MaterializationError::MaterializationFailed {
                        executor_ref: materialization_executor_ref.clone(),
                        detail:
                            "materialized executor differs from its verified chain attestation"
                                .to_string(),
                    });
                }
                if !current_identity.matches_materialized(
                    &materialization_executor_ref,
                    &materialized.content_hash,
                    &materialized.bundle_manifest_hash,
                    &materialized.bundle_signer_fingerprint,
                ) {
                    return Err(MaterializationError::MaterializationFailed {
                        executor_ref: materialization_executor_ref.clone(),
                        detail: "complete executor-chain identity differs from the verified runtime source-bundle identity".to_string(),
                    });
                }
                Ok((materialized, Some(attestation), Some(current_identity)))
            })
        }
    });

    // Ownership of the recipe comes from the exact pre-augmentation binding,
    // not from workspace retention. An independent followed child can retain
    // inherited outputs without becoming their recipe author.
    let requires_own_output_recipe =
        if let Some(outputs) = params.provenance.project_authority().workspace_outputs() {
            match admitted_prepared_launch.as_ref() {
                Some(prepared) => prepared
                    .binding_records
                    .contains_key(&outputs.partition.recipe_binding),
                None => super::launch_preparation::project_effective_ref_bindings(
                    &selected_runtime.yaml.launch_contract.ref_bindings,
                    &resolution.root.resolved_ref,
                    &resolution.composed.composed,
                    &params.resolved.ref_bindings,
                )?
                .contains_key(&outputs.partition.recipe_binding),
            }
        } else {
            false
        };
    let augmentation = async {
        // Augmentation is part of the authoritative resolution, not a mutation
        // of already-audited launch state. Its internal worker is an
        // independent, lifecycle-guarded root, so the prospective managed
        // thread need not exist.
        if admitted_capsule.is_none() {
            let launching_kind_schema = engine
                .kinds
                .get(&params.resolved.resolved_item.kind)
                .ok_or_else(|| {
                    BuildAndLaunchError::Internal(anyhow::anyhow!(
                        "build_and_launch: launching kind `{}` is not registered",
                        params.resolved.resolved_item.kind
                    ))
                })?;
            if let Some(exec) = launching_kind_schema.execution()
                && !exec.launch_augmentations.is_empty()
            {
                let augmentation_timer = params
                    .launch_timings
                    .as_ref()
                    .map(|timings| timings.nested("background_dispatch", "launch_augmentation"));
                // Boxed: the augmentation chain (context composition, inline
                // finalization, metadata decoding) otherwise polls on this
                // frame and exhausts the worker stack in debug builds.
                let audits = Box::pin(crate::augmentations::run_augmentations(
                    exec,
                    &mut resolution,
                    thread_id,
                    params.project_path,
                    engine,
                    params.provenance,
                    &params.resolved.plan_context,
                    params.acting_principal,
                    params.handler_context,
                    params.state,
                    params.launch_timings.as_ref(),
                    params
                        .resolved
                        .root_admission
                        .as_ref()
                        .and_then(|admission| admission.admitted_request_snapshot()),
                    params
                        .resolved
                        .root_admission
                        .as_ref()
                        .map(|admission| admission.request_trust()),
                    resolve_thread_ceiling(params, metadata_template),
                ))
                .await
                .map_err(|error| match error {
                    // A trust refusal inside composition (an ancestor or a
                    // referenced item of a composed item) is the same typed
                    // launch-policy refusal the root gate gives, not a fault.
                    crate::augmentations::LaunchAugmentationError::EffectiveTrustRejected(
                        refusal,
                    ) => BuildAndLaunchError::LaunchPreparation(refusal),
                    error => BuildAndLaunchError::Internal(anyhow::anyhow!(
                        "launch augmentation failed: {error}"
                    )),
                })?;
                drop(augmentation_timer);
                return Ok(audits);
            }
        }
        Ok::<Vec<crate::augmentations::LaunchAugmentationAudit>, BuildAndLaunchError>(Vec::new())
    };
    let materialization = async {
        let materialized = materialization_handle
            .await
            .map_err(|error| {
                BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "executor materialization blocking worker failed: {error}"
                ))
            })?
            .map_err(BuildAndLaunchError::from)?;
        Ok::<_, BuildAndLaunchError>(materialized)
    };
    let (augmentation_result, materialization_result) = tokio::join!(augmentation, materialization);
    let concurrent_prerequisites_succeeded =
        augmentation_result.is_ok() && materialization_result.is_ok();
    let augmentation_audits = augmentation_result?;
    let (materialized_executor, executor_chain_attestation, current_managed_executor_identity) =
        materialization_result?;
    debug_assert!(
        concurrent_prerequisites_succeeded,
        "runtime preparation must remain strictly after augmentation and executor materialization join"
    );

    if let Some(timings) = params.launch_timings.as_ref() {
        timings.mark("runtime_prep_started");
    }
    let mut prepared_launch = if let Some(prepared) = admitted_prepared_launch {
        prepared
    } else {
        let runtime_preparation_timer = params
            .launch_timings
            .as_ref()
            .map(|timings| timings.nested("background_dispatch", "runtime_preparation"));
        let request_snapshot = effective_request_snapshot.as_deref().ok_or_else(|| {
            BuildAndLaunchError::Internal(anyhow::anyhow!(
                "fresh managed launch has no effective request snapshot"
            ))
        })?;
        let executor_chain_identity = executor_chain_attestation
            .as_ref()
            .ok_or_else(|| {
                BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "fresh managed launch has no verified executor-chain attestation"
                ))
            })?
            .identity_digest()
            .map_err(BuildAndLaunchError::from)?;
        let binding_generation_identity = engine.registered_bundle_generation_fingerprint();
        let binding_plan_context_identity = [
            request_snapshot.request_engine_generation_identity.as_str(),
            request_snapshot.registry_fingerprint.as_str(),
            request_snapshot.effective_trust_identity.as_str(),
        ]
        .join("\u{1f}");
        let binding_materialization = params
            .resolved
            .root_admission
            .as_ref()
            .ok_or_else(|| {
                BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "fresh managed launch has no admitted project materialization"
                ))
            })?
            .resolution_materialization_binding()
            .map_err(BuildAndLaunchError::Internal)?;
        let prepared = super::launch_preparation::prepare_runtime_launch_cached(
            super::launch_preparation::PrepareRuntimeLaunchRequest {
                engine,
                runtime: &selected_runtime,
                primary: &resolution,
                ref_bindings: &params.resolved.ref_bindings,
                product_selections: &params.resolved.product_selections,
                roots: &engine_roots,
                parsers: &request_snapshot.parser_dispatcher,
                trust_store: &request_snapshot.trust_store,
                principal: &params.resolved.plan_context.requested_by,
                subject_resolution_authority: &subject_resolution_authority,
                node_policy: Some(&params.state.node_policy),
                resolution_cache: Some(super::launch_preparation::PreparedResolutionCacheContext {
                    cache: &params.state.resolution_cache,
                    materialization: &binding_materialization,
                    generation_identity: &binding_generation_identity,
                    plan_context_identity: &binding_plan_context_identity,
                }),
                ref_binding_resolution_timings: params.launch_timings.as_ref(),
            },
            super::launch_preparation::PreparedLaunchSkeletonAuthority {
                subject_resolution_authority: &subject_resolution_authority,
                execution_project_authority: params.provenance.project_authority(),
                lifecycle_authority: &params.lifecycle_authority,
                protocol: &verified_protocol,
                executor_chain_identity: &executor_chain_identity,
                request_engine_generation_identity: &request_snapshot
                    .request_engine_generation_identity,
                effective_trust_identity: &request_snapshot.effective_trust_identity,
            },
        )
        .await
        .map_err(BuildAndLaunchError::from);
        drop(runtime_preparation_timer);
        prepared?
    };
    if let Some(names) = rebind_names {
        let source_capsule = admitted_capsule.ok_or_else(|| {
            BuildAndLaunchError::Internal(anyhow::anyhow!(
                "operator rebind has no admitted source capsule to re-prepare"
            ))
        })?;
        // The source's prepared launch stands for everything a binding does
        // not determine; preparation runs again for the rest.
        let rebound = Box::pin(prepare_rebound_runtime_launch(
            params,
            root_admission,
            source_capsule,
            &selected_runtime,
            &verified_protocol,
            &resolution,
            &engine_roots,
            &prepared_launch,
            names,
        ))
        .await?;
        prepared_launch = rebound;
    }
    super::launch_preparation::validate_prepared_project_result_requirement(
        &selected_runtime,
        &prepared_launch,
    )
    .map_err(BuildAndLaunchError::from)?;
    super::launch_preparation::require_prepared_project_result(&prepared_launch, params.provenance)
        .map_err(BuildAndLaunchError::from)?;
    // Every ref binding's execute capability is judged by the one check of
    // the acting key's live grant, on every path that reaches a managed
    // launch, a recovered or continued one included.
    let principal_capabilities =
        super::launch_preparation::principal_scopes(&params.resolved.plan_context.requested_by);
    admit_ref_binding_capabilities(params, thread_id, &principal_capabilities, &prepared_launch)?;
    // The launch's own sealed external-effect authority (its provider calls)
    // must fit under the ceiling it will run under, judged here, before
    // anything is sealed or spawned.
    judge_launch_effect_under_ceiling(
        params.parent_execution_context,
        metadata_template,
        prepared_launch.external_effect_authority.as_ref(),
    )?;
    let current_trust_store = match (
        recovery_trust_store.as_ref(),
        effective_request_snapshot.as_deref(),
    ) {
        (Some(trust), None) => trust,
        (None, Some(snapshot)) => &snapshot.trust_store,
        _ => {
            return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                "managed launch current-policy trust authority is ambiguous"
            )));
        }
    };
    super::admitted_trust::validate_managed_current_trust(
        engine,
        &params.state.node_policy,
        current_trust_store,
        &resolution,
        &prepared_launch,
        &selected_runtime.yaml.launch_contract.primary_allowed_trust,
    )
    .map_err(BuildAndLaunchError::Internal)?;
    let evidence_publication = super::persistent_session::prepare_or_verify_evidence_attachments(
        params.state,
        &selected_runtime.yaml.launch_contract.evidence_attachments,
        &super::persistent_session::LaunchAuthority {
            acting_principal: params.acting_principal,
            handler_context: params.handler_context,
            threads: &[thread_id],
            route_capabilities: &principal_capabilities,
        },
        params.parameters,
        &mut prepared_launch,
        admitted_capsule.is_some(),
    )
    .map_err(BuildAndLaunchError::Internal)?;
    // A cross-site continuation inherits the source's portable outer program,
    // but persistent-session capsules bind node-local realization and must be
    // admitted again on the target. The transferred source capsule remains
    // the authority for the cross-site program comparison above; its inner
    // capsule hashes are never treated as target-local recovery coordinates.
    let cross_site_continuation = transferred_continuation_capsule.is_some();
    if cross_site_continuation {
        super::persistent_session::reset_for_cross_site_admission(
            engine,
            &params.resolved.plan_context.requested_by,
            &mut prepared_launch,
            &engine_roots,
            &subject_resolution_authority,
        )
        .map_err(BuildAndLaunchError::Internal)?;
    }
    let recovering_local_capsule = admitted_capsule.is_some() && !cross_site_continuation;
    if !recovering_local_capsule {
        if let Some(parent) = params.parent_execution_context {
            let (filesystem, network) =
                super::execution_realization::admitted_parent_isolation_ceilings(
                    params.state,
                    &parent.parent_thread_id,
                )
                .map_err(BuildAndLaunchError::Internal)?;
            prepared_launch.filesystem_authority_ceiling = prepared_launch
                .filesystem_authority_ceiling
                .intersect(filesystem);
            prepared_launch.network_authority_ceiling =
                prepared_launch.network_authority_ceiling.intersect(network);
            prepared_launch.resource_authority_ceiling =
                prepared_launch.resource_authority_ceiling.intersect(
                    super::execution_realization::admitted_parent_resource_authority_ceiling(
                        params.state,
                        &parent.parent_thread_id,
                    )
                    .map_err(BuildAndLaunchError::Internal)?,
                );
        }
        // Dependency admission happens next. Refuse an outer target that its
        // inherited ceiling denies before any persistent-session capsule can
        // be minted beneath that widened launch.
        prepared_launch
            .resource_authority_ceiling
            .admits(prepared_launch.target_requirement.as_ref())
            .map_err(BuildAndLaunchError::Internal)?;
    }
    let outer_filesystem_authority_ceiling = prepared_launch.filesystem_authority_ceiling;
    let outer_network_authority_ceiling = prepared_launch.network_authority_ceiling;
    let outer_resource_authority_ceiling = prepared_launch.resource_authority_ceiling;
    let mut pending_session_publications =
        super::persistent_session::admit_or_verify_prepared_sessions(
            params.state,
            engine,
            &mut prepared_launch,
            &subject_resolution_authority,
            admitted_capsule.is_some() && !cross_site_continuation,
            params.handler_context,
            &engine_roots,
            outer_filesystem_authority_ceiling,
            outer_network_authority_ceiling,
            outer_resource_authority_ceiling,
        )
        .map_err(|error| {
            super::persistent_session::classify_prepared_session_admission_error(&error)
                .map(BuildAndLaunchError::from)
                .unwrap_or_else(|| BuildAndLaunchError::Internal(error))
        })?;
    pending_session_publications.include_evidence_publication(evidence_publication);
    if let Some(outputs) = params.provenance.project_authority().workspace_outputs() {
        super::workspace_outputs::admission::verify_prepared_partition(
            &prepared_launch,
            &outputs.partition,
            requires_own_output_recipe,
        )?;
        super::workspace_outputs::admission::validate_current_bounds(
            params.state,
            &outputs.partition,
        )?;
        super::workspace_outputs::admission::validate_input_mounts(
            engine,
            &resolution,
            &prepared_launch,
            &outputs.partition,
        )?;
    } else if super::workspace_outputs::admission::requires_output_partition(&prepared_launch)? {
        return Err(BuildAndLaunchError::CapabilityRejected {
            reason: "prepared output recipe has no paired workspace authority".to_owned(),
        });
    }
    super::prepared_content_identity::bind_prepared_content_identity(
        &mut resolution,
        &prepared_launch,
        admitted_capsule.is_some(),
    )
    .map_err(BuildAndLaunchError::Internal)?;
    let effective_caps = if let Some(capsule) = admitted_capsule.as_ref() {
        // Capability authority is part of the admitted execution closure.
        // Recovery must not reopen the composed item or its runtime-authority
        // manifest: either could have changed or disappeared after admission.
        // The launch mode may assert an exact captured set, but it cannot
        // derive, mint, or widen the capsule's sealed authority.
        recover_admitted_effective_caps(
            &capsule.effective_caps,
            params.capability_policy,
            &params.resolved.item_ref,
        )?
    } else {
        let composed_effective_caps = derive_effective_caps(&resolution.composed);
        ryeos_bundle::runtime_authority::reject_disallowed_composed_grants(
            &composed_effective_caps,
        )
        .map_err(|error| BuildAndLaunchError::CapabilityRejected {
            reason: error.to_string(),
        })?;
        // Project-minted runtime authority is the operator's alone, judged
        // on the key this launch acts for (a schedule fire acts for its
        // registrant, never the node key).
        let project_mint = ryeos_app::runtime_capability_admission::ProjectMint::for_requesting_key(
            &params.state.config.app_root,
            &engine.trust_store,
            params.acting_principal,
        );
        let mut runtime_capability_caps = crate::dispatch::mint_runtime_capability_caps(
            resolution.composed.composed.get("requires"),
            &params.resolved.resolved_item,
            resolution.effective_trust_class,
            engine,
            project_mint,
        )
        .map_err(|reason| BuildAndLaunchError::CapabilityRejected { reason })?;
        // A bundle state access cap joins the minted set only when the signed
        // manifest backs the namespace this launch resolves. Whether the
        // caller may open it is judged by the capability policy below.
        runtime_capability_caps.extend(
            ryeos_app::runtime_capability_admission::mint_state_home_cap(
                resolution.composed.composed.get("requires"),
                &params.resolved.resolved_item,
                resolution.effective_trust_class,
                engine,
                params.parameters,
                project_mint,
            )
            .map_err(state_home_launch_error)?,
        );
        // A follow child may only run what its parent could have dispatched:
        // the parent's capabilities are judged by the same check, against the
        // same kind projection, that a callback child and a follow's own spawn
        // use, so the two never disagree on the capability or on the refusal.
        if let CapabilityPolicy::FollowChildHybrid {
            parent_effective_caps,
        } = &params.capability_policy
        {
            super::runtime_dispatch::enforce_callback_caps(
                &params.resolved.item_ref,
                parent_effective_caps,
                &params.state.authorizer,
                &params.state.engine.kinds,
            )
            .map_err(|error| BuildAndLaunchError::LaunchPreparation(Box::new(error)))?;
        }
        apply_capability_policy(
            composed_effective_caps,
            runtime_capability_caps,
            params.capability_policy,
            &params.resolved.item_ref,
            params.acting_principal,
        )?
    };
    // The launch is judged again here, on every path that reaches a managed
    // launch (a request, a schedule fire, a resume, a continuation, a callback
    // child), against the acting key's live grant.
    admit_launch_gate(
        params.state,
        &ryeos_app::launch_authority::LaunchInputs::for_launch(
            params.state,
            params.acting_principal,
            params.handler_context,
            Some(&params.resolved.resolved_item.canonical_ref),
            &effective_caps,
            &[thread_id],
        ),
        &params.resolved.item_ref,
    )?;

    if params
        .provenance
        .project_authority()
        .workspace_outputs()
        .is_some()
        && selected_runtime
            .yaml
            .required_caps
            .iter()
            .any(|cap| ryeos_runtime::cap_matches(cap, "ryeos.runtime.dedicated_session.start"))
    {
        return Err(BuildAndLaunchError::CapabilityRejected {
            reason:
                "session-bound candidate disposition does not admit workspace output partitions"
                    .to_owned(),
        });
    }

    // Capture the complete hook policy after every declared augmentation and
    // capability derivation, then lock/validate/finalize the exact resolution
    // before any capsule, callback token, or runtime envelope can exist.
    let (effective_program, pending_external_realization) = if admitted_capsule.is_some() {
        let hooks = engine
            .kinds
            .get(&params.resolved.resolved_item.kind)
            .and_then(|schema| schema.execution.as_ref())
            .and_then(|execution| execution.hooks.as_ref())
            .ok_or_else(|| {
                BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "recovered hook-capable launch has no signed kind hook contract"
                ))
            })?;
        let plan_value = resolution
            .composed
            .derived
            .get(&hooks.plan_derived)
            .ok_or_else(|| {
                BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "recovered effective program has no captured `{}` plan",
                    hooks.plan_derived
                ))
            })?;
        let plan = ryeos_engine::hooks::EffectiveHookPlan::from_value(plan_value)
            .map_err(|error| BuildAndLaunchError::Internal(anyhow::anyhow!(error)))?;
        super::effective_program_projection::validate_captured_hook_plan_pre_spawn(&plan)
            .map_err(BuildAndLaunchError::from)?;
        super::admitted_trust::validate_hook_plan_current_trust(engine, current_trust_store, &plan)
            .map_err(BuildAndLaunchError::Internal)?;

        ryeos_app::external_content::product_composition::admit_root_product_selections(
            params.state,
            &params.resolved.current_site_id,
            engine,
            &engine_roots,
            params
                .resolved
                .root_admission
                .as_ref()
                .ok_or_else(|| {
                    BuildAndLaunchError::Internal(anyhow::anyhow!(
                        "recovered selection has no root admission"
                    ))
                })?
                .resolution_subject_authority(),
            &mut resolution,
            params.resolved.requested_by.as_deref(),
            params.handler_context,
            &params.resolved.product_selections,
            None,
            true,
        )
        .map_err(BuildAndLaunchError::Internal)?;
        let recovered_external =
            ryeos_app::external_content_admission::recover_external_realizations(
                params.state,
                &resolution,
            )
            .map_err(BuildAndLaunchError::Internal)?;
        let recovered_derived =
            ryeos_engine::effective_program::take_recovered_effective_program_derived(
                &mut resolution,
            );
        let validation = engine
            .effective_validators
            .validate(&params.resolved.resolved_item.kind, &resolution)
            .map_err(BuildAndLaunchError::from)?;
        let candidate = ryeos_engine::effective_program::relock_recovered_effective_program(
            resolution,
            validation,
            recovered_derived,
        )
        .map_err(BuildAndLaunchError::from)?;
        let finalization_materialization = params
            .resolved
            .root_admission
            .as_ref()
            .map(|admission| admission.resolution_materialization_binding())
            .transpose()
            .map_err(BuildAndLaunchError::Internal)?;
        let finalization_project = finalization_materialization
            .as_ref()
            .map(|binding| binding.authoritative_project_content())
            .transpose()
            .map_err(BuildAndLaunchError::Internal)?
            .flatten()
            .map(|(root, content)| {
                (
                    root,
                    content as &dyn ryeos_engine::project_content::AuthoritativeProjectContent,
                )
            });
        let finalization_proof = ryeos_engine::effective_program::prove_finalization_authority(
            &candidate,
            engine
                .kinds
                .get(&params.resolved.resolved_item.kind)
                .and_then(|schema| schema.external_content_contract()),
            &[],
            &engine_roots,
            finalization_project,
            recovered_external
                .as_ref()
                .map(|captured| captured.finalization_evidence()),
            None,
        )
        .map_err(BuildAndLaunchError::from)?;
        (
            ryeos_engine::effective_program::finalize_effective_program(
                candidate,
                finalization_proof,
            )
            .map_err(BuildAndLaunchError::from)?,
            None,
        )
    } else {
        let request_snapshot = effective_request_snapshot.as_deref().ok_or_else(|| {
            BuildAndLaunchError::Internal(anyhow::anyhow!(
                "fresh hook capture has no effective request snapshot"
            ))
        })?;
        let materialization = params
            .resolved
            .root_admission
            .as_ref()
            .ok_or_else(|| {
                BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "fresh hook capture has no root admission"
                ))
            })?
            .resolution_materialization_binding()
            .map_err(BuildAndLaunchError::Internal)?;
        super::effective_program_projection::capture_and_finalize_fresh_effective_program(
            params.state,
            &params.resolved.current_site_id,
            engine,
            &params.resolved.resolved_item.kind,
            resolution,
            &effective_caps,
            &engine_roots,
            &request_snapshot.parser_dispatcher,
            &request_snapshot.trust_store,
            Some(&materialization),
            inherited_external_realizations.as_ref(),
            params.resolved.requested_by.as_deref(),
            params.handler_context,
            &params.resolved.product_selections,
        )
        .map_err(BuildAndLaunchError::from)?
    };
    if admitted_capsule.is_none() {
        let (filesystem, network) =
            super::execution_realization::project_launch_isolation_ceilings(
                params.state,
                engine,
                &params.resolved.resolved_item.kind,
                Some(effective_program.resolution()),
                params
                    .parent_execution_context
                    .map(|parent| parent.parent_thread_id.as_str()),
            )
            .map_err(BuildAndLaunchError::Internal)?;
        prepared_launch.filesystem_authority_ceiling = filesystem;
        prepared_launch.network_authority_ceiling = network;
        prepared_launch.resource_authority_ceiling =
            super::execution_realization::project_launch_resource_authority_ceiling(
                params.state,
                engine,
                &params.resolved.resolved_item.kind,
                Some(effective_program.resolution()),
                params
                    .parent_execution_context
                    .map(|parent| parent.parent_thread_id.as_str()),
            )
            .map_err(BuildAndLaunchError::Internal)?;
    }
    // The current managed protocol grants callback and thread-auth authority.
    // A captured-filesystem child must select a callback-free direct protocol;
    // silently passing those bearers would contradict its admitted ceiling.
    if prepared_launch.filesystem_authority_ceiling
        == ryeos_engine::isolation::IsolationFilesystemAuthorityCeiling::CapturedExecution
    {
        return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
            "captured execution cannot grant managed runtime callback or thread-auth authority"
        )));
    }
    if prepared_launch.network_authority_ceiling
        == ryeos_engine::isolation::IsolationNetworkAuthorityCeiling::Isolated
        && !params.state.isolation.is_enforced()
    {
        return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
            "managed isolated network authority requires enforced isolation"
        )));
    }
    prepared_launch
        .resource_authority_ceiling
        .admits(prepared_launch.target_requirement.as_ref())
        .map_err(BuildAndLaunchError::Internal)?;
    if let Some(target) = &prepared_launch.target_requirement {
        target
            .validate_current_platform()
            .map_err(BuildAndLaunchError::Internal)?;
    }
    let admitted_artifact_identity = match (
        current_managed_selection.as_ref(),
        current_managed_executor_identity.as_ref(),
    ) {
        (Some(selection), Some(executor_identity)) => {
            ryeos_app::thread_lifecycle::managed_runtime_identity::managed_runtime_artifact_identity(
                selection,
                executor_identity,
            )
            .map_err(BuildAndLaunchError::Internal)?
        }
        (None, None) => {
            // Recovery and transferred continuation reconstruct exclusively
            // from their retained capsule. Current registries may narrow trust
            // but must not substitute a new runtime, protocol, or executor
            // identity.
            ryeos_state::objects::AdmittedLaunchArtifactIdentity::ManagedRuntime {
                runtime_ref: selected_runtime.canonical_ref.to_string(),
                runtime_content_hash: selected_runtime.raw_content_digest.clone(),
                runtime_signer_fingerprint: selected_runtime.signer_fingerprint.clone(),
                protocol_ref: verified_protocol.canonical_ref.clone(),
                protocol_content_hash: verified_protocol.raw_content_digest.clone(),
                protocol_signer_fingerprint: verified_protocol.signer_fingerprint.clone(),
                executor_ref: executor_ref.clone(),
                executor_content_hash: materialized_executor.content_hash.clone(),
                executor_bundle_manifest_hash: materialized_executor.bundle_manifest_hash.clone(),
                executor_bundle_signer_fingerprint: materialized_executor
                    .bundle_signer_fingerprint
                    .clone(),
            }
        }
        _ => {
            return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                "fresh managed runtime and executor identities were not reconstructed as one pair"
            )));
        }
    };
    admitted_artifact_identity
        .validate()
        .map_err(BuildAndLaunchError::Internal)?;
    if persisted_admitted_capsule.is_some() {
        params
            .state
            .state_store
            .verify_admitted_artifact_identity(thread_id, &admitted_artifact_identity)
            .map_err(BuildAndLaunchError::Internal)?;
    } else if let Some(persisted) = metadata_template
        && let Some(expected) = persisted.admitted_artifact_identity.as_ref()
        && expected != &admitted_artifact_identity
    {
        return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
            "installed runtime/protocol/executor identity no longer matches the admitted launch capsule: admitted={expected:?}, installed={admitted_artifact_identity:?}"
        )));
    }
    let (executor_blob_hash, pending_executor_blob) =
        if let Some(capsule) = admitted_capsule.as_ref() {
            let ryeos_state::objects::AdmittedExecutionClosure::ManagedRuntime {
                executor_blob_hash,
                ..
            } = &capsule.execution_closure
            else {
                return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "managed recovery found a non-managed admitted execution closure"
                )));
            };
            (executor_blob_hash.clone(), None)
        } else {
            let (hash, publication) =
                stage_managed_executor_blob(params.state, &materialized_executor)?;
            (hash, Some(publication))
        };
    // Credentials are read only after the installed runtime closure has been
    // matched to the authoritative capsule. A failed recovery attempt cannot
    // obtain secrets for substituted code. A rebound successor's capsule is
    // compared with its source only once its metadata is complete, so its
    // credentials are read after that comparison, further down.
    let secret_env_before_metadata = match rebind_names {
        None => Some(read_launch_secret_env(params, &prepared_launch)?),
        Some(_) => None,
    };
    let native_resume = selected_runtime.yaml.native_resume.clone();
    let (checkpoint_dir, checkpoint_authority) = if native_resume.is_some() {
        let thread_state = ryeos_app::launch_metadata::daemon_thread_state_dir(
            &params.state.config.app_root,
            thread_id,
        );
        let thread_state =
            lillux::PinnedDirectory::open_or_create(&thread_state).map_err(|error| {
                BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "failed to pin thread state for replay-aware runtime `{}`: {error}",
                    params.resolved.item_ref
                ))
            })?;
        let current_checkpoint = thread_state
            .open_or_create_child(
                OsStr::new(ryeos_app::launch_metadata::CHECKPOINTS_SUBDIR),
                0o700,
            )
            .map_err(|error| {
                BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "failed to allocate pinned checkpoint dir for replay-aware runtime `{}`: {error}",
                    params.resolved.item_ref
                ))
            })?;
        let checkpoint = if let Some(retained) = &params.pre_pinned_checkpoint_authority {
            if !retained
                .is_same_directory(&current_checkpoint)
                .map_err(|error| {
                    BuildAndLaunchError::Internal(anyhow::anyhow!(
                        "compare retained checkpoint authority for `{}`: {error}",
                        params.resolved.item_ref
                    ))
                })?
            {
                return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "retained checkpoint authority for `{}` was replaced before launch",
                    params.resolved.item_ref
                )));
            }
            Arc::clone(retained)
        } else {
            Arc::new(current_checkpoint)
        };
        (Some(checkpoint.path().to_path_buf()), Some(checkpoint))
    } else {
        (None, None)
    };
    let checkpoint_resume_mode = effective_checkpoint_resume_mode(
        params.checkpoint_resume_mode,
        selected_runtime.yaml.replay_continuation,
    );
    let is_resume = checkpoint_resume_mode.injects_resume_env() && native_resume.is_some();
    if checkpoint_resume_mode.copies_predecessor_checkpoint() && native_resume.is_some() {
        let previous = params.previous_thread_id.ok_or_else(|| {
            BuildAndLaunchError::Internal(anyhow::anyhow!(
                "machine continuation of `{}` has no predecessor thread",
                params.resolved.item_ref
            ))
        })?;
        let successor_authority = checkpoint_authority.as_deref().ok_or_else(|| {
            BuildAndLaunchError::Internal(anyhow::anyhow!(
                "machine continuation of `{}` has no checkpoint authority",
                params.resolved.item_ref
            ))
        })?;
        let previous_dir = ryeos_app::launch_metadata::daemon_checkpoint_dir(
            &params.state.config.app_root,
            previous,
        );
        let previous_authority = lillux::PinnedDirectory::open(&previous_dir)
            .map_err(|error| {
                BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "pin predecessor checkpoint directory: {error}"
                ))
            })?
            .ok_or_else(|| {
                BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "machine continuation of `{}`: predecessor `{previous}` has no checkpoint directory",
                    params.resolved.item_ref
                ))
            })?;
        if !ryeos_runtime::CheckpointWriter::copy_latest_pinned(
            &previous_authority,
            successor_authority,
        )
        .map_err(|error| {
            BuildAndLaunchError::Internal(anyhow::anyhow!("copy-forward checkpoint: {error}"))
        })? {
            return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                "machine continuation of `{}`: predecessor `{previous}` has no checkpoint to resume from",
                params.resolved.item_ref
            )));
        }
    }
    let pending_project_snapshot: Option<super::CapturedProjectGeneration> = None;
    let freshly_minted_accounting_scope;
    let admitted_execution_closure = match (admitted_capsule.as_ref(), cross_site_continuation) {
        (Some(capsule), false) => capsule.execution_closure.clone(),
        (Some(capsule), true) => {
            let ryeos_state::objects::AdmittedExecutionClosure::ManagedRuntime {
                runtime_descriptor_document,
                protocol_descriptor_document,
                ..
            } = &capsule.execution_closure
            else {
                return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "cross-site managed continuation found a non-managed admitted execution closure"
                )));
            };
            // Runtime, protocol, and executor documents are immutable portable
            // program authority already captured by the source capsule. Only
            // the prepared runtime/session projection is node-local and was
            // rebuilt above against the target engine and substrate.
            ryeos_state::objects::AdmittedExecutionClosure::ManagedRuntime {
                prepared_runtime_launch: serde_json::to_value(&prepared_launch).map_err(
                    |error| {
                        BuildAndLaunchError::Internal(anyhow::anyhow!(
                            "serialize target-admitted prepared launch: {error}"
                        ))
                    },
                )?,
                runtime_descriptor_document: runtime_descriptor_document.clone(),
                protocol_descriptor_document: protocol_descriptor_document.clone(),
                executor_blob_hash: executor_blob_hash.clone(),
            }
        }
        (None, _) => ryeos_state::objects::AdmittedExecutionClosure::ManagedRuntime {
            prepared_runtime_launch: serde_json::to_value(&prepared_launch).map_err(|error| {
                BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "serialize admitted prepared launch: {error}"
                ))
            })?,
            runtime_descriptor_document: capture_managed_descriptor_document(
                &selected_runtime.descriptor_path,
                &selected_runtime.raw_content_digest,
                &selected_runtime.signer_fingerprint,
                &engine.node_trust_store,
            )?,
            protocol_descriptor_document: capture_managed_descriptor_document(
                &verified_protocol.descriptor_path,
                &verified_protocol.raw_content_digest,
                &verified_protocol.signer_fingerprint,
                &engine.node_trust_store,
            )?,
            executor_blob_hash: executor_blob_hash.clone(),
        },
    };
    // A rebound successor keeps the source's descriptor documents and
    // executor blob exactly and seals the re-prepared launch beside them.
    let admitted_execution_closure = match (rebind_names, admitted_execution_closure) {
        (None, closure) => closure,
        (
            Some(_),
            ryeos_state::objects::AdmittedExecutionClosure::ManagedRuntime {
                prepared_runtime_launch: _,
                runtime_descriptor_document,
                protocol_descriptor_document,
                executor_blob_hash,
            },
        ) => ryeos_state::objects::AdmittedExecutionClosure::ManagedRuntime {
            prepared_runtime_launch: serde_json::to_value(&prepared_launch).map_err(|error| {
                BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "serialize rebound prepared launch: {error}"
                ))
            })?,
            runtime_descriptor_document,
            protocol_descriptor_document,
            executor_blob_hash,
        },
        (Some(_), _) => {
            return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                "operator rebind found a non-managed admitted execution closure"
            )));
        }
    };
    let launch_metadata = {
        let original_pushed_head_ref =
            ryeos_app::launch_metadata::OriginalPushedHeadRef::from_provenance(params.provenance);
        // A continuation keeps the generation its source was admitted under;
        // a fresh launch records the node's current one.
        let mut metadata = metadata_template.cloned().unwrap_or_else(|| {
            ryeos_app::launch_metadata::RuntimeLaunchMetadata::admitted(format!(
                "sha256:{}",
                params.state.node_policy.generation_digest()
            ))
        });
        let inherited_stable_project_identity = pending_project_snapshot
            .as_ref()
            .map(|generation| generation.stable_project_identity.clone())
            .or_else(|| {
                metadata_template
                    .and_then(|template| template.resume_context.as_ref())
                    .and_then(|resume| resume.stable_project_identity.clone())
            });
        let stable_project_identity = match inherited_stable_project_identity {
            Some(identity) => Some(identity),
            None if matches!(
                &params.resolved.plan_context.project_context,
                ryeos_engine::contracts::ProjectContext::None
            ) =>
            {
                None
            }
            None => Some(
                ryeos_app::launch_metadata::StableProjectIdentity::from_path(
                    params.provenance.original_project_path(),
                    &params.resolved.origin_site_id,
                )
                .map_err(BuildAndLaunchError::Internal)?,
            ),
        };
        let project_authority = params.provenance.project_authority().clone();
        let local_overlay_root = matches!(
            project_authority.environment(),
            ryeos_state::objects::EnvironmentAuthority::ProjectOverlay { .. }
        )
        .then(|| params.provenance.original_project_path().to_path_buf());
        // A continuation keeps the identity its source recorded when the live
        // root was first admitted; a fresh launch records its own.
        let live_root_identity = match metadata_template
            .and_then(|template| template.resume_context.as_ref())
            .and_then(|resume| resume.live_root_identity.clone())
        {
            Some(identity) => Some(identity),
            None => ryeos_app::launch_metadata::ResumeContext::live_root_identity_for(
                &project_authority,
                params.provenance,
            )
            .map_err(BuildAndLaunchError::Internal)?,
        };
        // A continuation keeps the workspace its source was confined to.
        let confined_workspace =
            match metadata_template.and_then(|template| template.resume_context.as_ref()) {
                Some(resume) => resume.confined_workspace.clone(),
                None => params
                    .provenance
                    .confined_workspace()
                    .map(Path::to_path_buf),
            };
        metadata = metadata
            .with_launch_driver(ryeos_state::objects::ExecutionLaunchDriver::ManagedRuntime)
            .with_admitted_artifact_identity(admitted_artifact_identity)
            .with_admitted_execution_closure(admitted_execution_closure)
            .with_resume_context(ryeos_app::launch_metadata::ResumeContext {
                kind: params.resolved.kind.clone(),
                item_ref: params.resolved.item_ref.clone(),
                ref_bindings: params.resolved.ref_bindings.clone(),
                product_selections: params.resolved.product_selections.clone(),
                launch_mode: params.resolved.launch_mode.clone(),
                parameters: params.parameters.clone(),
                project_context: params.resolved.plan_context.project_context.clone(),
                project_authority,
                lifecycle_authority: params.lifecycle_authority,
                stable_project_identity,
                local_overlay_root,
                original_snapshot_hash: pending_project_snapshot
                    .as_ref()
                    .map(|publication| publication.snapshot_hash.clone())
                    .or_else(|| params.provenance.pinned_snapshot_hash().map(str::to_owned))
                    .or_else(|| {
                        metadata_template
                            .and_then(|template| template.resume_context.as_ref())
                            .and_then(|resume| resume.original_snapshot_hash.clone())
                    }),
                original_pushed_head_ref,
                state_root: params
                    .provenance
                    .state_root_override()
                    .map(Path::to_path_buf),
                current_site_id: params.resolved.current_site_id.clone(),
                origin_site_id: params.resolved.origin_site_id.clone(),
                requested_by: params.resolved.plan_context.requested_by.clone(),
                execution_hints: params.resolved.plan_context.execution_hints.clone(),
                scheduled_fire: params.resolved.plan_context.scheduled_fire.clone(),
                effective_caps: effective_caps.clone(),
                parent_delegation_caps: metadata_template
                    .and_then(|template| template.resume_context.as_ref())
                    .and_then(|resume| resume.parent_delegation_caps.clone()),
                thread_ceiling: resolve_thread_ceiling(params, metadata_template),
                // Sealed by the spawn that admitted the child and carried
                // unchanged by every continuation of it; never derived from
                // action params or any runtime-supplied field.
                workspace_input: metadata_template
                    .and_then(|template| template.resume_context.as_ref())
                    .and_then(|resume| resume.workspace_input.clone()),
                evaluator_origin_chain: resolve_evaluator_origin_chain(params, metadata_template),
                executor_ref: Some(executor_ref.clone()),
                runtime_ref: Some(selected_runtime.canonical_ref.to_string()),
                live_root_identity,
                confined_workspace,
            });
        // A continuation keeps the authority that covered its seed (the
        // admitting principal, or the operator follow-up's sender); a fresh
        // root records the caller that lent it its declared caps and, when that
        // caller authenticated under an authorized-key grant, the grant digest.
        metadata =
            with_root_covering_authority(metadata, params.acting_principal, params.handler_context);
        if let Some(native_resume) = native_resume {
            metadata = metadata.with_native_resume(native_resume);
        }
        if let Some(checkpoint_dir) = checkpoint_dir.clone() {
            metadata = metadata.with_checkpoint_dir(checkpoint_dir);
        }
        let (scope, minted) =
            resolve_accounting_scope(params, metadata_template, &prepared_launch)?;
        let deadline_hold_back_ms = resolve_deadline_hold_back_ms(
            params,
            metadata_template,
            scope.as_ref(),
            lillux::time::timestamp_millis(),
        )?;
        metadata = metadata.with_deadline_hold_back_ms(deadline_hold_back_ms);
        // A continuation keeps the reserve its predecessor sealed; a fresh
        // thread seals its own at its first launch.
        if let Some(sealed) = metadata_template.and_then(|template| template.deadline_reserve_ms) {
            metadata = metadata.with_deadline_reserve_ms(sealed);
        }
        if let Some(scope) = scope {
            metadata = metadata.with_accounting_scope(scope);
        }
        freshly_minted_accounting_scope = minted;
        if let Some(names) = rebind_names {
            let source_capsule = admitted_capsule.ok_or_else(|| {
                BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "operator rebind has no admitted source capsule to compare with"
                ))
            })?;
            metadata =
                seal_rebound_launch_metadata(metadata, source_capsule, &prepared_launch, names)?;
        }
        Some(metadata)
    };
    // In rebind mode the comparison with the source capsule has just passed;
    // only now are the re-prepared launch's credentials read.
    let secret_env = match secret_env_before_metadata {
        Some(secret_env) => secret_env,
        None => read_launch_secret_env(params, &prepared_launch)?,
    };
    Ok(PreparedManagedLaunchAuthority {
        effective_program,
        prepared_launch,
        secret_env,
        effective_caps,
        selected_runtime,
        verified_protocol,
        materialized_executor,
        checkpoint_dir,
        checkpoint_authority,
        is_resume,
        launch_metadata,
        pending_project_snapshot,
        pending_executor_blob,
        pending_external_realization,
        pending_session_publications: Some(pending_session_publications),
        augmentation_audits,
        node_requirements_met_by,
        freshly_minted_accounting_scope,
        selected_resources: None,
    })
}

/// Read the secrets a managed launch delivers to its runtime: the item's
/// declared secrets and the ones launch preparation requires. The caller
/// decides when; this must not run before the launch's closure has been
/// matched to the capsule that admits it.
fn read_launch_secret_env(
    params: &BuildAndLaunchParams<'_>,
    prepared_launch: &super::launch_preparation::PreparedRuntimeLaunch,
) -> Result<ryeos_engine::contracts::DeliveredSecretEnv, BuildAndLaunchError> {
    let mut secret_requirements = build_secret_requirements(params.metadata_required_secrets);
    merge_prepared_secret_requirements(
        &mut secret_requirements,
        &prepared_launch.required_secrets,
    )?;
    let secret_names: Vec<String> = secret_requirements
        .iter()
        .map(|requirement| requirement.name.clone())
        .collect();
    ryeos_app::vault::authorize_secret_delivery(
        &params.state.secret_sources(),
        ryeos_app::vault::SecretRecipient {
            principal: params.acting_principal,
            lineage: if params.parent_execution_context.is_none() {
                ryeos_app::vault::RecipientLineage::RootExecution
            } else {
                ryeos_app::vault::RecipientLineage::Child
            },
        },
        &secret_names,
        params.provenance.project_authority(),
    )
    .map_err(|error| match error {
        VaultReadError::MissingSecrets { names, .. } => BuildAndLaunchError::MissingSecrets {
            item_ref: params.resolved.item_ref.clone(),
            secrets: missing_secrets_from_requirements(&names, &secret_requirements),
        },
        // An authorization refusal carrying the ceiling's own code.
        VaultReadError::NameRefused(refusal) => {
            BuildAndLaunchError::LaunchPreparation(Box::new(DispatchError::LaunchPolicyForbidden {
                code: refusal.code().to_owned(),
                message: refusal.to_string(),
                binding: None,
            }))
        }
        // A recipient that may not receive the node's own secrets is refused
        // by its own code, never given an empty value.
        error @ VaultReadError::PrincipalVaultUnavailable { .. } => {
            BuildAndLaunchError::LaunchPreparation(Box::new(DispatchError::LaunchPolicyForbidden {
                code: ryeos_app::vault::PRINCIPAL_VAULT_UNAVAILABLE.to_owned(),
                message: error.to_string(),
                binding: None,
            }))
        }
        error @ VaultReadError::AuthorityViolation(_) => {
            BuildAndLaunchError::Internal(anyhow::anyhow!("vault read refused: {error}"))
        }
        VaultReadError::Internal(error) => {
            let failed = anyhow::anyhow!("vault read failed: {error:#}");
            // A refusal declared below (a sealed store holding a blocked name)
            // stays in the chain so the dispatch layer answers it by its code.
            match ryeos_engine::caller_refusal::CallerRefusal::in_chain(&error) {
                Some(refusal) => {
                    BuildAndLaunchError::Internal(refusal.into_error().context(failed))
                }
                None => BuildAndLaunchError::Internal(failed),
            }
        }
    })
}

/// Decode the prepared launch a managed capsule admitted.
fn admitted_prepared_runtime_launch(
    capsule: &ryeos_state::objects::AdmittedLaunchCapsule,
) -> Result<super::launch_preparation::PreparedRuntimeLaunch, BuildAndLaunchError> {
    let ryeos_state::objects::AdmittedExecutionClosure::ManagedRuntime {
        prepared_runtime_launch,
        ..
    } = &capsule.execution_closure
    else {
        return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
            "admitted capsule has no managed prepared launch"
        )));
    };
    serde_json::from_value(prepared_runtime_launch.clone()).map_err(|error| {
        BuildAndLaunchError::Internal(anyhow::anyhow!(
            "decode admitted prepared runtime launch: {error}"
        ))
    })
}

/// The runtime fact contract sealed in a managed capsule's runtime descriptor.
fn admitted_runtime_fact_contract(
    capsule: &ryeos_state::objects::AdmittedLaunchCapsule,
) -> Result<BTreeMap<String, ryeos_engine::runtime_registry::RuntimeFactDecl>, BuildAndLaunchError>
{
    let ryeos_state::objects::AdmittedExecutionClosure::ManagedRuntime {
        runtime_descriptor_document,
        ..
    } = &capsule.execution_closure
    else {
        return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
            "admitted capsule has no managed runtime descriptor"
        )));
    };
    let runtime: ryeos_engine::runtime_registry::RuntimeYaml = serde_yaml::from_str(
        &lillux::signature::strip_signature_lines(runtime_descriptor_document),
    )
    .map_err(|error| {
        BuildAndLaunchError::Internal(anyhow::anyhow!(
            "decode admitted runtime descriptor: {error}"
        ))
    })?;
    Ok(runtime.launch_contract.runtime_facts)
}

/// Run launch preparation again for an operator rebind successor and join
/// its result onto the prepared launch the source capsule admitted.
///
/// Taken from the source capsule: the primary resolution, the runtime
/// descriptor with its launch contract, the protocol, and the executor the
/// result will run on.
///
/// Taken from the node as it is now: the stated ref bindings' items, the
/// signed configuration the contract's config inputs name, the request
/// snapshot (parsers and trust) of the project materialization the successor
/// holds, and the launch preparer registered for the runtime. The caller has
/// already refused unless the installed runtime descriptor is byte-for-byte
/// the sealed one, so that preparer and its handler configuration are the
/// ones the sealed contract names; the preparer's own executable is the
/// installed bundle's and is not pinned by the capsule.
///
/// Every check launch preparation makes for a first admission applies: the
/// principal must be authorized to execute each bound item, and each must
/// resolve, be of an allowed kind and space, and be trusted.
#[allow(clippy::too_many_arguments)]
async fn prepare_rebound_runtime_launch(
    params: &BuildAndLaunchParams<'_>,
    root_admission: &ryeos_app::thread_lifecycle::RootExecutionAdmission,
    source_capsule: &ryeos_state::objects::AdmittedLaunchCapsule,
    selected_runtime: &ryeos_engine::runtime_registry::VerifiedRuntime,
    verified_protocol: &ryeos_engine::protocols::VerifiedProtocol,
    resolution: &ryeos_engine::resolution::ResolutionOutput,
    engine_roots: &ryeos_engine::item_resolution::ResolutionRoots,
    admitted_prepared_launch: &super::launch_preparation::PreparedRuntimeLaunch,
    names: &BTreeSet<String>,
) -> Result<super::launch_preparation::PreparedRuntimeLaunch, BuildAndLaunchError> {
    let engine = params.provenance.request_engine();
    let subject_resolution_authority = root_admission.resolution_subject_authority().clone();
    let resolution_project_root = root_admission.resolution_workspace();
    let request_snapshot = match root_admission
        .admit_current_request_snapshot()
        .map_err(BuildAndLaunchError::Internal)?
    {
        Some(admitted) => engine.effective_request_snapshot_under_admitted_authority(
            resolution_project_root.ok_or_else(|| {
                anyhow::anyhow!("admitted pinned request snapshot has no execution project root")
            })?,
            &admitted,
        ),
        None if subject_resolution_authority
            .operational_generation()
            .is_some() =>
        {
            return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                "content-addressed operator rebind has no admitted request snapshot"
            )));
        }
        None => engine
            .effective_request_snapshot(resolution_project_root, &subject_resolution_authority)
            .map(Arc::new),
    }
    .map_err(|error| anyhow::anyhow!("effective request snapshot: {error}"))?;
    let executor_chain_identity =
        super::launch_rebind::admitted_executor_chain_identity(&source_capsule.artifact_identity)
            .map_err(BuildAndLaunchError::Internal)?;
    let binding_generation_identity = engine.registered_bundle_generation_fingerprint();
    let binding_plan_context_identity = [
        request_snapshot.request_engine_generation_identity.as_str(),
        request_snapshot.registry_fingerprint.as_str(),
        request_snapshot.effective_trust_identity.as_str(),
    ]
    .join("\u{1f}");
    let binding_materialization = root_admission
        .resolution_materialization_binding()
        .map_err(BuildAndLaunchError::Internal)?;
    let fresh = super::launch_preparation::prepare_runtime_launch_cached(
        super::launch_preparation::PrepareRuntimeLaunchRequest {
            engine,
            runtime: selected_runtime,
            primary: resolution,
            ref_bindings: &params.resolved.ref_bindings,
            product_selections: &params.resolved.product_selections,
            roots: engine_roots,
            parsers: &request_snapshot.parser_dispatcher,
            trust_store: &request_snapshot.trust_store,
            principal: &params.resolved.plan_context.requested_by,
            subject_resolution_authority: &subject_resolution_authority,
            node_policy: Some(&params.state.node_policy),
            resolution_cache: Some(super::launch_preparation::PreparedResolutionCacheContext {
                cache: &params.state.resolution_cache,
                materialization: &binding_materialization,
                generation_identity: &binding_generation_identity,
                plan_context_identity: &binding_plan_context_identity,
            }),
            ref_binding_resolution_timings: params.launch_timings.as_ref(),
        },
        super::launch_preparation::PreparedLaunchSkeletonAuthority {
            subject_resolution_authority: &subject_resolution_authority,
            execution_project_authority: params.provenance.project_authority(),
            lifecycle_authority: &params.lifecycle_authority,
            protocol: verified_protocol,
            executor_chain_identity: &executor_chain_identity,
            request_engine_generation_identity: &request_snapshot
                .request_engine_generation_identity,
            effective_trust_identity: &request_snapshot.effective_trust_identity,
        },
    )
    .await
    .map_err(BuildAndLaunchError::from)?;
    super::launch_rebind::join_rebound_prepared_launch(
        &selected_runtime.yaml.launch_contract.runtime_facts,
        admitted_prepared_launch,
        fresh,
        names,
    )
    .map_err(BuildAndLaunchError::from)
}

/// Complete a rebound successor's launch metadata and compare its capsule
/// with the source's.
///
/// The seed's sealed invocation withholds the binding record at each rebound
/// name; the records launch preparation resolved are installed here, which
/// makes the successor's capsule well-formed for the first time. That capsule
/// is then held to the source capsule by the rebind comparison, with the
/// permission read again from the runtime descriptor the source sealed. This
/// is the check every other continuation makes before preparation; a rebind
/// can only make it once the re-prepared launch exists.
fn seal_rebound_launch_metadata(
    mut metadata: ryeos_app::launch_metadata::RuntimeLaunchMetadata,
    source_capsule: &ryeos_state::objects::AdmittedLaunchCapsule,
    prepared_launch: &super::launch_preparation::PreparedRuntimeLaunch,
    names: &BTreeSet<String>,
) -> Result<ryeos_app::launch_metadata::RuntimeLaunchMetadata, BuildAndLaunchError> {
    let seed = metadata.sealed_root_request.clone().ok_or_else(|| {
        BuildAndLaunchError::Internal(anyhow::anyhow!(
            "operator rebind successor has no sealed invocation seed"
        ))
    })?;
    let sealed = seed
        .seal_rebound_ref_bindings(names, &sealed_ref_binding_records(prepared_launch)?)
        .map_err(BuildAndLaunchError::Internal)?;
    metadata.set_sealed_root_request(sealed);
    let successor_capsule = metadata
        .admitted_launch_capsule()
        .map_err(BuildAndLaunchError::Internal)?
        .ok_or_else(|| {
            BuildAndLaunchError::Internal(anyhow::anyhow!(
                "operator rebind successor produced no admitted launch capsule"
            ))
        })?;
    ryeos_app::state_store::require_rebindable(source_capsule, names).map_err(|error| {
        BuildAndLaunchError::from(super::launch_rebind::rebind_refused_by(
            super::launch_rebind::REBIND_NOT_PERMITTED,
            &format!("{error:#}"),
            names,
        ))
    })?;
    if !source_capsule
        .same_rebound_continuation_admission(&successor_capsule, names)
        .map_err(BuildAndLaunchError::Internal)?
    {
        return Err(BuildAndLaunchError::from(
            super::launch_rebind::rebind_refusal(
                super::launch_rebind::REBIND_CHANGES_SEALED_LAUNCH,
                "the rebound launch differs from its admitted source outside the rebound ref bindings",
                names,
            ),
        ));
    }
    Ok(metadata)
}

/// Drop guard that finalizes a created thread as `failed` if `build_and_launch`
/// returns before the thread reached a terminal status. This covers the
/// post-create `?` paths (execution policy, limits, resolution pipeline,
/// effective trust, capability mint) that would otherwise leave the row stuck
/// at `created` — the sync `/execute` counterpart of the accepted-launch
/// finalize-on-error net. It no-ops when the thread is already terminal —
/// normal success (the runtime self-finalized), or a path that finalized
/// explicitly — so it never overrides a real outcome.
struct FinalizeFailedOnDrop<'a> {
    state: &'a AppState,
    thread_id: String,
    launch_owner: String,
    /// The launch failure, captured by the wrapper before the guard drops so
    /// the terminal `thread_failed` event carries the cause. `None` only on a
    /// panic/cancellation mid-launch, where no error value exists to record.
    error: Option<Value>,
}

/// Hand an interrupted managed launch back to the durable recovery journal
/// after the daemon closed admission for shutdown.
///
/// Clean shutdown deliberately retains the exact unpublished managed
/// workspace for claim-fenced recovery. The runtime wait has already
/// compare-cleared its process attachment, so the in-memory deletion alarm is
/// disarmed before ownership returns to the workspace journal; leaving it
/// armed would report an expected handoff as a leaked guard even though
/// deletion would be incorrect. The resume budget is re-armed so the next
/// start resumes the thread with a full allowance.
fn preserve_managed_row_for_shutdown(
    state: &AppState,
    thread_id: &str,
    provenance: &ryeos_app::execution_provenance::ExecutionProvenance,
    lifecycle_owner: &mut super::process_attachment::LifecycleOwnerGuard,
    message: &'static str,
) -> BuildAndLaunchError {
    let _ = state.state_store.reset_resume_attempts(thread_id);
    if let Some(workspace) = provenance.workspace_lifeline().as_ref() {
        workspace.disarm();
    }
    lifecycle_owner.disarm();
    BuildAndLaunchError::Internal(anyhow::anyhow!(message))
}

/// Dispose the two launch owners in the only safe order for the observed
/// process state. Before an owned wait settles, lifecycle cleanup must stop a
/// possibly-live tree before generic failure finalization. Afterwards there is
/// no process left to stop, so the failure owner must publish the actual
/// capture/finalization cause before lifecycle cleanup closes the workspace.
fn drop_managed_launch_guards<F, L>(
    failure_guard: F,
    lifecycle_owner: L,
    failure_precedes_cleanup: bool,
) {
    if failure_precedes_cleanup {
        drop(failure_guard);
        drop(lifecycle_owner);
    } else {
        drop(lifecycle_owner);
        drop(failure_guard);
    }
}

fn failure_precedes_lifecycle_cleanup(launch_failed: bool, settled_owned_wait: bool) -> bool {
    launch_failed && settled_owned_wait
}

fn current_launch_owner(state: &AppState, thread_id: &str) -> Result<String> {
    state
        .state_store
        .get_launch_claim(thread_id)?
        .map(|claim| claim.claimed_by)
        .ok_or_else(|| anyhow::anyhow!("thread {thread_id} has no current launch owner"))
}

impl Drop for FinalizeFailedOnDrop<'_> {
    fn drop(&mut self) {
        match super::process_attachment::finalize_requested_stop_if_present(
            self.state,
            &self.thread_id,
        ) {
            Ok(true) => return,
            Ok(false) => {}
            Err(error) => tracing::error!(
                thread_id = %self.thread_id,
                error = %error,
                "failed to settle durable stop while unwinding managed launch"
            ),
        }
        if !self
            .state
            .state_store
            .process_attachment_admission_is_open()
        {
            let _ = self
                .state
                .state_store
                .reset_resume_attempts(&self.thread_id);
            tracing::info!(
                thread_id = %self.thread_id,
                "preserving managed runtime row after shutdown-owned interruption"
            );
            return;
        }
        if let Err(error) = crate::dispatch::finalize_method_thread_if_needed(
            self.state,
            &self.thread_id,
            &self.launch_owner,
            "failed",
            self.error.take(),
        ) {
            tracing::error!(
                thread_id = %self.thread_id,
                error = %error,
                "failed to persist terminal cleanup while unwinding managed launch"
            );
        }
    }
}

/// Admission-evidence wrapper: exactly one emission seam for every real
/// managed-launch attempt. Success appends `admission_recorded` (implies a
/// sealed capsule and a spawned thread); failure appends `admission_refused`
/// with a closed stage. Emission failure is an evidence gap logged as a
/// warning — it never alters the launch outcome. Preview/projection paths do
/// not pass through here and never append.
pub async fn build_and_launch(
    params: BuildAndLaunchParams<'_>,
) -> Result<NativeLaunchResult, BuildAndLaunchError> {
    let state = params.state;
    let project_path = params.project_path.to_path_buf();
    let canonical_ref = params.resolved.item_ref.clone();
    let acting_principal = params.acting_principal.to_string();
    let runtime_ref = params.runtime_ref.unwrap_or_default().to_owned();
    let outcome = match condition_workspace_output_authority(&params).await {
        Ok(Some((resolved, provenance))) => {
            build_and_launch_inner(BuildAndLaunchParams {
                resolved: &resolved,
                provenance: &provenance,
                ..params
            })
            .await
        }
        Ok(None) => Box::pin(build_and_launch_inner(params)).await,
        Err(error) => Err(BuildAndLaunchError::from(
            DispatchError::pre_birth_admission_refused(error.into_dispatch_error(&runtime_ref)),
        )),
    };
    let emission = match &outcome {
        Ok(result) => {
            let text = |key: &str| {
                result
                    .thread
                    .get(key)
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_string()
            };
            ryeos_app::admission_events::append_admission_recorded(
                &state.state_store,
                ryeos_app::admission_events::AdmissionRecorded {
                    project_path: &project_path,
                    canonical_ref: &canonical_ref,
                    thread_id: &text("thread_id"),
                    chain_root_id: &text("chain_root_id"),
                    root_raw_content_digest: &text("root_raw_content_digest"),
                    effective_definition_digest: &text("effective_definition_digest"),
                    admitted_launch_capsule_hash: &text("admitted_launch_capsule_hash"),
                    acting_principal: &acting_principal,
                },
            )
        }
        Err(error) => {
            let (stage, reason_code) = admission_stage_for(error);
            ryeos_app::admission_events::append_admission_refused(
                &state.state_store,
                ryeos_app::admission_events::AdmissionRefused {
                    project_path: &project_path,
                    canonical_ref: &canonical_ref,
                    stage,
                    reason_code: &reason_code,
                    detail: &error.to_string(),
                    acting_principal: &acting_principal,
                    thread_id: None,
                },
            )
        }
    };
    if let Err(error) = emission {
        tracing::warn!(%error, "admission evidence emission failed; launch outcome unaffected");
    }
    outcome
}

/// Whether a follow child's launch error is a refusal for the admission chain.
/// An unreadable node report is not: the row stays `created` for its recovery
/// owner to re-drive, and recording it would both claim a refusal that did not
/// happen and, through the per-child key, hide the re-drive's real outcome.
fn follow_child_error_is_a_refusal(error: &BuildAndLaunchError) -> bool {
    !error.node_report_unreadable()
}

/// Exhaustive mapping from launch failure variants to admission refusal
/// stages; adding a variant requires choosing its stage here.
fn admission_stage_for(
    error: &BuildAndLaunchError,
) -> (ryeos_app::admission_events::AdmissionStage, String) {
    use ryeos_app::admission_events::AdmissionStage as Stage;
    match error {
        BuildAndLaunchError::Materialization(_) => {
            (Stage::Materialization, "materialization_failed".to_string())
        }
        BuildAndLaunchError::MissingSecrets { .. } => {
            (Stage::Secrets, "missing_secrets".to_string())
        }
        BuildAndLaunchError::CapabilityRejected { .. } => {
            (Stage::Authority, "capability_rejected".to_string())
        }
        BuildAndLaunchError::NodeRequirementRefused(refused) => {
            (Stage::Authority, refused.code.as_str().to_owned())
        }
        BuildAndLaunchError::LaunchPreparation(inner) => {
            (Stage::Preparation, inner.code().to_owned())
        }
        BuildAndLaunchError::LaunchCancelled { stage, .. } => {
            (Stage::Cancelled, format!("cancelled_before_{stage}"))
        }
        BuildAndLaunchError::RuntimeCleanupUnresolved { .. } => {
            (Stage::Internal, "runtime_cleanup_unresolved".to_owned())
        }
        BuildAndLaunchError::Internal(_) => (Stage::Internal, "internal".to_string()),
    }
}

/// Prepare a fresh producer's output partition before any workspace/capsule or
/// thread birth. The returned pair must replace both borrowed launch inputs;
/// changing provenance alone would split it from the admitted root contract.
async fn condition_workspace_output_authority(
    params: &BuildAndLaunchParams<'_>,
) -> Result<
    Option<(
        ResolvedExecutionRequest,
        ryeos_app::execution_provenance::ExecutionProvenance,
    )>,
    BuildAndLaunchError,
> {
    if params
        .provenance
        .project_authority()
        .workspace_outputs()
        .is_some()
        || params.previous_thread_id.is_some()
    {
        return Ok(None);
    }
    let admission = params
        .resolved
        .root_admission
        .as_ref()
        .context("workspace output preparation has no exact root admission")?;
    let engine = params.provenance.request_engine();
    let runtime_ref = params
        .runtime_ref
        .context("managed output preparation has no runtime")?;
    let runtime_ref = ryeos_engine::canonical_ref::CanonicalRef::parse(runtime_ref)
        .map_err(|error| anyhow::anyhow!(error.to_string()))?;
    let runtime = engine
        .runtimes
        .lookup_by_ref(&runtime_ref)
        .context("managed output preparation runtime is not registered")?;
    let declarations = &runtime.yaml.launch_contract.ref_bindings;
    let bindings = super::launch_preparation::project_effective_ref_bindings(
        declarations,
        &admission.resolution_output().root.resolved_ref,
        &admission.resolution_output().composed.composed,
        &params.resolved.ref_bindings,
    )?;
    if !bindings.keys().any(|name| {
        declarations.get(name).is_some_and(|declaration| {
            declaration.project_result_requirement
                == ryeos_engine::runtime_registry::ProjectResultRequirement::RetainedGeneration
        })
    }) {
        return Ok(None);
    }
    let context = crate::executor::ExecutionContext {
        principal_fingerprint: params.acting_principal.to_owned(),
        caller_scopes: principal_caller_scopes(&params.resolved.plan_context.requested_by).to_vec(),
        caller_grant: None,
        engine: engine.clone(),
        plan_ctx: params.resolved.plan_context.clone(),
        requested_call: None,
        // Preparing a launch contract resolves and verifies; no handler runs.
        disclosure_class: ryeos_node_runtime::disclosure::DisclosureClass::Public,
        handler_dispatch_refs: Vec::new(),
    };
    let prepared = crate::dispatch::prepare_admitted_launch_contract(
        &crate::dispatch::LaunchContractApplicability::ManagedEnvelope {
            runtime: Box::new(runtime.clone()),
        },
        admission,
        &params.resolved.ref_bindings,
        &params.lifecycle_authority,
        params.provenance,
        &context,
        params.state,
    )
    .await?
    .context("managed output preparation returned no contract")?;
    let Some(partition) = super::workspace_outputs::admission::derive_initial_partition(
        params.state,
        engine,
        admission.resolution_output(),
        &prepared,
        params
            .provenance
            .project_authority()
            .operational_snapshot_projection(),
    )?
    else {
        return Ok(None);
    };
    super::launch_preparation::require_prepared_project_result(&prepared, params.provenance)?;
    let provenance = params
        .provenance
        .clone()
        .condition_root_workspace_outputs(partition)?;
    let mut resolved = params.resolved.clone();
    resolved.root_admission = Some(
        admission
            .clone()
            .rebind_conditioned_workspace_outputs(&provenance)?,
    );
    Ok(Some((resolved, provenance)))
}

async fn build_and_launch_inner(
    params: BuildAndLaunchParams<'_>,
) -> Result<NativeLaunchResult, BuildAndLaunchError> {
    // Allocate identity in memory, then complete the authoritative pass before
    // creating a fresh root or continuation row. A caller-provided ID remains
    // unobservable until its higher-level acknowledgement path receives spawn
    // handoff readiness.
    let thread_id = params
        .pre_minted_thread_id
        .map(str::to_owned)
        .unwrap_or_else(ryeos_app::thread_lifecycle::new_thread_id);
    if let Some(timings) = params.launch_timings.as_ref() {
        timings.bind_thread_id(&thread_id);
        timings.set_launch_dimensions(&params.resolved.resolved_item.kind, "managed_runtime");
    }
    let (birth, replay) = async {
    if params.pre_minted_thread_id.is_some() {
        params
            .state
            .state_store
            .ensure_launch_planning_active(&thread_id)
            .map_err(|error| {
                map_launch_planning_check_error(error, &thread_id, "authoritative planning")
            })?;
    }
    let mut authority =
        Box::pin(prepare_managed_launch_authority(&params, &thread_id, None, None)).await?;
    if params.pre_minted_thread_id.is_some() {
        params
            .state
            .state_store
            .ensure_launch_planning_active(&thread_id)
            .map_err(|error| {
                map_launch_planning_check_error(error, &thread_id, "irreversible thread handoff")
            })?;
    }
    let sealed_request =
        ryeos_app::thread_lifecycle::SealedRootExecutionRequest::capture_finalized_with_ref_bindings(
            params.resolved,
            authority.selected_runtime.canonical_ref.to_string(),
            &authority.effective_program,
            sealed_ref_binding_records(&authority.prepared_launch)?,
            params.handler_context,
        )?;
    authority
        .launch_metadata
        .as_mut()
        .ok_or_else(|| {
            BuildAndLaunchError::Internal(anyhow::anyhow!(
                "managed launch lost its admitted metadata before sealing its root request"
            ))
        })?
        .set_sealed_root_request(sealed_request);
    if let Some(effect_authority) = params.effect_authority {
        let metadata = authority.launch_metadata.as_mut().ok_or_else(|| {
            BuildAndLaunchError::Internal(anyhow::anyhow!(
                "managed effect launch lost its finalized metadata"
            ))
        })?;
        match metadata.effect_authority.as_ref() {
            Some(retained) if retained != effect_authority => {
                return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "managed effect authority contradicts retained launch metadata"
                )));
            }
            Some(_) => {}
            None => metadata.effect_authority = Some(effect_authority.clone()),
        }
    }

    // Complete current realization admission before validating the sealed
    // metadata or consulting an effect record. Replay is not a substitute for
    // the producer's current admitted execution/resource authority.
    let selected_resources = params
        .state
        .execution_resources
        .select(authority.prepared_launch.target_requirement.as_ref())
        .map_err(BuildAndLaunchError::Internal)?;
    let realization_contract_ref = authority.selected_runtime.canonical_ref.to_string();
    let realization_contract_digest = authority.selected_runtime.raw_content_digest.clone();
    let realization_admission = super::execution_realization::admit_or_verify(
        params.state,
        authority.launch_metadata.as_ref().ok_or_else(|| {
            BuildAndLaunchError::Internal(anyhow::anyhow!(
                "managed launch lost its admitted metadata"
            ))
        })?,
        authority.effective_program.resolution(),
        authority
            .effective_program
            .effective_definition_digest()
            .as_str(),
        &realization_contract_ref,
        &realization_contract_digest,
        selected_resources.selections(),
        authority.pending_external_realization.as_mut(),
    )
    .map_err(BuildAndLaunchError::Internal)?;
    if authority.pending_external_realization.is_none() {
        authority.pending_external_realization = realization_admission.publication;
    }
    authority.launch_metadata = authority
        .launch_metadata
        .take()
        .map(|metadata| metadata.with_execution_realization_hash(realization_admission.hash));
    authority.selected_resources = Some(selected_resources);

    if let Some(effect_authority) = params.effect_authority {
        let metadata = authority.launch_metadata.as_ref().ok_or_else(|| {
            BuildAndLaunchError::Internal(anyhow::anyhow!(
                "managed effect launch lost its realized metadata"
            ))
        })?;
        metadata
            .validate()
            .map_err(BuildAndLaunchError::Internal)?;
        let capsule = metadata
            .admitted_launch_capsule()
            .map_err(BuildAndLaunchError::Internal)?
            .ok_or_else(|| {
                BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "managed effect launch produced no admitted capsule"
                ))
            })?;
        match super::runner::prepare_managed_dispatch_effect(
            params.state,
            params.resolved,
            &capsule,
            effect_authority,
        )
        .map_err(BuildAndLaunchError::Internal)?
        {
            super::runner::PreparedManagedDispatchEffect::Execute { identity } => {
                // Validate the complete identity now; terminal recovery
                // rederives it from the retained capsule and sealed grant.
                identity.validate().map_err(BuildAndLaunchError::Internal)?;
            }
            super::runner::PreparedManagedDispatchEffect::Replay { result, dispatch } => {
                return Ok((
                    None,
                    Some(NativeLaunchResult {
                        thread: Value::Null,
                        result,
                        dispatch: Some(dispatch),
                        result_project_snapshot_hash: None,
                    }),
                ));
            }
        }
    }

    let mut initial_events = launch_audit_records(
        params.resolved,
        authority.effective_program.resolution(),
        &authority.prepared_launch,
        &authority.augmentation_audits,
        &authority.node_requirements_met_by,
    )?;
    // A fresh root with no stated title is titled from its item ref here, at
    // admission, so every launch path stores one. A chained-resume successor
    // keeps the lineage's title and is not defaulted.
    let root_facets = if params.previous_thread_id.is_none() {
        ryeos_app::thread_lifecycle::facets_with_default_title(
            &params.initial_facets,
            &params.resolved.item_ref,
        )
    } else {
        params.initial_facets.clone()
    };
    initial_events.extend(ryeos_app::state_store::NewEventRecord::thread_facet_set_events(
        &root_facets,
    ));
    if params.effect_authority.is_some() {
        let intent = params
            .state
            .state_store
            .get_runtime_action_intent_by_child(&thread_id)
            .map_err(BuildAndLaunchError::Internal)?
            .ok_or_else(|| {
                BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "awaited managed effect has no runtime action intent"
                ))
            })?;
        if intent.mode != ryeos_app::runtime_db::RuntimeActionMode::AwaitedRoot {
            return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                "managed effect child is not owned by an awaited-root action intent"
            )));
        }
        params
            .state
            .state_store
            .seal_root_action_intent(
                &intent.operation_id,
                params.provenance.project_authority(),
                authority.launch_metadata.as_ref().ok_or_else(|| {
                    BuildAndLaunchError::Internal(anyhow::anyhow!(
                        "awaited managed effect lost launch metadata before intent seal"
                    ))
                })?,
                &initial_events,
            )
            .map_err(BuildAndLaunchError::Internal)?;
    }
    // Reserve the pre-minted ID before publishing the row. The reservation is
    // moved through the whole launch and drops automatically if creation or
    // preparation fails.
    let row_publication_timer = params
        .launch_timings
        .as_ref()
        .map(|timings| timings.nested("background_dispatch", "thread_row_publication"));
    let _launch_claim = ThreadLaunchClaim::acquire_fresh(params.state, &thread_id)
        .map_err(BuildAndLaunchError::Internal)?;
    let thread = match params.previous_thread_id {
        Some(source) => params
            .state
            .threads
            .create_continuation_with_id_and_launch_metadata(
                &thread_id,
                source,
                params.resolved,
                Some("chained_resume"),
                initial_events,
                authority.launch_metadata.as_ref(),
            )
            .map_err(|error| {
                map_launch_planning_check_error(
                    error,
                    &thread_id,
                    "authoritative thread publication",
                )
            })?,
        None => {
            let project_authority = authority
                .launch_metadata
                .as_ref()
                .and_then(|metadata| metadata.resume_context.as_ref())
                .map(|resume| resume.project_authority.clone())
                .ok_or_else(|| {
                    BuildAndLaunchError::Internal(anyhow::anyhow!(
                        "managed root launch has no sealed project authority"
                    ))
                })?;
            match params.parent_execution_context {
                // A child of a running parent is born with its link and the
                // parent's lineage event in one step; a parent that cannot
                // admit a child leaves nothing written.
                Some(parent_ctx) => {
                    let birth = ryeos_app::thread_lifecycle::ManagedChildBirth {
                        request: params.resolved,
                        project_authority,
                        initial_events,
                        launch_metadata: authority.launch_metadata.as_ref(),
                    };
                    // A hook's own dispatch, declared by its callback, is born
                    // with its link and no lineage event; every other child of
                    // a parent holds a retained action intent and is refused
                    // without one.
                    let admission = if parent_ctx.hook_owned {
                        params.state.threads.admit_hook_child(
                            &parent_ctx.parent_thread_id,
                            &thread_id,
                            birth,
                            false,
                        )
                    } else {
                        params
                            .state
                            .threads
                            .admit_dispatch_child(&thread_id, birth, false)
                    };
                    let admitted = admission
                        .inspect_err(|error| {
                            crate::dispatch::settle_child_after_failed_admission(
                                params.state,
                                &thread_id,
                                error,
                            )
                        })
                        .map_err(|error| {
                            map_launch_planning_check_error(
                                error,
                                &thread_id,
                                "authoritative thread publication",
                            )
                        })?
                        .ok_or_else(|| {
                            BuildAndLaunchError::Internal(anyhow::anyhow!(
                                "parent {} could not admit a child before launch",
                                parent_ctx.parent_thread_id
                            ))
                        })?;
                    if admitted.inherited_stop.is_some() {
                        super::process_attachment::finalize_requested_stop_if_present(
                            params.state,
                            &thread_id,
                        )
                        .map_err(BuildAndLaunchError::Internal)?;
                        return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                            "parent {} was stop-requested before child launch",
                            parent_ctx.parent_thread_id
                        )));
                    }
                    params
                        .state
                        .threads
                        .get_thread(&thread_id)
                        .map_err(BuildAndLaunchError::Internal)?
                        .ok_or_else(|| {
                            BuildAndLaunchError::Internal(anyhow::anyhow!(
                                "admitted child {thread_id} is missing after its birth"
                            ))
                        })?
                }
                None => params
                    .state
                    .threads
                    .create_root_thread_with_events_and_launch_metadata(
                        &thread_id,
                        params.resolved,
                        project_authority,
                        initial_events,
                        authority.launch_metadata.as_ref(),
                    )
                    .map_err(|error| {
                        map_launch_planning_check_error(
                            error,
                            &thread_id,
                            "authoritative thread publication",
                        )
                    })?,
            }
        }
    };
    drop(row_publication_timer);
    Ok::<_, BuildAndLaunchError>((Some((thread, authority, _launch_claim)), None))
    }
    .await
    .map_err(|error| {
        if params.provenance.project_authority().workspace_outputs().is_some() {
            BuildAndLaunchError::from(DispatchError::pre_birth_admission_refused(
                error.into_dispatch_error(params.runtime_ref.unwrap_or_default()),
            ))
        } else {
            error
        }
    })?;
    if let Some(replay) = replay {
        return Ok(replay);
    }
    let (thread, mut authority, _launch_claim) = birth.ok_or_else(|| {
        BuildAndLaunchError::Internal(anyhow::anyhow!(
            "managed launch produced neither a birth nor replay outcome"
        ))
    })?;
    if let Some(timings) = params.launch_timings.as_ref() {
        timings.record_nested_from_milestone(
            "background_dispatch",
            "runtime_prep_to_row_publication",
            "runtime_prep_started",
        );
        timings
            .record_top_level_from_milestone("background_dispatch", "background_dispatch_entered");
    }
    drop(authority.pending_project_snapshot.take());
    drop(authority.pending_executor_blob.take());
    drop(authority.pending_external_realization.take());
    if let Some(publications) = authority.pending_session_publications.take() {
        publications
            .publish()
            .map_err(BuildAndLaunchError::Internal)?;
    }
    let result = run_claimed_thread_row_with_authority(
        params,
        thread,
        authority,
        LaunchAuditDisposition::CommittedAtBirth,
    )
    .await;
    drop(_launch_claim);
    result
}

fn map_launch_planning_check_error(
    error: anyhow::Error,
    thread_id: &str,
    stage: &'static str,
) -> BuildAndLaunchError {
    if error
        .chain()
        .any(|cause| cause.is::<ryeos_app::state_store::LaunchPlanningInactive>())
    {
        BuildAndLaunchError::LaunchCancelled {
            thread_id: thread_id.to_string(),
            stage,
            detail: error.to_string(),
        }
    } else {
        BuildAndLaunchError::Internal(
            error.context(format!("read launch planning state during {stage}")),
        )
    }
}

fn inventory_ref_is_authorized(
    item_ref: &ryeos_engine::canonical_ref::CanonicalRef,
    admission: Option<&ryeos_engine::kind_registry::InventoryAdmissionPolicy>,
    effective_caps: &[String],
) -> bool {
    let Some(admission) = admission else {
        return true;
    };
    let required = admission.required_capability(item_ref);
    effective_caps
        .iter()
        .any(|granted| ryeos_runtime::cap_matches(granted, &required))
}

/// Run an already-created `created` thread row to completion: resolve, spawn its
/// runtime subprocess, wait, and finalize.
///
/// Split out of `build_and_launch` so a
/// **continuation successor** — an existing `created` row carrying a captured
/// launch identity — can be launched through the SAME path. The successor is
/// re-resolved as **its own kind** (from `resolved.resolved_item.kind`, never
/// assumed directive), and `previous_thread_id` is carried in the envelope so
/// the runtime folds the chain. Behavior-preserving for fresh launches: the
/// body is the original run-half verbatim.
async fn run_claimed_thread_row(
    params: BuildAndLaunchParams<'_>,
    thread: ryeos_app::state_store::ThreadDetail,
) -> Result<NativeLaunchResult, BuildAndLaunchError> {
    let launch_owner = current_launch_owner(params.state, &thread.thread_id)?;
    let persisted_metadata = params
        .state
        .state_store
        .get_launch_metadata(&thread.thread_id)?
        .ok_or_else(|| {
            BuildAndLaunchError::Internal(anyhow::anyhow!(
                "existing managed thread {} has no admitted launch metadata",
                thread.thread_id
            ))
        })?;
    // Existing-row paths (native resume/reconcile and rows created by their
    // dedicated lifecycle) must recompute launch authority for every attempt.
    // No persisted runtime data or admission output is accepted here.
    let mut authority = match prepare_managed_launch_authority(
        &params,
        &thread.thread_id,
        Some(&persisted_metadata),
        None,
    )
    .await
    {
        Ok(authority) => authority,
        // A node capability report that could not be read just now says
        // nothing final about this launch: the row stays `created` for its
        // recovery owner to re-drive. Every other failure finalizes below.
        Err(error) if error.node_report_unreadable() => return Err(error),
        Err(error) => {
            let terminal_error = match &error {
                BuildAndLaunchError::LaunchPreparation(dispatch_error) => {
                    crate::structured_error::dispatch_error_value(dispatch_error.as_ref())
                }
                other => retained_launch_preparation_error(other),
            };
            if let Err(cleanup_error) = crate::dispatch::finalize_method_thread_if_needed(
                params.state,
                &thread.thread_id,
                &launch_owner,
                "failed",
                Some(terminal_error),
            ) {
                return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "authoritative launch preparation failed: {error}; terminal cleanup also failed: {cleanup_error:#}"
                )));
            }
            return Err(error);
        }
    };
    // An existing row retains its execution realization, but the selected
    // resource handle is process-local. Re-select under current admission and
    // verify against the sealed realization before the recovered process can
    // spawn. Never infer resource authority merely from the retained hash.
    let selected_resources = params
        .state
        .execution_resources
        .select(authority.prepared_launch.target_requirement.as_ref())
        .map_err(BuildAndLaunchError::Internal)?;
    let verified = super::execution_realization::admit_or_verify(
        params.state,
        &persisted_metadata,
        authority.effective_program.resolution(),
        authority
            .effective_program
            .effective_definition_digest()
            .as_str(),
        &authority.selected_runtime.canonical_ref.to_string(),
        &authority.selected_runtime.raw_content_digest,
        selected_resources.selections(),
        None,
    )
    .map_err(BuildAndLaunchError::Internal)?;
    if persisted_metadata.execution_realization_hash.as_deref() != Some(verified.hash.as_str()) {
        return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
            "existing managed row resource selection differs from retained execution realization"
        )));
    }
    authority.selected_resources = Some(selected_resources);
    run_claimed_thread_row_with_authority(
        params,
        thread,
        authority,
        LaunchAuditDisposition::AppendForAttempt,
    )
    .await
}

async fn run_claimed_thread_row_with_authority(
    params: BuildAndLaunchParams<'_>,
    thread: ryeos_app::state_store::ThreadDetail,
    authority: PreparedManagedLaunchAuthority,
    launch_audit: LaunchAuditDisposition,
) -> Result<NativeLaunchResult, BuildAndLaunchError> {
    let state = params.state;
    let thread_id = thread.thread_id.clone();
    let launch_owner = current_launch_owner(state, &thread_id)?;
    // Persistence-first net: any failure below finalizes the thread `failed`
    // WITH its cause on the terminal event — a spawn-phase death must never
    // settle as an empty `thread_failed` the operator cannot diagnose. Paths
    // that finalize explicitly (with richer outcome codes) run first; the
    // guard no-ops once the thread is terminal.
    let mut guard = FinalizeFailedOnDrop {
        state,
        thread_id: thread_id.clone(),
        launch_owner: launch_owner.clone(),
        error: None,
    };
    // Declared after the persistence guard so reverse drop order exact-stops
    // and settles any live process tree before the generic finalizer runs.
    let mut lifecycle_owner =
        super::process_attachment::LifecycleOwnerGuard::new(state, &thread_id);
    let result = run_claimed_thread_row_inner(
        params,
        thread,
        authority,
        launch_audit,
        &launch_owner,
        &mut lifecycle_owner,
    )
    .await;
    if let Err(ref err) = result {
        guard.error = Some(retained_launch_failure(err));
    }
    // A refusal raised while the launch was still being prepared has no process
    // to stop. Settle the thread failed with the refusal's own typed failure
    // *before* the guards drop: otherwise the lifecycle guard requests a kill
    // on the unlaunched thread, a stop intent dominates every later finalizer,
    // and the code is lost (the thread settles killed, no `thread_started`).
    if let Err(BuildAndLaunchError::LaunchPreparation(dispatch_error)) = &result {
        let failure = launch_refusal_failure(&thread_id, dispatch_error.as_ref());
        if let Err(cleanup_error) = crate::dispatch::finalize_method_thread_if_needed(
            state,
            &thread_id,
            &launch_owner,
            "failed",
            Some(failure),
        ) {
            tracing::error!(
                thread_id = %thread_id,
                error = %format!("{cleanup_error:#}"),
                "could not record a refused launch's typed failure before releasing the launch"
            );
        }
    }
    let failure_precedes_cleanup = failure_precedes_lifecycle_cleanup(
        result.is_err(),
        lifecycle_owner.has_settled_owned_wait(),
    );
    drop_managed_launch_guards(guard, lifecycle_owner, failure_precedes_cleanup);
    result
}

async fn run_claimed_thread_row_inner(
    params: BuildAndLaunchParams<'_>,
    thread: ryeos_app::state_store::ThreadDetail,
    authority: PreparedManagedLaunchAuthority,
    launch_audit: LaunchAuditDisposition,
    launch_owner: &str,
    lifecycle_owner: &mut super::process_attachment::LifecycleOwnerGuard,
) -> Result<NativeLaunchResult, BuildAndLaunchError> {
    let BuildAndLaunchParams {
        state,
        lifecycle_authority: _,
        launch_timings,
        runtime_ref: _,
        acting_principal,
        handler_context,
        resolved,
        project_path,
        provenance,
        parameters,
        metadata_required_secrets,
        pre_minted_thread_id: _,
        initial_facets: _,
        previous_thread_id,
        parent_execution_context,
        effect_authority: _,
        suppress_stimulus,
        capability_policy: _,
        checkpoint_resume_mode,
        pre_pinned_checkpoint_authority: _,
        rearm_native_resume_budget_after_attach,
        launch_handoff,
    } = params;
    let PreparedManagedLaunchAuthority {
        effective_program,
        prepared_launch,
        secret_env,
        effective_caps,
        selected_runtime,
        verified_protocol,
        materialized_executor: materialized_binary,
        checkpoint_dir,
        checkpoint_authority,
        is_resume,
        launch_metadata,
        pending_project_snapshot,
        pending_executor_blob,
        pending_external_realization,
        pending_session_publications,
        augmentation_audits,
        node_requirements_met_by,
        freshly_minted_accounting_scope,
        selected_resources,
    } = authority;
    let retained_effect_authority = launch_metadata
        .as_ref()
        .and_then(|metadata| metadata.effect_authority.clone());
    let thread_id = thread.thread_id.clone();
    if launch_audit == LaunchAuditDisposition::AppendForAttempt
        && thread.runtime.process_identity.is_some()
    {
        return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
            "managed recovery requires reconciliation to retire the prior process attachment"
        )));
    }
    // Lineage and borrower admission precede all workspace input contact. A
    // child of a parent was born with its link and the parent's lineage
    // event, so a launch or relaunch writes neither.

    // A local machine-continuation successor continues its predecessor's work
    // under a fresh thread id and carries no parent execution context, so the
    // block above does not link it. Link it to its immediate local predecessor
    // for operational stop propagation. A continuation whose state was restored
    // by an authority above this runtime has no predecessor runtime row on this
    // node: its signed cross-site edge already supplies chain authority, and the
    // current placement is addressed directly for local stop ownership.
    if let Some(previous) = previous_thread_id
        && checkpoint_resume_mode != CheckpointResumeMode::ExternallyRestoredContinuation
    {
        let inherited_stop =
            state
                .state_store
                .record_child_link(previous, &thread_id, "continuation")?;
        if inherited_stop.is_some() {
            super::process_attachment::finalize_requested_stop_if_present(state, &thread_id)?;
            return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                "predecessor {previous} was stop-requested before continuation launch"
            )));
        }
    }
    let owns_workspace = !provenance.is_borrowed_child()
        && provenance.project_authority().requires_project_foldback();
    if !provenance.is_borrowed_child()
        && let Some(lifeline) = provenance.workspace_lifeline()
    {
        lifecycle_owner.track_owned_workspace_lifeline(lifeline.clone())?;
    }
    super::runner::bind_owned_workspace_after_thread_birth(
        state,
        provenance,
        &thread_id,
        launch_owner,
    )
    .map_err(BuildAndLaunchError::Internal)?;
    let resolution = effective_program.resolution();
    let super::runner::PreparedProcessInputs {
        path: process_project_path,
        // Managed runtimes already receive this exact root as their cwd via
        // project_root below; the optional default is for direct spawn plans.
        default_input_cwd: _,
        lifeline: admitted_input_lifeline,
        isolation_project_authority,
        isolation_immutable_project,
        isolation_live_access_authority: isolation_live_access,
        external: bound_external_realizations,
        source: bound_source_closure,
    } = super::runner::prepare_process_inputs(
        state,
        state.isolation.as_ref(),
        provenance,
        &thread_id,
        resolution,
        project_path,
        super::source_closure::SourceMountPlacement::Project,
        false,
    )
    .map_err(|error| {
        super::external_content::classify_quarantined_large_object(&error)
            .map(BuildAndLaunchError::from)
            .unwrap_or_else(|| BuildAndLaunchError::Internal(error))
    })?;
    let post_publication_timer = launch_timings
        .as_ref()
        .map(|timings| timings.top_level("post_publication_launch_setup"));
    let accounting_scope = launch_metadata
        .as_ref()
        .and_then(|metadata| metadata.accounting_scope.clone());
    // The bearer carries the ceiling sealed into this launch's resume
    // identity; a managed launch without one is refused rather than minted
    // unbounded.
    let thread_ceiling = launch_metadata
        .as_ref()
        .and_then(|metadata| metadata.resume_context.as_ref())
        .map(|resume| resume.thread_ceiling)
        .ok_or_else(|| {
            BuildAndLaunchError::Internal(anyhow::anyhow!(
                "managed launch {thread_id} has no sealed thread workload ceiling"
            ))
        })?;
    let engine = provenance.request_engine();
    // Resolution and callback/state authority remain anchored at the
    // authoritative project path. Only the subprocess cwd/project input path
    // moves to the transient admitted-input root.
    provenance
        .ensure_read_only_runtime_state(&state.config.runtime_root().cache())
        .map_err(BuildAndLaunchError::Internal)?;
    let runtime_state_root = provenance.state_root_override().unwrap_or(project_path);
    tracing::info!(
        acting_principal,
        item_ref = %resolved.item_ref,
        kind = %resolved.resolved_item.kind,
        required_secret_count = metadata_required_secrets.len(),
        source_root = %process_project_path.display(),
        resolution_root = %project_path.display(),
        state_root = %runtime_state_root.display(),
        "launching native runtime"
    );
    // Authoritative chain root from the freshly-created thread row (a successor
    // inherits its source's root; a fresh launch is its own root). Used to set
    // the callback cap's chain root.
    let chain_root_id = thread.chain_root_id.clone();
    // Recovery identity is a birth invariant. Fresh roots and continuations
    // seed it atomically before becoming visible; existing-row attempts may
    // recompute launch authority and append a new audit, but never rewrite the
    // persisted identity that selected this row.
    drop(pending_project_snapshot);
    drop(pending_executor_blob);
    drop(pending_external_realization);
    drop(pending_session_publications);

    let root_admission = resolved
        .root_admission
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("managed launch has no exact root admission"))?;
    let subject_resolution_authority = root_admission.resolution_subject_authority().clone();
    let resolution_project_root = root_admission.resolution_workspace();
    let engine_roots = engine.resolution_roots(
        resolution_project_root.map(Path::to_path_buf),
        root_admission
            .verified_subject()
            .resolved
            .logical_project
            .clone(),
    );
    let effective_request_snapshot = match resolved
        .root_admission
        .as_ref()
        .and_then(|admission| admission.admitted_request_snapshot())
    {
        Some(admitted) => engine.effective_request_snapshot_under_admitted_authority(
            resolution_project_root.ok_or_else(|| {
                anyhow::anyhow!("admitted pinned request snapshot has no execution project root")
            })?,
            admitted,
        ),
        None => engine
            .effective_request_snapshot(resolution_project_root, &subject_resolution_authority)
            .map(Arc::new),
    }
    .map_err(|e| anyhow::anyhow!("effective request snapshot: {e}"))?;

    // 2. Compute limits (root execution: depth = 0)
    let root_item_ref = ryeos_engine::canonical_ref::CanonicalRef::parse(&resolved.item_ref)
        .map_err(|e| anyhow::anyhow!("build_and_launch: invalid root item ref: {e}"))?;
    // The signer list carries, on the authoring signers, the endorsements this
    // request froze for the launch's project: execution-limit config loading,
    // its proofs and cache keys, and the runtime all judge the same view.
    let trusted_signers = engine.node_trust_store.launch_signer_entries(
        root_admission.request_trust(),
        engine_roots.signer_project(),
    );
    let node_config_root = engine.node_config_root();
    let execution_controls = load_execution_control_snapshot_cached(
        engine,
        &engine_roots,
        &effective_request_snapshot,
        &root_item_ref,
        &subject_resolution_authority,
        node_config_root.as_deref(),
        &trusted_signers,
        provenance.pinned_materialization(),
        &selected_runtime.yaml.limits,
    )
    .await
    .with_context(|| {
        format!(
            "loading execution controls for item {} in project {}",
            resolved.item_ref,
            project_path.display()
        )
    })?;
    let execution_policy = &execution_controls.policy;
    let limits_config = &execution_controls.limits.config;
    // Hard limits are computed AFTER the resolution pipeline below (see
    // "compute effective limits"), once the composed header is available.
    // Execution-policy defaults are applied before that authored header;
    // explicit item policy and caller parameters are applied after it.
    // `hard_limits` is still produced before the TTL / envelope consumers
    // further down.

    // 3. Effective capabilities derivation happens below — sourced
    //    from `resolution.composed.effective_caps` so callback
    //    enforcement and the runtime see the *same* composed capability
    //    set. The callback capability is minted AFTER caps derivation
    //    (V5.5 P2) so the daemon-side dispatcher can enforce caps from
    //    the token instead of trusting the runtime to self-police.

    // 4. Build envelope
    let bundle_roots: Vec<PathBuf> = engine_roots
        .authoritative_bundle_roots()?
        .into_iter()
        .map(Path::to_path_buf)
        .collect();

    tracing::info!(
        item_ref = %resolved.item_ref,
        ancestors = resolution.ancestors.len(),
        references_edges = resolution.references_edges.len(),
        effective_trust_class = ?resolution.effective_trust_class,
        "resolution pipeline complete"
    );

    // Compute effective limits now that the composed header is resolved.
    // The item's authored `limits:` (from the composed view, any kind) overlays
    // its named fields onto the project defaults; omitted fields inherit. The
    // merge is at the JSON level, so the executor names no limit field here.
    // Execution defaults are fallbacks, not overrides of item-authored limits.
    // Explicit kind/item execution policy remains authoritative above the
    // authored item. Precedence:
    // limit defaults → execution defaults → header → item policy → caller
    // → caps → parent.
    let limits_header = resolution.composed.composed.get("limits");
    let execution_defaults =
        apply_execution_policy_defaults(&limits_config.defaults, execution_policy);
    let base_limits = match limits_header {
        Some(v) if !v.is_null() => {
            merge_header_limits(&execution_defaults, v, &selected_runtime.yaml.limits)?
        }
        _ => execution_defaults,
    };
    let requested_limits = apply_execution_policy_item_overrides(&base_limits, execution_policy);
    // The run deadline belongs to the root of an execution tree. A descendant
    // inherits it and cannot widen or narrow it, so a descendant that asks for
    // its own is refused rather than silently ignored.
    if parameters.get(PARAM_RUN_TIMEOUT).is_some() && parent_execution_context.is_some() {
        return Err(BuildAndLaunchError::from(
            DispatchError::LaunchPreparationFailed {
                code: "run_timeout_root_only".to_owned(),
                message: format!(
                    "`{PARAM_RUN_TIMEOUT}` sets the run deadline of an execution tree and is \
                     accepted only on the root launch; a descendant inherits its parent's deadline"
                ),
                classification: "policy".to_owned(),
                binding: None,
                details: Box::new(BTreeMap::new()),
            },
        ));
    }
    let requested_limits = apply_caller_limit_overrides(requested_limits, parameters)?;
    // Parent budget/depth inheritance is trusted control-plane data carried
    // out-of-band (callback token → DispatchRequest). It is never read from
    // action parameters, so runtimes and graph authors cannot spoof it.
    // Missing/empty/null parent limits means "no parent clamp" — never
    // deserialize `{}` into a zero-valued HardLimits, since 0 reads as "no
    // limit" and `min(x, 0)` would erase the child's limits.
    let parent_limits = parent_limits_from_context(parent_execution_context)?;
    // Current launch depth (position in the spawn tree). Callback children use
    // trusted parent depth + 1; roots and same-braid continuations launch at 0.
    let current_depth = launch_depth_from_context(parent_execution_context);
    let mut hard_limits = compute_effective_limits(
        Some(&requested_limits),
        &limits_config.defaults,
        &limits_config.caps,
        parent_limits.as_ref(),
        &selected_runtime.yaml.limits,
    );
    // Once an execution tree exists its aggregate limits are fixed by the
    // ledger row. A continuation, resume or follow successor reads them back
    // instead of recomputing them from authored data and parameters, so a node
    // cap edited between segments cannot fail a live run.
    if let (Some(scope), Some(accounting), false) = (
        launch_metadata
            .as_ref()
            .and_then(|metadata| metadata.accounting_scope.as_ref()),
        state.accounting.as_ref(),
        freshly_minted_accounting_scope,
    ) && let Some(stored) = accounting
        .execution_resource_budget_limits(&scope.execution_budget_id)
        .map_err(|error| {
            BuildAndLaunchError::Internal(anyhow::anyhow!(
                "execution budget limits lookup failed: {error:#}"
            ))
        })?
    {
        hard_limits.aggregate = stored;
    }
    // The hold-back was sealed with the launch metadata; descendants and the
    // runtime read it from the limits this launch mints.
    hard_limits.deadline.hold_back_ms = launch_metadata
        .as_ref()
        .and_then(|metadata| metadata.deadline_hold_back_ms)
        .unwrap_or(0);
    // The reserve is sealed once, at the thread's first launch, from the limits
    // this launch just computed. Every later launch of the thread reads the
    // sealed value, whatever the limits or node caps now say: the run's terms
    // are the sealed ones, and a resume decision can rely on them.
    let sealed_reserve_ms = launch_metadata
        .as_ref()
        .and_then(|metadata| metadata.deadline_reserve_ms);
    let bound_reserve_ms =
        match reserve_binding(sealed_reserve_ms, hard_limits.deadline.reserve_ms()) {
            ReserveBinding::Sealed(reserve_ms) => reserve_ms,
            ReserveBinding::SealNow(computed_ms) => state
                .state_store
                .seal_launch_deadline_reserve(&thread_id, computed_ms)
                .map_err(BuildAndLaunchError::Internal)?,
        };
    hard_limits.deadline.reserve_seconds = bound_reserve_ms / 1_000;
    // A scheduled fire carries its schedule owner's per-fire ceiling in the
    // daemon-authored fire context, sealed with the admitted request, so the
    // same ceiling applies on recovery and to continuation successors.
    let hard_limits = match resolved
        .plan_context
        .scheduled_fire
        .as_ref()
        .and_then(|fire| fire.limits.as_ref())
    {
        Some(ceiling) => clamp_to_schedule_ceiling(hard_limits, ceiling),
        None => hard_limits,
    };
    let header_has_limit = |field: &str| {
        limits_header
            .and_then(Value::as_object)
            .is_some_and(|limits| limits.contains_key(field))
    };
    let duration_source = if parameters.get("timeout").is_some() {
        "caller param `timeout`".to_string()
    } else if policy_item_override(execution_policy.timeout.as_ref()) {
        execution_policy
            .timeout
            .as_ref()
            .expect("item override checked above")
            .source
            .describe()
    } else if header_has_limit("duration_seconds") {
        "composed item `limits.duration_seconds`".to_string()
    } else {
        execution_policy
            .timeout
            .as_ref()
            .map(|policy| policy.source.describe())
            .unwrap_or_else(|| {
                selected_runtime
                    .yaml
                    .limits
                    .config_identity
                    .as_deref()
                    .map(|identity| format!("{identity} config defaults or built-in default"))
                    .unwrap_or_else(|| "built-in default".to_string())
            })
    };
    let turns_source = if parameters.get("max_steps").is_some() {
        "caller param `max_steps`".to_string()
    } else if policy_item_override(execution_policy.max_steps.as_ref()) {
        execution_policy
            .max_steps
            .as_ref()
            .expect("item override checked above")
            .source
            .describe()
    } else if header_has_limit("turns") {
        "composed item `limits.turns`".to_string()
    } else {
        execution_policy
            .max_steps
            .as_ref()
            .map(|policy| policy.source.describe())
            .unwrap_or_else(|| {
                selected_runtime
                    .yaml
                    .limits
                    .config_identity
                    .as_deref()
                    .map(|identity| format!("{identity} config defaults or built-in default"))
                    .unwrap_or_else(|| "built-in default".to_string())
            })
    };
    tracing::info!(
        item_ref = %resolved.item_ref,
        duration_seconds = hard_limits.duration_seconds,
        duration_source,
        duration_cap = ?limits_config.caps.duration_seconds,
        turns = hard_limits.turns,
        turns_source = %turns_source,
        turns_cap = ?limits_config.caps.turns,
        aggregate_duration_seconds = hard_limits.aggregate.duration_seconds,
        aggregate_worker_executions = hard_limits.aggregate.worker_executions,
        aggregate_provider_contacts = hard_limits.aggregate.provider_contacts,
        runtime_limits = %serde_json::to_string(&hard_limits.runtime)
            .unwrap_or_else(|_| "{}".to_string()),
        runtime_limit_caps = %serde_json::to_string(&limits_config.caps.runtime)
            .unwrap_or_else(|_| "{}".to_string()),
        header_limits_present = limits_header.is_some_and(|v| !v.is_null()),
        execution_policy_item_override = policy_item_override(execution_policy.timeout.as_ref())
            || policy_item_override(execution_policy.max_steps.as_ref()),
        caller_limit_override = parameters.get("timeout").is_some() || parameters.get("max_steps").is_some(),
        "native launch execution policy resolved"
    );

    // Active trust enforcement before spawn: the root and every ancestor must
    // be admitted for their kind under current node policy, and an unsigned
    // link anywhere in the fold refuses the launch. There is no per-kind
    // opt-out for unsigned work.
    let effective_trust_class = resolution.effective_trust_class;
    let kind = resolved.resolved_item.kind.as_str();
    enforce_effective_trust(
        &state.engine.kinds,
        &state.node_policy,
        resolution,
        &resolved.item_ref,
        kind,
    )?;

    // The launching kind schema (e.g. `directive`, `graph`) drives
    // inventory build below; it does NOT carry the subprocess
    // terminator — those kinds run in-process inside a runtime.
    let launching_kind_schema =
        engine
            .kinds
            .get(&resolved.resolved_item.kind)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "build_and_launch: launching kind `{}` is not registered",
                    resolved.resolved_item.kind
                )
            })?;

    tracing::info!(
        item_ref = %resolved.item_ref,
        kind = kind,
        effective_trust_class = ?effective_trust_class,
        effective_caps_count = effective_caps.len(),
        "launcher policy resolved from composed view"
    );

    // V5.5 P2: mint the callback capability AFTER `effective_caps` is
    // derived so the daemon-side dispatcher can enforce the same set
    // the runtime sees. This closes the trust gap where the runtime
    // was the only entity gating its own callback dispatches.
    // Run-scoped token: must outlive the run's hard timeout + finalization, so
    // a `duration > 3600s` run does not lose callback authority mid-run.
    if super::process_attachment::finalize_requested_stop_if_present(state, &thread_id)? {
        return Err(BuildAndLaunchError::LaunchCancelled {
            thread_id: thread_id.clone(),
            stage: "callback capability mint",
            detail: "durable stop intent won after authoritative thread creation".to_string(),
        });
    }
    let ttl = launch_token_ttl(Some(hard_limits.duration_seconds));
    // The capability authenticates callbacks made by this exact managed
    // runtime, including owner-only terminal generation sealing. Keep the
    // runtime's provenance here. Callback paths that launch descendants derive
    // a borrowed-child projection at that launch boundary; pre-projecting the
    // token itself makes owner callbacks look borrowed and skips foldback.
    let callback_provenance = provenance.clone();
    // The token alone retains the run's state/project anchor. The subprocess
    // neither receives nor submits this host path; callback handlers recover
    // it only after exact token+thread validation.
    let token_project = provenance
        .state_root_override()
        .unwrap_or(project_path)
        .to_path_buf();
    let hook_contract = launching_kind_schema
        .execution
        .as_ref()
        .and_then(|execution| execution.hooks.as_ref())
        .ok_or_else(|| anyhow::anyhow!("managed kind `{kind}` has no hook contract"))?;
    let hook_plan = resolution
        .composed
        .derived
        .get(&hook_contract.plan_derived)
        .ok_or_else(|| {
            anyhow::anyhow!(
                "finalized program omitted captured `{}` hook plan",
                hook_contract.plan_derived
            )
        })
        .and_then(|value| {
            ryeos_engine::hooks::EffectiveHookPlan::from_value(value)
                .map_err(|error| anyhow::anyhow!(error))
        })?;
    let hook_dispatch_authorizations = admitted_hook_dispatch_authorizations(&hook_plan)
        .context("project finalized hook plan into callback authority")?;
    let effect_dispatch_authorizations = admitted_effect_dispatch_authorizations(
        resolution,
        effective_program.effective_definition_digest().as_str(),
    )
    .context("project finalized effect grants into callback authority")?;
    let cap = state.callback_tokens.generate_with_context(
        &thread_id,
        token_project,
        ttl,
        effective_caps.clone(),
        callback_provenance,
        // Same bundle identity the runtime-cap minter used (resolved canonical
        // ref), so token-claimed caps and minted caps cannot diverge.
        effective_bundle_id_for_request(resolved),
        Some(resolved.item_ref.clone()),
        resolution.root.raw_content_digest.clone(),
        Some(effective_program.effective_definition_digest().to_string()),
        serde_json::to_value(&hard_limits).unwrap_or(Value::Null),
        current_depth,
        thread_ceiling,
    );
    if !state
        .callback_tokens
        .set_hook_dispatch_authorizations(&cap.token, hook_dispatch_authorizations)
    {
        return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
            "callback capability disappeared before hook authorization binding"
        )));
    }
    if !state
        .callback_tokens
        .set_effect_dispatch_authorizations(&cap.token, effect_dispatch_authorizations)
        .map_err(BuildAndLaunchError::Internal)?
    {
        return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
            "callback capability disappeared before effect authorization binding"
        )));
    }
    lifecycle_owner.track_callback_token(cap.token.clone());
    if !state
        .callback_tokens
        .set_launch_owner(&cap.token, launch_owner.to_owned())
    {
        return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
            "callback capability disappeared before launch-owner binding"
        )));
    }
    // Carry the thread's authoritative chain root on the cap (it defaults to
    // thread_id / root until set here).
    if !state
        .callback_tokens
        .set_chain_root(&cap.token, &chain_root_id)
    {
        tracing::warn!(
            thread_id = %thread_id,
            "set_chain_root found no cap for the just-minted token; chain root left at default"
        );
    }
    // Carry the origin chain sealed with this launch, so every child launched
    // through this bearer records where it came from.
    if !state.callback_tokens.set_evaluator_origin_chain(
        &cap.token,
        launch_metadata
            .as_ref()
            .and_then(|metadata| metadata.resume_context.as_ref())
            .and_then(|resume| resume.evaluator_origin_chain.clone()),
    ) {
        return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
            "callback capability disappeared before origin-chain binding"
        )));
    }

    // 6a½. Financial admission. A finite hard spend limit is enforceable only
    // with a proven spend bound: paid-with-certificate or explicitly free.
    // An advisory-only route under a finite hard limit rejects before any
    // provider contact; a settled post-attempt threshold is never described
    // as hard.
    if !hard_limits.spend_usd.is_zero() {
        // A runtime that pays providers directly must hold a proven bound; a
        // non-paying runtime (graph/knowledge) may carry a finite limit that
        // its paid descendants enforce through the shared execution account —
        // each descendant's own admission re-checks eligibility.
        if let Some(authority) = prepared_launch.financial_authority.as_ref()
            && !authority.spend_bound.hard_spend_eligible()
        {
            return Err(BuildAndLaunchError::from(hard_spend_bound_ineligible(
                &hard_limits.spend_usd.to_canonical_string(),
                authority.spend_bound.as_str(),
                authority.route_names(),
            )));
        }
        if accounting_scope.is_none() || state.accounting.is_none() {
            return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                "hard spend limit {} requires the accounting ledger and a sealed accounting \
                 scope; refusing to launch",
                hard_limits.spend_usd.to_canonical_string()
            )));
        }
    }
    if !hard_limits.aggregate.is_unlimited()
        && (accounting_scope.is_none() || state.accounting.is_none())
    {
        return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
            "aggregate execution limits require the accounting ledger and a sealed accounting \
             scope; refusing to launch"
        )));
    }

    // 6a¾. Journaled account birth and the launch accounting gate. Only a
    // freshly minted scope may create accounts; a recovered or continued
    // scope requires its accounts to already exist (reservation fails closed
    // on a missing account — allowance is never re-minted from limits).
    // The gate must be open before the runtime can spawn; reserve/issue
    // callbacks require it and terminal fencing closes it atomically.
    // This execution's absolute end: the tree deadline minus its hold-back.
    let mut run_end_at_ms = None;
    // The end of a continuation, resume or follow successor, so a refusal at
    // the spawn boundary that finds it passed settles as a deadline stop.
    let mut successor_end_at_ms = None;
    if let (Some(scope), Some(accounting)) = (accounting_scope.as_ref(), state.accounting.as_ref())
    {
        let account_limit = (!hard_limits.spend_usd.is_zero()).then_some(hard_limits.spend_usd);
        // Journaled, crash-recoverable account birth. The scope is sealed in
        // launch metadata at thread birth, so a crash can land between seal
        // and birth; recovery may re-run birth ONLY while the identity has
        // zero ledger history — an identity WITH history and a missing
        // account is fail-closed (allowance is never re-minted from limits).
        let execution_exists = accounting
            .account_exists(
                &scope.execution_budget_id,
                "execution",
                &scope.execution_budget_id,
            )
            .map_err(|error| {
                BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "execution budget account lookup failed: {error:#}"
                ))
            })?;
        if !execution_exists {
            let may_create = freshly_minted_accounting_scope
                || !accounting
                    .execution_budget_has_history(&scope.execution_budget_id)
                    .map_err(|error| {
                        BuildAndLaunchError::Internal(anyhow::anyhow!(
                            "execution budget history lookup failed: {error:#}"
                        ))
                    })?;
            if !may_create {
                return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "execution budget account {} is absent but its identity has ledger \
                     history; refusing to re-mint allowance",
                    scope.execution_budget_id
                )));
            }
            accounting
                .create_execution_account_prepared(
                    &scope.execution_budget_id,
                    &chain_root_id,
                    account_limit,
                )
                .map_err(|error| {
                    BuildAndLaunchError::Internal(anyhow::anyhow!(
                        "execution budget account birth failed: {error:#}"
                    ))
                })?;
        }
        let aggregate_budget = accounting
            .ensure_execution_resource_budget(&scope.execution_budget_id, &hard_limits.aggregate)
            .map_err(|error| {
                BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "aggregate execution budget admission failed: {error:#}"
                ))
            })?;
        let now_ms = lillux::time::timestamp_millis();
        let end_at_ms = ryeos_app::run_deadline::effective_end_at_ms(
            aggregate_budget.deadline_at_ms,
            hard_limits.deadline.hold_back_ms,
        );
        // A continuation, resume or follow successor that finds its end
        // already passed settles as a typed deadline stop and spawns nothing.
        // A fresh launch keeps the plain refusal below.
        // A same-thread recovery of a runtime that replays its chain (so it
        // runs no native checkpoint resume) is a successor all the same.
        let successor_launch = previous_thread_id.is_some()
            || is_resume
            || matches!(checkpoint_resume_mode, CheckpointResumeMode::SameThread)
            || launch_metadata.as_ref().is_some_and(|metadata| {
                metadata.continuation_source_thread_id.is_some()
                    || metadata.follow_parent_context.is_some()
            });
        if successor_launch && let Some(end_at_ms) = end_at_ms.filter(|end| now_ms >= *end) {
            crate::dispatch::finalize_method_thread_with_params(
                state,
                launch_owner,
                ryeos_app::run_deadline::elapsed_finalize_params(
                    &thread_id,
                    ryeos_app::run_deadline::REASON_ELAPSED_BEFORE_LAUNCH,
                    end_at_ms,
                    now_ms,
                ),
            )?;
            return Err(BuildAndLaunchError::from(
                DispatchError::LaunchPreparationFailed {
                    code: "deadline_elapsed".to_owned(),
                    message: "the run deadline passed before this thread could launch; it \
                              settled as a deadline stop"
                        .to_owned(),
                    classification: "policy".to_owned(),
                    binding: None,
                    details: Box::new(BTreeMap::new()),
                },
            ));
        }
        if aggregate_budget
            .deadline_at_ms
            .is_some_and(|deadline| now_ms >= deadline)
        {
            return Err(BuildAndLaunchError::from(
                DispatchError::LaunchPreparationFailed {
                    code: "budget_exhausted".to_owned(),
                    message: "aggregate execution duration is exhausted".to_owned(),
                    classification: "policy".to_owned(),
                    binding: None,
                    details: Box::new(BTreeMap::new()),
                },
            ));
        }
        run_end_at_ms = end_at_ms;
        if successor_launch {
            successor_end_at_ms = end_at_ms;
        }
        accounting
            .activate_account(
                &scope.execution_budget_id,
                "execution",
                &scope.execution_budget_id,
            )
            .map_err(|error| {
                BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "execution budget account activation failed: {error:#}"
                ))
            })?;
        if let Some(directive_budget_id) = scope.directive_budget_id.as_ref() {
            let directive_exists = accounting
                .account_exists(
                    &scope.execution_budget_id,
                    "directive_item",
                    directive_budget_id,
                )
                .map_err(|error| {
                    BuildAndLaunchError::Internal(anyhow::anyhow!(
                        "directive budget account lookup failed: {error:#}"
                    ))
                })?;
            if !directive_exists {
                let may_create = freshly_minted_accounting_scope
                    || !accounting
                        .directive_budget_has_history(directive_budget_id)
                        .map_err(|error| {
                            BuildAndLaunchError::Internal(anyhow::anyhow!(
                                "directive budget history lookup failed: {error:#}"
                            ))
                        })?;
                if !may_create {
                    return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                        "directive budget account {directive_budget_id} is absent but its \
                         identity has ledger history; refusing to re-mint allowance"
                    )));
                }
                accounting
                    .create_directive_account_prepared(
                        &scope.execution_budget_id,
                        directive_budget_id,
                        account_limit,
                    )
                    .map_err(|error| {
                        BuildAndLaunchError::Internal(anyhow::anyhow!(
                            "directive budget account birth failed: {error:#}"
                        ))
                    })?;
            }
            accounting
                .activate_account(
                    &scope.execution_budget_id,
                    "directive_item",
                    directive_budget_id,
                )
                .map_err(|error| {
                    BuildAndLaunchError::Internal(anyhow::anyhow!(
                        "directive budget account activation failed: {error:#}"
                    ))
                })?;
        }
        // Bind the open gate to the exact daemon-resolved credential values
        // that will be handed to this paid runtime. The runtime never sees or
        // supplies this digest. `mark_issued` re-resolves the same declared
        // names and must reproduce it before the irreversible provider-contact
        // boundary.
        let credential_binding = prepared_launch
            .financial_authority
            .as_ref()
            .map(|financial| {
                let authority: ryeos_accounting::ProviderAccountingAuthority =
                    serde_json::from_value(financial.authority.clone()).map_err(|error| {
                        BuildAndLaunchError::Internal(anyhow::anyhow!(
                            "decode sealed financial authority for credential binding: {error}"
                        ))
                    })?;
                authority.validate().map_err(|error| {
                    BuildAndLaunchError::Internal(anyhow::anyhow!(
                        "validate sealed financial authority for credential binding: {error}"
                    ))
                })?;
                let secrets = prepared_launch
                    .required_secrets
                    .iter()
                    .map(|required| {
                        secret_env
                            .get(&required.name)
                            .map(|value| (required.name.as_str(), value))
                            .ok_or_else(|| {
                                BuildAndLaunchError::Internal(anyhow::anyhow!(
                                    "prepared financial launch secret `{}` disappeared before \
                                     accounting admission",
                                    required.name
                                ))
                            })
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                ryeos_accounting::credential_binding_digest(
                    accounting.credential_binding_key(),
                    &authority,
                    &secrets,
                )
                .map_err(|error| {
                    BuildAndLaunchError::Internal(anyhow::anyhow!(
                        "seal launch credential binding: {error}"
                    ))
                })
            })
            .transpose()?;
        accounting
            .open_launch_gate_with_credential_binding(
                &thread_id,
                launch_owner,
                &scope.execution_budget_id,
                scope.directive_budget_id.as_deref(),
                &chain_root_id,
                credential_binding.as_ref().map(|digest| digest.as_str()),
            )
            .map_err(|error| {
                BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "launch accounting gate could not be opened: {error:#}"
                ))
            })?;
        if !state
            .callback_tokens
            .set_accounting_scope(&cap.token, scope.clone())
        {
            return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                "callback capability disappeared before accounting-scope binding"
            )));
        }
    }

    // 6b. Build the authorized inventory the launching kind asked for. Refuse
    //     tools outside the already-sealed effective capability set before
    //     their descriptors are read or parsed. The runtime remains a pure
    //     consumer of `envelope.inventory` and keeps its defensive filter.
    let inventory_timer = launch_timings
        .as_ref()
        .map(|timings| timings.nested("post_publication_launch_setup", "inventory_build"));
    let inventory = ryeos_engine::inventory::build_inventory_for_launching_kind_filtered(
        launching_kind_schema,
        &engine.kinds,
        &engine_roots,
        &effective_request_snapshot.parser_dispatcher,
        |item_ref| {
            let admission = engine
                .kinds
                .get(&item_ref.kind)
                .and_then(|schema| schema.inventory_policy.admission.as_ref());
            inventory_ref_is_authorized(item_ref, admission, &effective_caps)
        },
    )
    .map_err(|e| anyhow::anyhow!("inventory build failed: {e}"))?;
    drop(inventory_timer);

    // 7. The exact native executor was verified and materialized before birth,
    //    and its content identity is now part of the admitted capsule. Never
    //    perform a fresh name-based executor selection after that boundary.

    // Fresh roots and continuations committed this audit with `thread_created`
    // in their birth transaction. Existing-row retry/recovery paths append the
    // recomputed trio atomically before handoff.
    match launch_audit {
        LaunchAuditDisposition::CommittedAtBirth => {}
        LaunchAuditDisposition::AppendForAttempt => {
            let launch_audit = launch_audit_records(
                resolved,
                resolution,
                &prepared_launch,
                &augmentation_audits,
                &node_requirements_met_by,
            )?;
            state
                .threads
                .append_launch_attempt_audit(&chain_root_id, &thread_id, &launch_audit)
                .map_err(|error| {
                    BuildAndLaunchError::Internal(anyhow::anyhow!(
                        "atomic durable launch audit append failed: {error}"
                    ))
                })?;
        }
    }

    // The tools of this run that declare what their calls read, with the space
    // each resolved in, recorded by the daemon from the descriptors it just
    // built. A later projection of what the run read joins against this, never
    // against anything the runtime says about itself.
    if let Some(table) = ryeos_engine::execution_contract::launch_tool_reads(&inventory) {
        state
            .threads
            .record_launch_tool_reads(&thread_id, &table)
            .map_err(|error| {
                BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "durable launch tool reads append failed: {error}"
                ))
            })?;
    }

    // 8. Build envelope
    //    Using LaunchEnvelopeBuilder to centralize construction and
    //    prevent future field drift. New fields on LaunchEnvelope
    //    only need updating in the builder, not at every call site.
    let envelope = LaunchEnvelopeBuilder::new(
        cap.invocation_id.clone(),
        thread_id.clone(),
        EnvelopeRoots::new(process_project_path.clone(), bundle_roots, trusted_signers),
        EnvelopeRequest {
            // Strip runtime-control fields from prompt inputs. Parent
            // budget/depth now travels out-of-band, but rejecting prompt leaks
            // here keeps forged caller/action fields from becoming model input.
            inputs: prompt_inputs_from_parameters(parameters),
            previous_thread_id: previous_thread_id.map(str::to_string),
            parent_thread_id: parent_execution_context.map(|ctx| ctx.parent_thread_id.clone()),
            parent_capabilities: None,
            depth: current_depth,
            suppress_stimulus,
            scheduled_fire: params.resolved.plan_context.scheduled_fire.clone(),
        },
        EnvelopePolicy {
            effective_caps: effective_caps.clone(),
            // The envelope alone carries this execution's absolute end; the
            // minted callback capability and thread record hold the limits
            // without it.
            hard_limits: {
                let mut limits = hard_limits.clone();
                limits.deadline.at_ms = run_end_at_ms;
                limits
            },
        },
        EnvelopeCallback {
            socket_path: state.config.runtime_uds_path(),
            token: cap.token.clone(),
        },
        effective_program,
    )
    .runtime_data(prepared_launch.runtime_data.clone())
    .inventory(inventory)
    .financial_authority(
        prepared_launch
            .financial_authority
            .as_ref()
            .map(|authority| authority.authority.clone()),
    )
    .accounting_scope(accounting_scope.as_ref().map(|scope| {
        super::launch_envelope::EnvelopeAccountingScope {
            budget_authority_site_id: scope.budget_authority_site_id.clone(),
            ledger_epoch: scope.ledger_epoch,
            execution_budget_id: scope.execution_budget_id.clone(),
            directive_budget_id: scope.directive_budget_id.clone(),
        }
    }))
    .build();

    // 8. Write thread.json (status = created, pre-execution audit).
    //    `effective_trust_class` is recorded so the on-disk audit trail
    //    matches what the launcher used for spawn-gating. The record is
    //    rewritten twice more: to `running` at the exec boundary inside the
    //    blocking spawn task, and to its settled status (+completion time,
    //    cost, outputs) after finalization below — so the file tracks the
    //    execution instead of reading `created` forever.
    let meta = ThreadMeta {
        thread_id: thread_id.clone(),
        status: "created".to_string(),
        item_ref: resolved.item_ref.clone(),
        capabilities: envelope.policy.effective_caps.clone(),
        limits: serde_json::to_value(&hard_limits)?,
        ref_bindings: resolved.ref_bindings.clone(),
        binding_launch_records: prepared_launch.binding_records.clone(),
        runtime_facts: prepared_launch.runtime_facts.clone(),
        started_at: lillux::time::iso8601_now(),
        completed_at: None,
        cost: None,
        outputs: None,
        effective_trust_class,
    };
    let identity = &state.identity;
    super::thread_meta::write_thread_meta(runtime_state_root, &thread_id, &meta, identity)?;

    // 9. Spawn runtime (env vars + stdin envelope)
    //
    // Process preparation, attachment, release, and result handling use
    // blocking process and pipe operations. Keep their owner on Tokio's
    // blocking pool so async workers remain free to service runtime UDS
    // callbacks.
    let filesystem_authority_ceiling = prepared_launch.filesystem_authority_ceiling;
    let network_authority_ceiling = prepared_launch.network_authority_ceiling;
    let selected_resources = selected_resources.ok_or_else(|| {
        BuildAndLaunchError::Internal(anyhow::anyhow!(
            "managed launch reached spawn without selected resource authority"
        ))
    })?;
    let isolation_verified_command = materialized_binary.verified_command;
    let materialized_binary_path = materialized_binary.path;
    let binary_path = materialized_binary_path
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("materialized runtime path is not valid UTF-8"))?
        .to_owned();
    // The ambient cache pathname is argv/provenance only. The exact no-follow
    // descriptor and its verified stat identity cross the isolation boundary
    // in `isolation_verified_command`.
    let project_owned = process_project_path.clone();
    let acting_principal_owned = acting_principal.to_string();
    let callback_owned = envelope.callback.clone();
    let thread_id_owned = thread_id.to_string();
    let duration = hard_limits.duration_seconds;
    // A stop policy already recorded on the row (a continuation seed or a
    // same-thread relaunch) is authoritative; otherwise this launch records
    // the policy its signed execution config resolves.
    let stop_policy = attach_stop_policy(
        state
            .state_store
            .get_launch_metadata(&thread_id)?
            .and_then(|metadata| metadata.cancellation_mode),
        execution_policy,
    );
    let descriptor_clone = verified_protocol.descriptor.clone();
    let runtime_item_ref = selected_runtime.canonical_ref.clone();
    let observation_declarations = selected_runtime.yaml.observability.child_records.clone();

    if super::process_attachment::finalize_requested_stop_if_present(state, &thread_id)? {
        return Err(BuildAndLaunchError::LaunchCancelled {
            thread_id: thread_id.clone(),
            stage: "thread credential mint",
            detail: "durable stop intent won after authoritative thread creation".to_string(),
        });
    }
    let callback_handler_context = handler_context
        .map(|context| {
            context.narrowed_for_execution(
                effective_caps.clone(),
                &resolved.current_site_id,
                &resolved.origin_site_id,
            )
        })
        .transpose()
        .map_err(BuildAndLaunchError::Internal)?;
    let thread_auth = descriptor_clone
        .env_injections
        .iter()
        .any(|injection| {
            injection.source
                == ryeos_engine::protocol_vocabulary::EnvInjectionSource::ThreadAuthToken
        })
        .then(|| {
            state
                .thread_auth
                .mint(
                    &thread_id,
                    acting_principal.to_string(),
                    effective_caps.clone(),
                    callback_handler_context,
                    &resolved.current_site_id,
                    &resolved.origin_site_id,
                    ttl,
                )
                .map_err(BuildAndLaunchError::Internal)
        })
        .transpose()?;
    let tat_owned = thread_auth
        .as_ref()
        .map(|auth| auth.token.clone())
        .ok_or_else(|| {
            BuildAndLaunchError::Internal(anyhow::anyhow!(
                "verified managed runtime protocol does not request thread auth"
            ))
        })?;
    lifecycle_owner.track_thread_auth_token(tat_owned.clone());
    let runtime_roots = ryeos_app::env_contract::DaemonRootEnv::from_resolution_roots(
        &engine_roots,
        &state.config.app_root,
    )?;
    let isolation = state.isolation.clone();
    let project_state_scope = provenance
        .project_authority()
        .project_state_scope_id()
        .map_err(BuildAndLaunchError::Internal)?;
    let isolation_state_root = provenance
        .state_root_override()
        .map(std::path::Path::to_path_buf);
    let bundle_state_home = open_launch_bundle_state_home(state, engine, &effective_caps)?;
    let isolation_workspace_lifeline =
        admitted_input_lifeline.or_else(|| provenance.workspace_lifeline());
    let cas_root_owned = state
        .state_store
        .cas_root()
        .map_err(BuildAndLaunchError::Internal)?;
    let checkpoint_dir_owned = checkpoint_dir.clone();
    let checkpoint_authority_owned = checkpoint_authority;
    // Execution starts at the exec boundary inside the blocking task, and the
    // launcher then blocks for the runtime's whole lifetime — so the flip of
    // the audit record from its pre-execution `created` posture to `running`
    // must happen in there, not out here. Best-effort: the audit file never
    // blocks a launch.
    let running_meta = ThreadMeta {
        status: "running".to_string(),
        ..meta.clone()
    };
    let state_root_for_spawn = runtime_state_root.to_path_buf();
    let identity_for_spawn = state.identity.clone();
    let state_for_spawn = (*state).clone();
    let launch_owner_owned = launch_owner.to_string();
    let accounting_scope_for_spawn = accounting_scope.clone();
    let chain_root_id_for_spawn = chain_root_id.clone();

    if super::process_attachment::finalize_requested_stop_if_present(state, &thread_id)? {
        return Err(BuildAndLaunchError::LaunchCancelled {
            thread_id: thread_id.clone(),
            stage: "isolation and runtime spawn",
            detail: "durable stop intent won after authoritative thread creation".to_string(),
        });
    }
    drop(post_publication_timer);
    let spawn_handoff_timer = launch_timings
        .as_ref()
        .map(|timings| timings.top_level("spawn_scheduled_to_handoff"));
    let spawn_worker_total_timer = launch_timings
        .as_ref()
        .map(|timings| timings.top_level("runtime_spawn_worker"));
    let spawn_queue_timer = launch_timings
        .as_ref()
        .map(|timings| timings.nested("runtime_spawn_worker", "spawn_blocking_queue_wait"));
    let spawn_work_timings = launch_timings.clone();
    let spawn_handle = tokio::task::spawn_blocking(move || {
        let spawn_worker_total_timer = spawn_worker_total_timer;
        drop(spawn_queue_timer);
        let spawn_work_timer = spawn_work_timings
            .as_ref()
            .map(|timings| timings.nested("runtime_spawn_worker", "spawn_blocking_work"));
        if let Err(e) = super::thread_meta::write_thread_meta(
            &state_root_for_spawn,
            &thread_id_owned,
            &running_meta,
            &identity_for_spawn,
        ) {
            tracing::warn!(
                thread_id = %thread_id_owned,
                error = %e,
                "failed to update thread.json audit record to running"
            );
        }
        let result = spawn_runtime(SpawnRuntimeParams {
            state: &state_for_spawn,
            descriptor: &descriptor_clone,
            item_ref: &runtime_item_ref,
            observation_declarations: &observation_declarations,
            acting_principal: &acting_principal_owned,
            binary: &binary_path,
            project_path: &project_owned,
            project_authority: isolation_project_authority,
            immutable_project: isolation_immutable_project,
            filesystem_authority_ceiling,
            network_authority_ceiling,
            project_state_scope: project_state_scope.as_deref(),
            live_access: isolation_live_access,
            state_root: isolation_state_root.as_deref(),
            bundle_state_home: bundle_state_home.as_ref(),
            workspace_lifeline: isolation_workspace_lifeline,
            owns_workspace,
            envelope: &envelope,
            timeout_secs: duration,
            aggregate_deadline_at_ms: run_end_at_ms,
            successor_end_at_ms,
            callback: &callback_owned,
            thread_id: &thread_id_owned,
            launch_owner: &launch_owner_owned,
            chain_root_id: &chain_root_id_for_spawn,
            accounting_scope: accounting_scope_for_spawn.as_ref(),
            secret_env: &secret_env,
            thread_auth_token: &tat_owned,
            roots: runtime_roots,
            isolation: isolation.as_ref(),
            verified_command: &isolation_verified_command,
            external_realizations: bound_external_realizations,
            source_closure: bound_source_closure,
            cas_root: &cas_root_owned,
            checkpoint_dir: checkpoint_dir_owned.as_deref(),
            checkpoint_authority: checkpoint_authority_owned.as_deref(),
            // A machine continuation of a replay-aware kind resumes from the
            // predecessor's copied-forward checkpoint; a fresh launch writes a
            // cold one.
            is_resume,
            rearm_native_resume_budget_after_attach,
            selected_resources,
            stop_policy,
        });
        drop(spawn_work_timer);
        drop(spawn_worker_total_timer);
        if let Some(timings) = spawn_work_timings.as_ref() {
            timings.emit("runtime_spawn_completed");
        }
        result
    });

    // The row and complete launch audit are durable, and the exact in-memory
    // authority (envelope runtime_data + resolved secret injection set) is now
    // owned by the scheduled spawn task. This is the acknowledgement boundary;
    // actual child start may race with network delivery by design.
    if let Some(handoff) = launch_handoff {
        handoff.publish(thread_id.clone());
    }
    drop(spawn_handoff_timer);
    if let Some(timings) = launch_timings.as_ref() {
        timings.mark("runtime_handoff_published");
        timings.emit("runtime_handoff_published");
    }

    let spawned_runtime = match spawn_handle.await {
        // The blocking owner performs any proved pre-contact/checked-abort
        // borrower settlement while it still holds the request lifelines.
        // Neither an arbitrary error nor a JoinError supplies that proof here.
        Ok(Ok(spawned)) => spawned,
        Ok(Err(error)) => return Err(spawn_error_into_launch_error(error)),
        Err(error) => {
            lifecycle_owner.revoke_tokens_after_unsettled_wait();
            return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                "spawn_runtime join error: {error}"
            )));
        }
    };
    let wait_result = tokio::task::spawn_blocking(move || spawned_runtime.wait())
        .await
        .map_err(|e| anyhow::anyhow!("runtime wait join error: {e}"))?;
    // Only the attached-wait settlement proof says SpawnedRuntime
    // compare-cleared the exact reaped attachment and its workspace
    // membership. Immediate spawn results and settlement errors retain the
    // ordinary stop-first fallback.
    let settled_owned_root_wait = wait_result.settled_attached_wait;
    if settled_owned_root_wait {
        lifecycle_owner.record_settled_owned_wait();
        // A settled wait is the only proof that this exact verifier root was
        // reaped and compare-cleared. Do this before decoding its result:
        // malformed stdout can still accompany a released scoped child.
        // Cleanup is not a root stop intent and does not change the outcome.
        if state
            .state_store
            .has_unsettled_scoped_child_for_thread(&thread_id)?
        {
            let scoped_state = state.clone();
            let scoped_owner: ryeos_app::runtime_db::LaunchOwner =
                serde_json::from_str(launch_owner).map_err(|error| {
                    BuildAndLaunchError::Internal(anyhow::anyhow!(
                        "settled root has no canonical scoped launch owner: {error}"
                    ))
                })?;
            if scoped_owner.thread_id != thread_id {
                return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "settled scoped launch owner differs from root thread"
                )));
            }
            tokio::task::spawn_blocking(move || {
                ryeos_app::scoped_producer_stop::settle_released_scoped_producers_after_owned_root_wait(
                    &scoped_state,
                    &scoped_owner,
                    std::time::Duration::from_secs(60),
                )
            })
            .await
            .map_err(|error| {
                BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "scoped root cleanup worker did not settle: {error}"
                ))
            })?
            .map_err(BuildAndLaunchError::Internal)?;
        }
    } else {
        lifecycle_owner.revoke_tokens_after_unsettled_wait();
    }
    let runtime_exit = wait_result.exit;
    let spawn_result = wait_result.result;

    // Prune stale capabilities from other completed threads
    let pruned = state.callback_tokens.prune_expired();
    state.thread_auth.prune_expired();
    if pruned > 0 {
        tracing::debug!(pruned, "cleaned up expired callback capabilities");
    }

    // 11. Handle the process outcome. A recovery request is a typed,
    // nonterminal control envelope; it never enters RuntimeResult's closed
    // terminal status domain.
    let process_outcome = match spawn_result {
        Ok(outcome) => outcome,
        Err(err) => {
            if super::process_attachment::finalize_requested_stop_if_present(state, &thread_id)? {
                return Err(BuildAndLaunchError::Internal(err));
            }
            if !state.state_store.process_attachment_admission_is_open() {
                let _ = state.state_store.reset_resume_attempts(&thread_id);
                return Err(BuildAndLaunchError::Internal(err));
            }
            let terminal_code = err
                .downcast_ref::<DispatchError>()
                .map(DispatchError::code)
                .unwrap_or("pre_runtime_failure");
            // Pre-runtime failure (launch preparation, secret resolution,
            // materialization, builder): the stored error names a code and a
            // step only. The redacted cause chain goes to the thread's
            // diagnostics record, which a caller holding the diagnostics
            // capability reads.
            let cause: &(dyn std::error::Error + 'static) = err.as_ref();
            super::runner::record_engine_error_diagnostics(state, &thread_id, "pre_runtime", cause);
            let _ = state.threads.finalize_thread_owned(
                &ThreadFinalizeParams {
                    thread_id: thread_id.clone(),
                    status: "failed".to_string(),
                    outcome_code: Some(terminal_code.to_string()),
                    result: None,
                    error: Some(super::runner::typed_failure(terminal_code, "pre_runtime")),
                    metadata: None,
                    artifacts: Vec::new(),
                    final_cost: None,
                    summary_json: None,
                },
                launch_owner,
            );
            let failed_meta = ThreadMeta {
                status: "failed".to_string(),
                completed_at: Some(lillux::time::iso8601_now()),
                ..meta
            };
            let _ = super::thread_meta::write_thread_meta(
                runtime_state_root,
                &thread_id,
                &failed_meta,
                identity,
            );
            return Err(BuildAndLaunchError::Internal(err));
        }
    };

    let mut runtime_result = match process_outcome {
        RuntimeProcessOutcome::Terminal(result) => result,
        RuntimeProcessOutcome::RecoveryRequired {
            thread_id: reported_thread_id,
            reason,
        } => {
            if reported_thread_id != thread_id {
                return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "runtime recovery control named thread {reported_thread_id}, expected {thread_id}"
                )));
            }
            if super::process_attachment::finalize_requested_stop_if_present(state, &thread_id)? {
                return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "runtime requested recovery after a durable stop won"
                )));
            }
            if !lifecycle_owner.has_settled_owned_wait() {
                return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "runtime requested recovery without an exact settled attached wait"
                )));
            }
            // Shutdown kills the runtime, which surfaces here as a recovery
            // request. A successor launched now would keep this Store alive
            // through the stop, so the thread is handed back to restart
            // recovery instead, exactly as for a terminal result. Only a
            // settled wait proves no process tree is left, so an unsettled
            // wait keeps the stop-first owner-drop cleanup above.
            if !state.state_store.process_attachment_admission_is_open() {
                return Err(preserve_managed_row_for_shutdown(
                    state,
                    &thread_id,
                    provenance,
                    lifecycle_owner,
                    "runtime recovery interrupted by daemon shutdown; row preserved for recovery",
                ));
            }
            let launch_metadata = state
                .state_store
                .get_launch_metadata(&thread_id)?
                .ok_or_else(|| {
                    BuildAndLaunchError::Internal(anyhow::anyhow!(
                        "runtime recovery target has no launch metadata"
                    ))
                })?;
            let resume_policy = launch_metadata.native_resume.as_ref().ok_or_else(|| {
                BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "runtime requested recovery without admitted native-resume policy"
                ))
            })?;
            if launch_metadata.resume_context.is_none() {
                return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "runtime requested recovery without captured resume authority"
                )));
            }
            match ThreadLaunchClaim::rotate_after_runtime_recovery(
                state,
                &thread_id,
                launch_owner,
                resume_policy.max_auto_resume_attempts,
            )? {
                RuntimeRecoveryClaimRotation::Exhausted { attempts } => RuntimeResult {
                    success: false,
                    status: ryeos_runtime::envelope::RuntimeResultStatus::Failed,
                    thread_id: thread_id.clone(),
                    result: Some(json!({
                        "code": "runtime_recovery_exhausted",
                        "attempts": attempts,
                        "maximum": resume_policy.max_auto_resume_attempts,
                    })),
                    outputs: Value::Null,
                    cost: None,
                    warnings: Vec::new(),
                },
                RuntimeRecoveryClaimRotation::LostOwner => {
                    return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                        "same-thread recovery lost its exact active launch owner"
                    )));
                }
                RuntimeRecoveryClaimRotation::AdmissionClosed => {
                    return Err(preserve_managed_row_for_shutdown(
                        state,
                        &thread_id,
                        provenance,
                        lifecycle_owner,
                        "runtime recovery interrupted by daemon shutdown; row preserved for recovery",
                    ));
                }
                RuntimeRecoveryClaimRotation::Rotated {
                    claim: next_claim,
                    next_attempt,
                } => {
                    tracing::warn!(
                        thread_id = %thread_id,
                        ?reason,
                        attempt = next_attempt,
                        maximum = resume_policy.max_auto_resume_attempts,
                        "runtime requested exact same-thread recovery"
                    );
                    // This accessor clones the canonical owner returned by the
                    // atomic rotation; it performs no fresh serialization and
                    // therefore cannot open a post-rotation fallible gap.
                    let next_owner = next_claim.canonical_owner()?;
                    // Rotation transfers durable ownership, not cleanup of
                    // the original live view. Install the successor guard
                    // before disarming the predecessor or doing any fallible
                    // reconstruction. Cancellation must never leave a gap.
                    let mut next_lifecycle =
                        super::process_attachment::LifecycleOwnerGuard::new(state, &thread_id);
                    next_lifecycle.record_settled_owned_wait();
                    // Declared after the lifecycle owner so cancellation also
                    // drops the failure owner first under the transferred
                    // settled-wait proof.
                    let mut next_failure = FinalizeFailedOnDrop {
                        state,
                        thread_id: thread_id.clone(),
                        launch_owner: next_owner.clone(),
                        error: None,
                    };
                    let resumed = async {
                        if let Some(workspace) = provenance.workspace_lifeline() {
                            next_lifecycle.track_owned_workspace_lifeline(workspace)?;
                        }
                        lifecycle_owner.disarm();
                        let current_thread =
                            state.threads.get_thread(&thread_id)?.ok_or_else(|| {
                                BuildAndLaunchError::Internal(anyhow::anyhow!(
                                    "runtime recovery target disappeared"
                                ))
                            })?;
                        Box::pin(launch_claimed_native_resume_inner(
                            state,
                            current_thread,
                            &next_owner,
                            Some(provenance.clone()),
                            &mut next_lifecycle,
                        ))
                        .await
                    }
                    .await;
                    if let Err(error) = &resumed {
                        super::runner::record_reason_text(
                            state,
                            &thread_id,
                            "resume",
                            &format!("{error:#}"),
                        );
                        next_failure.error =
                            Some(super::runner::typed_failure("launch_failure", "resume"));
                    }
                    if resumed.is_ok() {
                        next_lifecycle.disarm();
                    }
                    // Cleanup requires the exact successor claim to remain
                    // active; do not release it before the cleanup owner.
                    drop_managed_launch_guards(
                        next_failure,
                        next_lifecycle,
                        failure_precedes_lifecycle_cleanup(resumed.is_err(), true),
                    );
                    drop(next_claim);
                    return resumed;
                }
            }
        }
    };

    if !state.state_store.process_attachment_admission_is_open() {
        return Err(preserve_managed_row_for_shutdown(
            state,
            &thread_id,
            provenance,
            lifecycle_owner,
            "managed runtime interrupted by daemon shutdown; row preserved for recovery",
        ));
    }

    // 12. Build response from DB thread. Normally the runtime already
    // finalized via callback. If the subprocess exits before it can do that
    // (for example a hard timeout/SIGKILL), fail closed by finalizing here;
    // otherwise streaming callers tailing until terminal degrade into a
    // misleading `thread_not_terminal` error.
    let mut thread_detail = state.threads.get_thread(&thread_id)?.unwrap_or(thread);
    let already_finalized = is_thread_terminal_status(&thread_detail.status);
    let mut hosted_candidate_workspace_closed = false;
    let external_candidate_without_completion = state
        .state_store
        .dedicated_session(&thread_id)?
        .map(|session| {
            let capsule = state
                .state_store
                .admitted_persistent_session_capsule(&session.admitted_capsule_hash)?;
            capsule.validate()?;
            Ok::<_, anyhow::Error>(
                capsule.external_candidate.is_some()
                    && session.terminal_reason.as_deref() != Some("completed"),
            )
        })
        .transpose()
        .map_err(BuildAndLaunchError::Internal)?
        .unwrap_or(false);
    if !already_finalized {
        let mut terminal_status = runtime_terminal_status(runtime_result.status);
        // Kill-intent: a subprocess SIGKILLed by a daemon-issued `kill` exits
        // abnormally with no self-finalization, which maps to `failed`. If
        // a kill was requested for this thread, that stop was intentional —
        // settle `killed`, not `failed`, so the terminal reflects the operator's
        // action instead of looking like a crash.
        if terminal_status == ryeos_state::objects::ThreadStatus::Failed
            && state.state_store.thread_has_kill_command(&thread_id)?
        {
            terminal_status = ryeos_state::objects::ThreadStatus::Killed;
        }
        // The dedicated session worker is the workspace owner: its process
        // group is what the stopped-runtime capture proves absent, so it must
        // be retired first (the same order as the owner-drop path). One
        // hosted root terminalization fence covers retirement, capture and
        // finalization. That fence is exclusive and not reentrant, so it is
        // acquired exactly once and lent to the capture, which would
        // otherwise try to reserve the root a second time and refuse.
        //
        // The session state is read only after the fence is held: acquiring
        // it drains in-flight worker operations, and one of them can finish a
        // turn and move the session to `freezing` while we wait. Under the
        // fence no root operation can move it. A session that is not in the
        // retire-first allow-list (a candidate-disposition state, whose
        // retirement would cancel the candidate the binding step below still
        // needs) releases the fence and takes the capture-first path: the
        // capture's own temporary fence, then the candidate wait, then the
        // terminalization fence and retirement. The guard is dropped before
        // that path runs, so the two never overlap.
        let mut hosted_root_terminalization = None;
        let mut retires_before_capture = false;
        if state.state_store.dedicated_session(&thread_id)?.is_some() {
            let terminalization =
                ryeos_app::hosted_operation::begin_hosted_root_terminalization_async(
                    &state.state_store,
                    &thread_id,
                )
                .await
                .map_err(BuildAndLaunchError::Internal)?;
            let retire_first = state
                .state_store
                .dedicated_session(&thread_id)?
                .is_some_and(|session| {
                    ryeos_app::dedicated_session_service::session_state_retires_before_capture(
                        &session.state,
                    )
                });
            if retire_first {
                if ryeos_app::dedicated_session_service::abort_session_for_root_stop(
                    state, &thread_id,
                )
                .is_err()
                {
                    return Err(BuildAndLaunchError::RuntimeCleanupUnresolved {
                        runtime_status: runtime_result.status,
                        runtime_error: fallback_finalization(
                            &thread_id,
                            &runtime_result,
                            terminal_status,
                        )
                        .params
                        .error,
                    });
                }
                retires_before_capture = true;
                hosted_root_terminalization = Some(terminalization);
            } else {
                drop(terminalization);
            }
        }
        // An externally placed candidate never executes in the controller's
        // local COW view.  If the bounded session did not reach its exact
        // completed fence, that view is still B and is not a partial result.
        // Preserve the runtime's failure testimony and destroy the controller
        // workspace after terminalization; only a completed authenticated
        // import may enter the ordinary retained-generation freeze owner.
        // A HEAD advance refused before any write is a terminal fact: the
        // thread fails `head_advance_not_applied` below, with the retained
        // generation joining that failed terminal.
        let mut head_advance_not_applied = None;
        let result_generation = if owns_workspace && !external_candidate_without_completion {
            let captured = match hosted_root_terminalization.as_ref() {
                Some(terminalization) => {
                    super::prepare_stopped_managed_runtime_terminal_project_result_under_fence(
                        state,
                        provenance,
                        &thread_id,
                        launch_owner,
                        terminalization,
                    )
                }
                None => super::prepare_stopped_managed_runtime_terminal_project_result(
                    state,
                    provenance,
                    &thread_id,
                    launch_owner,
                ),
            };
            match captured {
                Ok(generation) => generation,
                Err(error) => match super::HeadAdvanceNotApplied::find(&error) {
                    Some(not_applied) => {
                        tracing::warn!(
                            thread_id = %thread_id,
                            launch_owner,
                            error = %not_applied,
                            "stopped managed runtime HEAD advance was not applied; failing with the retained generation"
                        );
                        head_advance_not_applied = Some(not_applied.clone());
                        Some(not_applied.retained.clone())
                    }
                    None => {
                        tracing::error!(
                            thread_id = %thread_id,
                            launch_owner,
                            item_ref = %resolved.item_ref,
                            error = %format!("{error:#}"),
                            "failed to prepare stopped managed runtime terminal project result"
                        );
                        return Err(BuildAndLaunchError::Internal(error.context(
                            "prepare stopped managed runtime terminal project result",
                        )));
                    }
                },
            }
        } else {
            None
        };
        let result_project_snapshot_hash = result_generation
            .as_ref()
            .map(|generation| generation.snapshot_hash.as_str());
        // A retained worker-hosted candidate is a pre-terminal disposition
        // saga. Its worker and managed controller have stopped, but the ryeos
        // root remains running until its admitted retained-for-review policy
        // or the owner's publish/discard decision settles durably.
        if let Some(candidate_snapshot_hash) = result_project_snapshot_hash
            && let Some(session) = state.state_store.dedicated_session(&thread_id)?
            && session.state == "freezing"
        {
            let candidate_root_operation =
                ryeos_app::hosted_operation::begin_hosted_root_operation_async(
                    &state.state_store,
                    &thread_id,
                )
                .await
                .map_err(BuildAndLaunchError::Internal)?;
            let terminal_publication = provenance
                .project_authority()
                .terminal_publication()
                .ok_or_else(|| {
                    BuildAndLaunchError::Internal(anyhow::anyhow!(
                        "managed hosted candidate has no terminal publication authority"
                    ))
                })?;
            let workspace_lifeline = provenance.workspace_lifeline();
            if let Err(error) = super::runner::close_terminal_workspace(
                state,
                workspace_lifeline.as_ref(),
                &thread_id,
                terminal_publication,
                Some(candidate_snapshot_hash),
            ) {
                return Err(BuildAndLaunchError::Internal(error.context(
                    "close managed hosted candidate workspace before binding",
                )));
            }
            hosted_candidate_workspace_closed = true;
            ryeos_app::dedicated_session_service::append_candidate_capture_fact_under_lease(
                state,
                &thread_id,
                candidate_snapshot_hash,
                &candidate_root_operation,
            )
            .map_err(BuildAndLaunchError::Internal)?;
            if !state
                .state_store
                .bind_dedicated_session_candidate(&thread_id, candidate_snapshot_hash)
                .map_err(BuildAndLaunchError::Internal)?
            {
                return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "managed hosted candidate lost its exact freezing-state CAS"
                )));
            }
            if session.candidate_disposition
                == ryeos_app::runtime_db::DedicatedCandidateDisposition::RetainedForReview
            {
                state
                    .state_store
                    .settle_dedicated_candidate_retained_for_review(
                        &thread_id,
                        candidate_snapshot_hash,
                    )
                    .map_err(BuildAndLaunchError::Internal)?;
            }
            ryeos_app::dedicated_session_service::notify_projection_change(&thread_id);
            drop(candidate_root_operation);
            let _terminal_session = loop {
                let session = state
                    .state_store
                    .dedicated_session(&thread_id)?
                    .ok_or_else(|| {
                        BuildAndLaunchError::Internal(anyhow::anyhow!(
                            "managed hosted session projection disappeared"
                        ))
                    })?;
                if session.state == "terminal" {
                    break session;
                }
                if !matches!(
                    session.state.as_str(),
                    "frozen"
                        | "verifying"
                        | "qualifying"
                        | "publish_ready"
                        | "publishing"
                        | "discarding"
                ) {
                    return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                        "managed hosted candidate entered invalid disposition state {}",
                        session.state
                    )));
                }
                if !state.state_store.process_attachment_admission_is_open() {
                    let _ = state.state_store.reset_resume_attempts(&thread_id);
                    return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                        "managed hosted candidate disposition interrupted by daemon shutdown; root preserved for recovery"
                    )));
                }
                tokio::select! {
                    result = ryeos_app::dedicated_session_service::wait_for_projection_change(
                        state,
                        &thread_id,
                        session.updated_at_ms,
                        std::time::Duration::from_secs(24 * 60 * 60),
                    ) => {
                        result.map_err(BuildAndLaunchError::Internal)?;
                    }
                    _ = state.state_store.wait_for_process_attachment_admission_close() => {
                        let _ = state.state_store.reset_resume_attempts(&thread_id);
                        return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                            "managed hosted candidate disposition interrupted by daemon shutdown; root preserved for recovery"
                        )));
                    }
                }
            };
            runtime_result = ryeos_runtime::envelope::dedicated_session_terminal_result(
                thread_id.clone(),
                ryeos_app::dedicated_session_service::canonical_terminal_session_projection(
                    state, &thread_id,
                )
                .map_err(BuildAndLaunchError::Internal)?,
            );
        }
        if let Some(session) = state.state_store.dedicated_session(&thread_id)?
            && session.state == "terminal"
            && session.candidate_disposition
                == ryeos_app::runtime_db::DedicatedCandidateDisposition::RetainedForReview
            && session.terminal_reason.as_deref() == Some("completed")
        {
            runtime_result = ryeos_runtime::envelope::dedicated_session_terminal_result(
                thread_id.clone(),
                ryeos_app::dedicated_session_service::canonical_terminal_session_projection(
                    state, &thread_id,
                )
                .map_err(BuildAndLaunchError::Internal)?,
            );
        }
        // When the canonical session projection replaced the runtime's stdout
        // result above, its status is the authority in both directions (a
        // declared worker failure fails the thread; a completed projection
        // completes it). An operator stop still settles as that stop.
        terminal_status = terminal::settled_terminal_status(terminal_status, &runtime_result);
        let observed_runtime_status = runtime_result.status;
        let observed_status_timed_out =
            observed_runtime_status == ryeos_runtime::envelope::RuntimeResultStatus::TimedOut;
        let fallback = match head_advance_not_applied.as_ref() {
            // An operator stop still settles as that stop.
            Some(not_applied)
                if !matches!(
                    terminal_status,
                    ryeos_state::objects::ThreadStatus::Killed
                        | ryeos_state::objects::ThreadStatus::Cancelled
                ) =>
            {
                head_advance_not_applied_finalization(&thread_id, &runtime_result, not_applied)
            }
            _ => {
                // A runtime the process runner ended by its timeout at the
                // thread's own sealed end is a run that reached its deadline,
                // not a runtime that died: record the typed deadline terminal.
                let now_ms = lillux::time::timestamp_millis();
                let end_at_ms = ryeos_app::run_deadline::thread_end_at_ms(
                    state.accounting.as_deref(),
                    state.state_store.get_launch_metadata(&thread_id)?.as_ref(),
                )
                .unwrap_or(None);
                match end_at_ms {
                    Some(end_at_ms)
                        if observed_status_timed_out
                            && terminal_status == ryeos_state::objects::ThreadStatus::TimedOut
                            && ryeos_app::run_deadline::ended_at_end(Some(end_at_ms), now_ms) =>
                    {
                        terminal::deadline_ended_finalization(
                            &thread_id,
                            &runtime_result,
                            end_at_ms,
                            now_ms,
                            runtime_exit,
                            ryeos_app::runtime_project_snapshot_service::snapshot_write_in_flight(
                                &thread_id,
                            ),
                        )
                    }
                    _ => fallback_finalization_with_exit(
                        &thread_id,
                        &runtime_result,
                        terminal_status,
                        runtime_exit,
                    ),
                }
            }
        };
        runtime_result = fallback.runtime_result;
        if !retires_before_capture && state.state_store.dedicated_session(&thread_id)?.is_some() {
            hosted_root_terminalization = Some(
                ryeos_app::hosted_operation::begin_hosted_root_terminalization_async(
                    &state.state_store,
                    &thread_id,
                )
                .await
                .map_err(BuildAndLaunchError::Internal)?,
            );
        }
        if !retires_before_capture
            && let Some(session) = state.state_store.dedicated_session(&thread_id)?
            && session.state != "terminal"
            && ryeos_app::dedicated_session_service::abort_session_for_root_stop(state, &thread_id)
                .is_err()
        {
            return Err(BuildAndLaunchError::RuntimeCleanupUnresolved {
                runtime_status: observed_runtime_status,
                runtime_error: fallback.params.error,
            });
        }
        let finalized = state.threads.finalize_thread_with_managed_envelope_owned(
            &fallback.params,
            fallback.managed_envelope,
            launch_owner,
            result_generation.as_ref(),
        )?;
        if let Some(terminalization) = hosted_root_terminalization.as_mut() {
            terminalization.commit();
        }
        // Live parent-resume kick: a followed child finalized on this fallback
        // (abnormal exit, no self-finalize over the callback) still flips its waiter
        // to `ready`, so wake the parent now instead of waiting for a restart.
        kick_launch_window_for_terminal(state, &finalized.chain_root_id);
        kick_follow_resume_if_ready(state, &finalized.chain_root_id);
        thread_detail = finalized;
    } else {
        let authority = state
            .threads
            .get_thread_terminal_authority(&thread_id)?
            .ok_or_else(|| {
                BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "already-finalized thread {thread_id} has no authoritative terminal snapshot"
                ))
            })?;
        runtime_result = reconcile_terminal_finalization(&authority, &runtime_result)
            .map_err(BuildAndLaunchError::Internal)?;
    }

    // The audit record follows the execution to its settled state: the real
    // status (terminal, or `continued` on a handoff), completion time, and
    // cost land beside the launch-time posture — instead of `created`/
    // `running` sitting on disk forever. Best-effort like every audit write.
    let settled_meta = ThreadMeta {
        status: thread_detail.status.clone(),
        completed_at: (thread_detail.status
            != ryeos_state::objects::ThreadStatus::Continued.as_str())
        .then(lillux::time::iso8601_now),
        cost: runtime_result
            .cost
            .as_ref()
            .and_then(|c| serde_json::to_value(c).ok()),
        outputs: (!runtime_result.outputs.is_null()).then(|| runtime_result.outputs.clone()),
        ..meta
    };
    if !hosted_candidate_workspace_closed
        && let Err(e) = super::thread_meta::write_thread_meta(
            runtime_state_root,
            &thread_id,
            &settled_meta,
            identity,
        )
    {
        tracing::warn!(
            thread_id = %thread_id,
            error = %e,
            "failed to update thread.json audit record to its settled status"
        );
    }

    // Managed native runtimes own the same COW lifecycle as ordinary direct
    // executions. Terminal callbacks seal retained generations before commit;
    // once the exact runtime process has exited and its final workspace-local
    // audit record is written, destroy the backend workspace synchronously.
    // Nothing may write beneath `runtime_state_root` after this point, or it
    // would recreate a closed workspace outside the lifecycle journal.
    let result_project_snapshot_hash = state
        .state_store
        .authoritative_result_project_snapshot(&thread_id)
        .map_err(BuildAndLaunchError::Internal)?;
    if owns_workspace && !hosted_candidate_workspace_closed && external_candidate_without_completion
    {
        super::runner::close_aborted_owned_workspace(
            state,
            provenance.workspace_lifeline().as_ref(),
            &thread_id,
        )
        .map_err(BuildAndLaunchError::Internal)?;
    } else if owns_workspace && !hosted_candidate_workspace_closed {
        let terminal_publication = provenance
            .project_authority()
            .terminal_publication()
            .ok_or_else(|| {
                BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "managed COW runtime has no terminal publication authority"
                ))
            })?;
        let workspace_lifeline = provenance.workspace_lifeline();
        if let Err(error) = super::runner::close_terminal_workspace(
            state,
            workspace_lifeline.as_ref(),
            &thread_id,
            terminal_publication,
            result_project_snapshot_hash.as_deref(),
        ) {
            return Err(BuildAndLaunchError::Internal(
                error.context("close managed runtime workspace"),
            ));
        }
    }

    if !owns_workspace && !provenance.is_borrowed_child() {
        super::runner::close_aborted_owned_workspace(
            state,
            provenance.workspace_lifeline().as_ref(),
            &thread_id,
        )
        .map_err(BuildAndLaunchError::Internal)?;
    }
    lifecycle_owner.disarm();

    // The runtime returns terminal text in `result` (Option<String>) and any
    // non-fatal callback drift in `warnings`. Both must be visible to the
    // HTTP caller — dropping `result` would silently lose the assistant's
    // last message; dropping `warnings` would silently lose contract-drift
    // diagnostics surfaced via `record_callback_warning`.
    let mut launched = NativeLaunchResult {
        thread: serde_json::to_value(&thread_detail)?,
        result_project_snapshot_hash,
        dispatch: None,
        result: json!({
            "success": runtime_result.success,
            "status": runtime_result.status,
            "result": runtime_result.result,
            "outputs": runtime_result.outputs,
            "cost": runtime_result.cost,
            "warnings": runtime_result.warnings,
        }),
    };
    // Only a successful hard terminal is eligible to publish an accepted
    // product answer. Failed/cancelled/killed producers retain their ordinary
    // terminal failure; the awaited-root owner reconstructs that failure and
    // must not turn it into either an effect record or an acceptance error.
    if let Some(effect_authority) = retained_effect_authority
        && thread_detail.status == "completed"
    {
        let terminal_response = json!({
            "thread": &launched.thread,
            "result": &launched.result,
        });
        let recovered = super::runner::recover_terminal_dispatch_effect(
            state,
            &thread_id,
            &resolved.item_ref,
            &effect_authority,
            &terminal_response,
        )?;
        launched.thread = recovered.get("thread").cloned().unwrap_or(Value::Null);
        launched.result = recovered.get("result").cloned().ok_or_else(|| {
            BuildAndLaunchError::Internal(anyhow::anyhow!(
                "managed effect terminal response has no result"
            ))
        })?;
        launched.dispatch = Some(
            serde_json::from_value(recovered.get("dispatch").cloned().ok_or_else(|| {
                BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "managed effect terminal response has no dispatch evidence"
                ))
            })?)
            .map_err(|error| {
                BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "decode managed effect dispatch evidence: {error}"
                ))
            })?,
        );
    }
    Ok(launched)
}

/// Outcome of a successor launch attempt.
///
/// `Launched` ran the successor to terminal. `Skipped` is a **benign no-op** —
/// another launcher owns the claim (`already_claimed`), the row is no longer
/// `created` (`not_created`), or the per-successor attempt budget was exhausted
/// and the row finalized (`budget_exhausted`). Callers log `Skipped` at debug,
/// not error. A real launch defect is still `Err`.
pub enum SuccessorLaunchOutcome {
    Launched(NativeLaunchResult),
    Skipped(&'static str),
}

/// Startup recovery preparation result.
///
/// `Enqueued` means this daemon first persisted the launch claim and then moved
/// that owned claim into a detached runtime task. `Skipped` is a classified
/// benign no-op; no unowned in-memory work is reported as queued.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryLaunchOutcome {
    Enqueued,
    Skipped(&'static str),
}

/// Result of an owner-fenced permanent recovery refusal. The helper acquires
/// the exact launch claim before writing a terminal disposition, so a competing
/// launcher can win only by making this operation a benign `AlreadyClaimed`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryRefusalOutcome {
    Finalized,
    AlreadyTerminal,
    AlreadyClaimed,
    PreservedForShutdown,
}

pub fn settle_recovery_preparation_refusal(
    state: &AppState,
    thread_id: &str,
    outcome_code: &str,
    stage: &str,
    message: &str,
) -> anyhow::Result<RecoveryRefusalOutcome> {
    let claim = match ThreadLaunchClaim::acquire(state, thread_id)? {
        ThreadLaunchClaimOutcome::Claimed(claim) => *claim,
        ThreadLaunchClaimOutcome::AlreadyClaimed => {
            return Ok(RecoveryRefusalOutcome::AlreadyClaimed);
        }
    };
    let launch_owner = claim.canonical_owner()?;
    let params = ThreadFinalizeParams {
        thread_id: thread_id.to_string(),
        status: "failed".to_string(),
        outcome_code: Some(outcome_code.to_string()),
        result: None,
        error: Some(json!({
            "code": outcome_code,
            "stage": stage,
            "message": message,
        })),
        metadata: None,
        artifacts: Vec::new(),
        final_cost: None,
        summary_json: None,
    };
    match state
        .threads
        .finalize_if_nonterminal_owned(&params, &launch_owner)?
    {
        ryeos_app::thread_lifecycle::FinalizeIfNonterminalOutcome::Finalized(thread) => {
            let chain_root_id = thread.chain_root_id.clone();
            kick_launch_window_for_terminal(state, &chain_root_id);
            kick_follow_resume_if_ready(state, &chain_root_id);
            Ok(RecoveryRefusalOutcome::Finalized)
        }
        ryeos_app::thread_lifecycle::FinalizeIfNonterminalOutcome::AlreadyTerminal { .. } => {
            Ok(RecoveryRefusalOutcome::AlreadyTerminal)
        }
        ryeos_app::thread_lifecycle::FinalizeIfNonterminalOutcome::PreservedForShutdown => {
            Ok(RecoveryRefusalOutcome::PreservedForShutdown)
        }
    }
}

/// Which kind of successor launch this is — they share the claim/run machinery
/// but differ on stimulus and capability/budget policy.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SuccessorMode {
    /// Autonomous limit cut-off: fold the chain, inject NO new stimulus, pin
    /// authority to the predecessor's captured caps, and enforce the per-successor
    /// auto-launch attempt budget.
    Machine,
    /// Explicit operator follow-up: inject the operator's input as the opening
    /// stimulus, preserve the execution's sealed admitted capability closure,
    /// and skip the auto-launch budget (an operator action is not autonomous).
    Operator,
    /// Follow-resume: fold the chain with NO new stimulus and pin authority like
    /// Machine, but resume from the successor's OWN checkpoint dir — the follow-
    /// resume launcher has already copied the predecessor's checkpoint in and
    /// spliced the child's result — so no predecessor re-copy, and skip the
    /// autonomous auto-launch budget (this relaunch is child-terminal-driven).
    Follow,
}

/// Launch a continuation successor: an existing `created` thread row carrying a
/// captured `ResumeContext` and an `upstream_thread_id`.
///
/// Claims the launch lease (so only one launcher acts, and a dead launcher's
/// claim is reclaimable), reconstructs the execution from the captured identity
/// — re-resolved as the successor's OWN kind, never assumed directive — and runs
/// it through `run_claimed_thread_row` with `previous_thread_id` set so the
/// runtime folds the chain. A MACHINE continuation injects no new stimulus.
///
/// Fire-and-forget from the daemon: the machine path `tokio::spawn`s this after
/// the source is settled `continued`, and reconcile calls it for crash recovery.
/// Takes `state` by value so the spawned task can own it. Blocks until the
/// successor reaches terminal (inside its detached task).
pub fn launch_successor<'a>(
    state: AppState,
    successor_id: &'a str,
) -> impl std::future::Future<Output = Result<SuccessorLaunchOutcome, BuildAndLaunchError>> + 'a {
    launch_successor_inner(state, successor_id, SuccessorMode::Machine, None, None)
}

/// Launch a pre-created OPERATOR follow-up successor (an existing `created` row
/// with a seeded `ResumeContext`). Claim-guarded like [`launch_successor`] but
/// injects the operator's input as the opening stimulus and does not pin caps or
/// consume the auto-launch budget. Used by the `threads/input` path after a
/// synchronous create-or-get, and to "ensure launch" a stranded `created`
/// operator successor on a duplicate submit.
pub fn launch_operator_successor<'a>(
    state: AppState,
    successor_id: &'a str,
) -> impl std::future::Future<Output = Result<SuccessorLaunchOutcome, BuildAndLaunchError>> + 'a {
    launch_successor_inner(state, successor_id, SuccessorMode::Operator, None, None)
}

/// Consumable authoritative pass for one exact successor ID. Fresh creation and
/// existing-row retries share the carrier, but differ explicitly in whether the
/// audit was committed at birth. It contains secret values and must never be
/// persisted or cloned.
struct PreparedSuccessorLaunch {
    thread_id: String,
    mode: SuccessorMode,
    source_thread_id: Option<String>,
    /// Fresh successors reserve their launch owner before the state-store
    /// birth makes the `created` row observable. The owned claim then crosses
    /// the daemon task queue inside this carrier, so live reconciliation can
    /// never mistake queue latency for an abandoned launch. Existing-row retry
    /// preparations leave this empty and claim the already-published row at
    /// launch time.
    launch_claim: Option<ThreadLaunchClaim>,
    resume_context: ryeos_app::launch_metadata::ResumeContext,
    execution: crate::execution::runner::ExecutionParams,
    launch_metadata: ryeos_app::launch_metadata::RuntimeLaunchMetadata,
    authority: PreparedManagedLaunchAuthority,
    launch_audit: LaunchAuditDisposition,
}

pub struct PreparedOperatorSuccessorLaunch {
    prepared: PreparedSuccessorLaunch,
    /// Set only by the first preparation of an operator rebind successor.
    /// A re-driven successor is prepared from its own capsule and carries
    /// nothing here, whatever its birth was.
    rebound: Option<super::launch_rebind::ReboundLaunch>,
}

impl PreparedOperatorSuccessorLaunch {
    /// The operator transition this successor must be born through: a plain
    /// follow-up, or a rebind naming exactly the ref bindings it replaced.
    pub fn continuation_transition(
        &self,
    ) -> ryeos_app::launch_metadata::ContinuationAuthorityTransitionKind {
        match &self.rebound {
            Some(rebound) => {
                ryeos_app::launch_metadata::ContinuationAuthorityTransitionKind::OperatorRebind {
                    names: rebound
                        .changes
                        .iter()
                        .map(|change| change.name.clone())
                        .collect(),
                }
            }
            None => {
                ryeos_app::launch_metadata::ContinuationAuthorityTransitionKind::OperatorFollowUp
            }
        }
    }

    /// What this successor rebound, when it is a rebind: the replaced and
    /// replacing item at each name, and the runtime facts before and after.
    pub fn rebound(&self) -> Option<&super::launch_rebind::ReboundLaunch> {
        self.rebound.as_ref()
    }

    pub fn initial_audit_events(
        &self,
    ) -> Result<Vec<ryeos_app::state_store::NewEventRecord>, BuildAndLaunchError> {
        launch_audit_records(
            &self.prepared.execution.resolved,
            self.prepared.authority.effective_program.resolution(),
            &self.prepared.authority.prepared_launch,
            &self.prepared.authority.augmentation_audits,
            &self.prepared.authority.node_requirements_met_by,
        )
    }

    pub fn launch_metadata(&self) -> &ryeos_app::launch_metadata::RuntimeLaunchMetadata {
        &self.prepared.launch_metadata
    }

    /// Mark that the authoritative audit committed with a newly-created
    /// successor. Existing-row retry preparations deliberately retain
    /// `AppendForAttempt` so their recomputed audit is appended before handoff.
    pub fn with_persisted_birth_audit(mut self) -> Self {
        self.prepared.launch_audit = LaunchAuditDisposition::CommittedAtBirth;
        drop(self.prepared.authority.pending_project_snapshot.take());
        drop(self.prepared.authority.pending_executor_blob.take());
        drop(self.prepared.authority.pending_external_realization.take());
        drop(self.prepared.authority.pending_session_publications.take());
        self
    }
}

pub struct PreparedMachineSuccessorLaunch {
    prepared: PreparedSuccessorLaunch,
}

impl PreparedMachineSuccessorLaunch {
    pub fn with_persisted_birth_audit(mut self) -> Self {
        self.prepared.launch_audit = LaunchAuditDisposition::CommittedAtBirth;
        drop(self.prepared.authority.pending_project_snapshot.take());
        drop(self.prepared.authority.pending_executor_blob.take());
        drop(self.prepared.authority.pending_external_realization.take());
        drop(self.prepared.authority.pending_session_publications.take());
        self
    }
}

/// Consumable authoritative launch pass for a fresh lineage-linked child.
///
/// The value deliberately owns the borrowed-child provenance, resolved launch
/// authority, and secret values. It can cross only the in-process spawn-task
/// boundary; only its explicit `launch_metadata` projection is persisted.
pub struct PreparedFollowChildLaunch {
    thread_id: String,
    resume_context: ryeos_app::launch_metadata::ResumeContext,
    parent_context: crate::dispatch::ParentExecutionContext,
    execution: crate::execution::runner::ExecutionParams,
    launch_metadata: ryeos_app::launch_metadata::RuntimeLaunchMetadata,
    fresh_launch_authority_digest: Option<String>,
    authority: PreparedManagedLaunchAuthority,
    launch_audit: LaunchAuditDisposition,
}

impl PreparedFollowChildLaunch {
    pub fn resolved_request(&self) -> &ResolvedExecutionRequest {
        &self.execution.resolved
    }

    pub fn initial_audit_events(
        &self,
    ) -> Result<Vec<ryeos_app::state_store::NewEventRecord>, BuildAndLaunchError> {
        launch_audit_records(
            &self.execution.resolved,
            self.authority.effective_program.resolution(),
            &self.authority.prepared_launch,
            &self.authority.augmentation_audits,
            &self.authority.node_requirements_met_by,
        )
    }

    pub fn launch_metadata(&self) -> &ryeos_app::launch_metadata::RuntimeLaunchMetadata {
        &self.launch_metadata
    }

    pub fn verify_fresh_launch_authority_unchanged(&self) -> anyhow::Result<()> {
        let Some(expected) = self.fresh_launch_authority_digest.as_deref() else {
            return Ok(());
        };
        let observed = self
            .launch_metadata
            .admitted_launch_authority()?
            .ok_or_else(|| anyhow::anyhow!("fresh follow child lost its launch authority"))?
            .digest()?;
        if observed != expected {
            anyhow::bail!("fresh follow-child launch authority changed before durable birth");
        }
        Ok(())
    }

    /// Mark that `initial_audit_events` committed atomically with this fresh
    /// root. Re-driven pre-existing rows retain `AppendForAttempt` so the
    /// recomputed audit is appended before their spawn handoff.
    pub fn with_persisted_birth_audit(mut self) -> Self {
        self.launch_audit = LaunchAuditDisposition::CommittedAtBirth;
        drop(self.authority.pending_project_snapshot.take());
        drop(self.authority.pending_executor_blob.take());
        drop(self.authority.pending_external_realization.take());
        drop(self.authority.pending_session_publications.take());
        self
    }
}

/// Perform the complete generic authority pass for a fresh follow/detached
/// child before its row becomes observable.
pub async fn prepare_follow_child_launch(
    state: &AppState,
    thread_id: &str,
    launch_metadata: &ryeos_app::launch_metadata::RuntimeLaunchMetadata,
    admitted_request: ResolvedExecutionRequest,
    provenance: ryeos_app::execution_provenance::ExecutionProvenance,
    parent_context: crate::dispatch::ParentExecutionContext,
    handler_context: Option<ryeos_app::handler_context::HandlerContext>,
) -> Result<PreparedFollowChildLaunch, BuildAndLaunchError> {
    Box::pin(prepare_follow_child_launch_inner(
        state,
        thread_id,
        launch_metadata,
        Some(admitted_request),
        handler_context,
        provenance,
        parent_context,
        true,
    ))
    .await
}

/// Recompute one launch attempt for an already-persisted child. The birth
/// identity is immutable: preparation starts from and returns the exact stored
/// metadata, and snapshot publication is disabled because the existing row is
/// already the authoritative GC root.
pub async fn prepare_existing_follow_child_launch(
    state: &AppState,
    thread_id: &str,
    launch_metadata: &ryeos_app::launch_metadata::RuntimeLaunchMetadata,
    provenance: ryeos_app::execution_provenance::ExecutionProvenance,
    parent_context: crate::dispatch::ParentExecutionContext,
) -> Result<PreparedFollowChildLaunch, BuildAndLaunchError> {
    let persisted_parent = launch_metadata
        .follow_parent_context
        .as_ref()
        .ok_or_else(|| {
            anyhow::anyhow!("follow child {thread_id} has no persisted parent execution context")
        })?;
    if persisted_parent.parent_thread_id != parent_context.parent_thread_id
        || persisted_parent.hard_limits != parent_context.hard_limits
        || persisted_parent.depth != parent_context.depth
    {
        return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
            "follow child {thread_id} re-drive parent context differs from its persisted birth identity"
        )));
    }
    Box::pin(prepare_follow_child_launch_inner(
        state,
        thread_id,
        launch_metadata,
        None,
        None,
        provenance,
        parent_context,
        false,
    ))
    .await
}

async fn prepare_follow_child_launch_inner(
    state: &AppState,
    thread_id: &str,
    launch_metadata: &ryeos_app::launch_metadata::RuntimeLaunchMetadata,
    fresh_admitted_request: Option<ResolvedExecutionRequest>,
    fresh_handler_context: Option<ryeos_app::handler_context::HandlerContext>,
    provenance: ryeos_app::execution_provenance::ExecutionProvenance,
    parent_context: crate::dispatch::ParentExecutionContext,
    capture_project_snapshot: bool,
) -> Result<PreparedFollowChildLaunch, BuildAndLaunchError> {
    let resume = launch_metadata
        .resume_context
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("follow-child launch metadata has no ResumeContext"))?;
    // Resolve directly through the borrowed provenance. Going through resume
    // reconstruction first could consult the daemon's current engine or create
    // a second snapshot checkout, neither of which is the admitted child source.
    let engine = provenance.request_engine();
    let (admitted_request, admitted_runtime_ref, handler_context) = match fresh_admitted_request {
        Some(request) => {
            let request_authority = request
                .root_admission
                .as_ref()
                .ok_or_else(|| {
                    anyhow::anyhow!("fresh follow child has no root admission authority")
                })?
                .project_authority();
            if request_authority != &resume.project_authority
                || request_authority != provenance.project_authority()
            {
                return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "fresh follow-child admission, resume, and reconstructed project identities disagree"
                )));
            }
            let runtime_ref = resume.runtime_ref.clone().ok_or_else(|| {
                anyhow::anyhow!("fresh follow-child resume has no admitted runtime ref")
            })?;
            (request, runtime_ref, fresh_handler_context)
        }
        None => {
            let sealed_request = launch_metadata
                .sealed_root_request
                .as_ref()
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "existing follow-child launch metadata has no finalized sealed root request"
                    )
                })?;
            sealed_request.validate_current_operator_authority(state)?;
            if sealed_request.project_context() != &resume.project_context
                || sealed_request.project_authority() != &resume.project_authority
                || sealed_request.project_authority() != provenance.project_authority()
            {
                return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "follow-child sealed, resume, and reconstructed project identities disagree"
                )));
            }
            let request = sealed_request
                .restore_for_reconstructed_provenance(
                    engine,
                    &ryeos_app::launch_metadata::daemon_thread_state_dir(
                        &state.config.app_root,
                        thread_id,
                    )
                    .join("launch-capsule"),
                    &provenance,
                )
                .context("restore follow-child sealed root request")?;
            (
                request,
                sealed_request.runtime_ref().to_string(),
                sealed_request.handler_context().cloned(),
            )
        }
    };
    let mut operational_resume = resume.clone();
    operational_resume.project_context = admitted_request.plan_context.project_context.clone();
    if admitted_request.kind != operational_resume.kind
        || admitted_request.item_ref != operational_resume.item_ref
        || admitted_request.launch_mode != operational_resume.launch_mode
        || admitted_request.parameters != operational_resume.parameters
        || admitted_request.ref_bindings != operational_resume.ref_bindings
        || admitted_request.current_site_id != operational_resume.current_site_id
        || admitted_request.origin_site_id != operational_resume.origin_site_id
        || admitted_request.requested_by.as_deref()
            != Some(operational_resume.principal_identifier())
        || admitted_request.plan_context.requested_by != operational_resume.requested_by
        || admitted_request.plan_context.project_context != operational_resume.project_context
        || admitted_request.plan_context.execution_hints != operational_resume.execution_hints
        || admitted_request.plan_context.scheduled_fire != operational_resume.scheduled_fire
        || operational_resume.executor_ref.as_deref()
            != Some(admitted_request.executor_ref.as_str())
        || operational_resume.runtime_ref.as_deref() != Some(admitted_runtime_ref.as_str())
    {
        return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
            "follow-child launch envelope does not match its sealed root request for {}",
            resume.item_ref
        )));
    }
    let acting_principal = operational_resume.principal_identifier().to_string();
    let execution = crate::execution::runner::ExecutionParams {
        resolved: admitted_request,
        acting_principal,
        handler_context,
        parameters: resume.parameters.clone(),
        pre_minted_thread_id: None,
        initial_facets: Default::default(),
        effective_caps: operational_resume.effective_caps.clone(),
        provenance,
        lifecycle_authority: operational_resume.lifecycle_authority,
        runtime_ref: operational_resume.runtime_ref.clone(),
        parent_thread_id: None,
        parent_hook_owned: false,
        effect_authority: None,
        finalized_direct: None,
        host_access: None,
        // A follow-child root is not a callback-dispatched tool, so no caller bounds it.
        deadline_end_at_ms: None,
        // Never wider than the parent context it was spawned under, nor than
        // the ceiling sealed into its own launch identity.
        thread_ceiling: operational_resume
            .thread_ceiling
            .meet(parent_context.thread_ceiling),
        // The origin the child was seeded with at spawn.
        evaluator_origin_chain: operational_resume.evaluator_origin_chain.clone(),
    };

    let project_path = execution.provenance.effective_path().to_path_buf();
    let mut authority = Box::pin(prepare_managed_launch_authority(
        &BuildAndLaunchParams {
            state,
            lifecycle_authority: resume.lifecycle_authority,
            launch_timings: None,
            runtime_ref: resume.runtime_ref.as_deref(),
            acting_principal: &execution.acting_principal,
            handler_context: execution.handler_context.as_ref(),
            resolved: &execution.resolved,
            project_path: &project_path,
            provenance: &execution.provenance,
            parameters: &execution.parameters,
            metadata_required_secrets: &execution.resolved.resolved_item.metadata.required_secrets,
            pre_minted_thread_id: None,
            initial_facets: Default::default(),
            previous_thread_id: None,
            parent_execution_context: Some(&parent_context),
            effect_authority: launch_metadata.effect_authority.as_ref(),
            suppress_stimulus: false,
            capability_policy: CapabilityPolicy::FollowChildHybrid {
                parent_effective_caps: resume.parent_delegation_caps.as_deref().ok_or_else(
                    || {
                        anyhow::anyhow!(
                            "follow-child launch metadata has no parent delegation authority"
                        )
                    },
                )?,
            },
            checkpoint_resume_mode: CheckpointResumeMode::None,
            pre_pinned_checkpoint_authority: None,
            rearm_native_resume_budget_after_attach: false,
            launch_handoff: None,
        },
        thread_id,
        Some(launch_metadata),
        None,
    ))
    .await?;
    let (launch_metadata, prepared_resume, fresh_launch_authority_digest) =
        if capture_project_snapshot {
            let mut prepared = authority.launch_metadata.as_ref().cloned().ok_or_else(|| {
                anyhow::anyhow!("follow-child authority produced no launch metadata")
            })?;
            let prepared_resume = prepared.resume_context.as_mut().ok_or_else(|| {
                anyhow::anyhow!("follow-child launch metadata lost its ResumeContext")
            })?;
            // The separately materialized launch workspace is operational only.
            // Persist the admission workspace named by the original sealed pair;
            // recovery reconstructs and transiently rebinds it from provenance.
            prepared_resume.project_context = resume.project_context.clone();
            let prepared_resume = prepared_resume.clone();
            let admitted_project_authority = execution
                .resolved
                .root_admission
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("fresh follow child lost its root admission"))?
                .project_authority();
            if admitted_project_authority != &prepared_resume.project_authority {
                return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "fresh follow-child prepared resume authority differs from its admitted request"
                )));
            }
            // The inherited request is only the child's initial identity. A fresh
            // child may add launch-augmentation outputs (for example
            // `rendered_contexts`) during its authoritative pass; seal that
            // augmented resolution so a retry/relaunch receives the same runtime
            // envelope instead of reusing the parent's pre-augmentation view.
            let augmented_sealed_request =
                ryeos_app::thread_lifecycle::SealedRootExecutionRequest::capture_finalized_with_ref_bindings(
                    &execution.resolved,
                    authority.selected_runtime.canonical_ref.to_string(),
                    &authority.effective_program,
                    sealed_ref_binding_records(&authority.prepared_launch)?,
                    execution.handler_context.as_ref(),
                )?;
            prepared.set_sealed_root_request(augmented_sealed_request);
            let selected_resources = state
                .execution_resources
                .select(authority.prepared_launch.target_requirement.as_ref())
                .map_err(BuildAndLaunchError::Internal)?;
            let realization_contract_ref = authority.selected_runtime.canonical_ref.to_string();
            let realization_contract_digest = authority.selected_runtime.raw_content_digest.clone();
            let realization_admission = super::execution_realization::admit_or_verify(
                state,
                &prepared,
                authority.effective_program.resolution(),
                authority
                    .effective_program
                    .effective_definition_digest()
                    .as_str(),
                &realization_contract_ref,
                &realization_contract_digest,
                selected_resources.selections(),
                authority.pending_external_realization.as_mut(),
            )
            .map_err(BuildAndLaunchError::Internal)?;
            if authority.pending_external_realization.is_none() {
                authority.pending_external_realization = realization_admission.publication;
            }
            prepared = prepared.with_execution_realization_hash(realization_admission.hash);
            authority.selected_resources = Some(selected_resources);
            let prepared_launch_authority_digest = prepared
                .admitted_launch_authority()?
                .ok_or_else(|| anyhow::anyhow!("fresh follow child lost its launch authority"))?
                .digest()?;
            if prepared_launch_authority_digest != realization_admission.launch_authority_digest {
                return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "fresh follow-child metadata changed after execution-realization admission"
                )));
            }
            (
                prepared,
                prepared_resume,
                Some(realization_admission.launch_authority_digest),
            )
        } else {
            // An existing child already has an immutable durable birth record.
            // Re-drive may re-materialize its workspace, but it must not rewrite
            // either persisted copy of that identity.
            (launch_metadata.clone(), resume.clone(), None)
        };

    if authority.selected_resources.is_none() {
        let selected_resources = state
            .execution_resources
            .select(authority.prepared_launch.target_requirement.as_ref())
            .map_err(BuildAndLaunchError::Internal)?;
        let verified = super::execution_realization::admit_or_verify(
            state,
            &launch_metadata,
            authority.effective_program.resolution(),
            authority
                .effective_program
                .effective_definition_digest()
                .as_str(),
            &authority.selected_runtime.canonical_ref.to_string(),
            &authority.selected_runtime.raw_content_digest,
            selected_resources.selections(),
            None,
        )
        .map_err(BuildAndLaunchError::Internal)?;
        if launch_metadata.execution_realization_hash.as_deref() != Some(verified.hash.as_str()) {
            return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                "follow-child resource selection differs from retained execution realization"
            )));
        }
        authority.selected_resources = Some(selected_resources);
    }

    Ok(PreparedFollowChildLaunch {
        thread_id: thread_id.to_string(),
        resume_context: prepared_resume,
        parent_context,
        execution,
        launch_metadata,
        fresh_launch_authority_digest,
        authority,
        launch_audit: LaunchAuditDisposition::AppendForAttempt,
    })
}

impl PreparedMachineSuccessorLaunch {
    pub fn initial_audit_events(
        &self,
    ) -> Result<Vec<ryeos_app::state_store::NewEventRecord>, BuildAndLaunchError> {
        launch_audit_records(
            &self.prepared.execution.resolved,
            self.prepared.authority.effective_program.resolution(),
            &self.prepared.authority.prepared_launch,
            &self.prepared.authority.augmentation_audits,
            &self.prepared.authority.node_requirements_met_by,
        )
    }

    pub fn launch_metadata(&self) -> &ryeos_app::launch_metadata::RuntimeLaunchMetadata {
        &self.prepared.launch_metadata
    }
}

async fn prepare_successor_launch(
    state: &AppState,
    successor_thread_id: &str,
    resume: &ryeos_app::launch_metadata::ResumeContext,
    mode: SuccessorMode,
    previous_thread_id: Option<&str>,
    metadata_template: Option<&ryeos_app::launch_metadata::RuntimeLaunchMetadata>,
    transferred_continuation_capsule: Option<&ryeos_state::objects::AdmittedLaunchCapsule>,
    snapshot_proof: super::runner::ResumeSnapshotProof<'_>,
) -> Result<PreparedSuccessorLaunch, BuildAndLaunchError> {
    Box::pin(prepare_successor_launch_in_mode(
        state,
        successor_thread_id,
        resume,
        mode,
        previous_thread_id,
        metadata_template,
        transferred_continuation_capsule,
        None,
        snapshot_proof,
    ))
    .await
}

/// A successor whose live project root is no longer admitted to the key that
/// launched it is a typed launch-policy refusal (403) carrying
/// `resume_project_not_admitted`; every other preparation failure stays
/// internal.
fn successor_preparation_error(error: anyhow::Error) -> BuildAndLaunchError {
    match error.downcast_ref::<crate::execution::runner::ResumeProjectNotAdmitted>() {
        Some(refusal) => {
            BuildAndLaunchError::LaunchPreparation(Box::new(DispatchError::LaunchPolicyForbidden {
                code: crate::execution::runner::RESUME_PROJECT_NOT_ADMITTED.to_owned(),
                message: refusal.to_string(),
                binding: None,
            }))
        }
        None => BuildAndLaunchError::Internal(error),
    }
}

/// Successor preparation with the managed pass's explicit re-prepare mode.
/// `rebind_names` is set only for the first preparation of an operator
/// rebind successor.
#[allow(clippy::too_many_arguments)]
async fn prepare_successor_launch_in_mode(
    state: &AppState,
    successor_thread_id: &str,
    resume: &ryeos_app::launch_metadata::ResumeContext,
    mode: SuccessorMode,
    previous_thread_id: Option<&str>,
    metadata_template: Option<&ryeos_app::launch_metadata::RuntimeLaunchMetadata>,
    transferred_continuation_capsule: Option<&ryeos_state::objects::AdmittedLaunchCapsule>,
    rebind_names: Option<&BTreeSet<String>>,
    snapshot_proof: super::runner::ResumeSnapshotProof<'_>,
) -> Result<PreparedSuccessorLaunch, BuildAndLaunchError> {
    let sealed_request = metadata_template
        .and_then(|metadata| metadata.sealed_root_request.as_ref())
        .ok_or_else(|| {
            BuildAndLaunchError::Internal(anyhow::anyhow!(
                "continuation successor {successor_thread_id} has no exact admitted launch capsule"
            ))
        })?;
    let execution = crate::execution::runner::execution_params_from_sealed_successor_request(
        state,
        successor_thread_id,
        snapshot_proof,
        resume,
        sealed_request,
    )
    .map_err(successor_preparation_error)?;
    let project_path = execution.provenance.effective_path().to_path_buf();
    let (suppress_stimulus, capability_policy, checkpoint_resume_mode) = match mode {
        SuccessorMode::Machine => (
            true,
            CapabilityPolicy::ExactPinned(resume.effective_caps.as_slice()),
            machine_continuation_checkpoint_resume_mode(
                metadata_template.ok_or_else(|| {
                    BuildAndLaunchError::Internal(anyhow::anyhow!(
                        "machine continuation {successor_thread_id} has no launch metadata"
                    ))
                })?,
                successor_thread_id,
            )?,
        ),
        SuccessorMode::Operator => {
            // The follow-up runs with the predecessor's sealed caps exactly,
            // and only a sender that covers them may drive it.
            require_sender_covers_sealed_caps(
                &resume.requested_by,
                &resume.effective_caps,
                &resume.item_ref,
            )?;
            (
                false,
                CapabilityPolicy::ExactPinned(resume.effective_caps.as_slice()),
                CheckpointResumeMode::None,
            )
        }
        SuccessorMode::Follow => {
            return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                "follow successor authority cannot be prepared by this path"
            )));
        }
    };
    let mut authority = prepare_managed_launch_authority_in_mode(
        &BuildAndLaunchParams {
            state,
            lifecycle_authority: resume.lifecycle_authority,
            launch_timings: None,
            runtime_ref: resume.runtime_ref.as_deref(),
            acting_principal: &execution.acting_principal,
            handler_context: execution.handler_context.as_ref(),
            resolved: &execution.resolved,
            project_path: &project_path,
            provenance: &execution.provenance,
            parameters: &execution.parameters,
            metadata_required_secrets: &execution.resolved.resolved_item.metadata.required_secrets,
            pre_minted_thread_id: None,
            initial_facets: Default::default(),
            previous_thread_id,
            parent_execution_context: None,
            effect_authority: metadata_template
                .and_then(|metadata| metadata.effect_authority.as_ref()),
            suppress_stimulus,
            capability_policy,
            checkpoint_resume_mode,
            pre_pinned_checkpoint_authority: None,
            rearm_native_resume_budget_after_attach: false,
            launch_handoff: None,
        },
        successor_thread_id,
        metadata_template,
        transferred_continuation_capsule,
        rebind_names,
    )
    .await?;
    let mut launch_metadata = authority
        .launch_metadata
        .as_ref()
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("successor authority produced no launch metadata"))?;
    if rebind_names.is_some() && previous_thread_id.is_none() {
        return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
            "an operator rebind successor is prepared against its continuation source"
        )));
    }
    if let Some(source_thread_id) = previous_thread_id {
        let source_metadata = state
            .state_store
            .get_launch_metadata(source_thread_id)?
            .ok_or_else(|| {
                anyhow::anyhow!("continuation source {source_thread_id} has no launch metadata")
            })?;
        // A rebound successor's realization commits its own closure digest
        // as well as its launch authority; every other continuation moves
        // the launch authority alone.
        let realization = match rebind_names {
            Some(names) => {
                // The realization is copied from the capsule the state store
                // rooted for the source, not from its operational metadata.
                let source_capsule = state
                    .state_store
                    .admitted_launch_capsule(source_thread_id)?
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "continuation source {source_thread_id} has no admitted launch capsule"
                        )
                    })?;
                super::execution_realization::transition_rebound_continuation_authority(
                    state,
                    &source_capsule,
                    &launch_metadata,
                    names,
                )?
            }
            None => super::execution_realization::transition_continuation_project_authority(
                state,
                &source_metadata,
                &launch_metadata,
            )?,
        };
        if authority.pending_external_realization.is_some() && realization.publication.is_some() {
            return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                "continuation preparation produced two independent execution-realization publications"
            )));
        }
        if authority.pending_external_realization.is_none() {
            authority.pending_external_realization = realization.publication;
        }
        launch_metadata = launch_metadata.with_execution_realization_hash(realization.hash);
        authority.launch_metadata = Some(launch_metadata.clone());
    }
    // The managed authority pass leaves resource selection to its caller. A
    // successor prepared here is launched directly from this carrier, so the
    // selection must be bound now: spawn refuses any managed launch whose
    // authority carries no selected resources. The selection is verified
    // against the realization the successor already carries (transferred from
    // its continuation source or persisted with the existing row) exactly as a
    // re-driven follow child is, so a node whose resources no longer match the
    // admitted realization refuses rather than launching on a different
    // substrate. A remote-adopted successor is the one exception: its template
    // carries the foreign node's realization hash, which the adoption caller
    // clears before minting and binding the local selection itself.
    if transferred_continuation_capsule.is_none() {
        let selected_resources = state
            .execution_resources
            .select(authority.prepared_launch.target_requirement.as_ref())
            .map_err(BuildAndLaunchError::Internal)?;
        let verified = super::execution_realization::admit_or_verify(
            state,
            &launch_metadata,
            authority.effective_program.resolution(),
            authority
                .effective_program
                .effective_definition_digest()
                .as_str(),
            &authority.selected_runtime.canonical_ref.to_string(),
            &authority.selected_runtime.raw_content_digest,
            selected_resources.selections(),
            None,
        )
        .map_err(BuildAndLaunchError::Internal)?;
        if launch_metadata.execution_realization_hash.as_deref() != Some(verified.hash.as_str()) {
            return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                "continuation successor resource selection differs from retained execution realization"
            )));
        }
        authority.selected_resources = Some(selected_resources);
    }
    let prepared_resume = launch_metadata
        .resume_context
        .as_ref()
        .cloned()
        .ok_or_else(|| anyhow::anyhow!("successor authority produced no ResumeContext"))?;
    Ok(PreparedSuccessorLaunch {
        thread_id: successor_thread_id.to_string(),
        mode,
        source_thread_id: previous_thread_id.map(str::to_owned),
        launch_claim: None,
        resume_context: prepared_resume,
        execution,
        launch_metadata,
        authority,
        launch_audit: LaunchAuditDisposition::AppendForAttempt,
    })
}

pub async fn prepare_operator_successor_launch(
    state: &AppState,
    successor_thread_id: &str,
    resume: &ryeos_app::launch_metadata::ResumeContext,
    source_thread_id: &str,
    handler_context: &ryeos_app::handler_context::HandlerContext,
) -> Result<PreparedOperatorSuccessorLaunch, BuildAndLaunchError> {
    let source_metadata = state
        .state_store
        .get_launch_metadata(source_thread_id)?
        .ok_or_else(|| anyhow::anyhow!("source {source_thread_id} has no launch metadata"))?;
    let sealed = source_metadata
        .sealed_root_request
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("source {source_thread_id} has no admitted launch capsule"))?
        .for_operator_continuation_invocation(resume, handler_context)?;
    let successor_metadata = source_metadata
        .continuation_successor_seed(resume.clone())
        .with_continuation_source(source_thread_id)
        .with_sealed_root_request(sealed)
        .with_covering_authority(covering_authority_for(
            &handler_context.fingerprint,
            Some(handler_context),
        ));
    let mut prepared = prepare_successor_launch(
        state,
        successor_thread_id,
        resume,
        SuccessorMode::Operator,
        Some(source_thread_id),
        Some(&successor_metadata),
        None,
        super::runner::ResumeSnapshotProof::Recorded(source_thread_id),
    )
    .await?;
    prepared.launch_claim = Some(
        ThreadLaunchClaim::acquire_fresh(state, successor_thread_id)
            .map_err(BuildAndLaunchError::Internal)?,
    );
    Ok(PreparedOperatorSuccessorLaunch {
        prepared,
        rebound: None,
    })
}

/// The ref bindings an operator continuation of `source_thread_id` would
/// actually change.
///
/// `requested` is what the operator asked to bind. An entry that names the
/// item the source launch already runs with is not a change, whether the
/// source bound it explicitly or took it from its primary, and is left out.
/// A name the source launch does not bind is kept, so the rebind preparation
/// refuses it against the admitted runtime contract. An empty result means
/// the ordinary operator continuation applies unchanged.
pub fn operator_rebind_changes(
    state: &AppState,
    source_thread_id: &str,
    requested: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>, BuildAndLaunchError> {
    if requested.is_empty() {
        return Ok(BTreeMap::new());
    }
    super::launch_preparation::validate_ref_bindings(requested)
        .map_err(BuildAndLaunchError::from)?;
    let sealed = match state
        .state_store
        .admitted_launch_capsule(source_thread_id)?
    {
        Some(capsule) => admitted_prepared_runtime_launch(&capsule)?.binding_records,
        None => BTreeMap::new(),
    };
    let mut changes = BTreeMap::new();
    for (name, value) in requested {
        let canonical = ryeos_engine::canonical_ref::CanonicalRef::parse(value)
            .map_err(|error| {
                BuildAndLaunchError::from(DispatchError::InvalidRef(
                    value.clone(),
                    error.to_string(),
                ))
            })?
            .to_string();
        if sealed
            .get(name)
            .is_some_and(|record| record.canonical_ref == canonical)
        {
            continue;
        }
        changes.insert(name.clone(), canonical);
    }
    Ok(changes)
}

/// Prepare an operator successor that binds a different item at each ref
/// binding in `names`; `resume` states the new bindings.
///
/// The successor keeps the admitted program, runtime, protocol, executor,
/// capabilities, accounting scope and project lineage of its source. Launch
/// preparation runs again for what the bindings determine, under current
/// signed configuration, and the result is sealed with the new binding
/// records. The rebind is refused, before any successor exists, when:
/// - the runtime contract sealed in the source capsule does not let an
///   operator rebind a name;
/// - the source is a qualification launch or carries product selections;
/// - the principal may not execute a bound item, or it does not resolve or is
///   not trusted, or the launch preparer refuses it;
/// - a secret the re-prepared launch requires is missing;
/// - the source's operational launch metadata no longer matches its rooted
///   capsule, or the runtime it was admitted with is no longer installed;
/// - re-preparation changes a part of the launch a continuation must keep,
///   changes the external effect class or raises the unknown-outcome retry
///   ceiling, or states a runtime fact below the minimum the runtime
///   contract signs for a rebind.
pub async fn prepare_operator_rebind_successor_launch(
    state: &AppState,
    successor_thread_id: &str,
    resume: &ryeos_app::launch_metadata::ResumeContext,
    source_thread_id: &str,
    handler_context: &ryeos_app::handler_context::HandlerContext,
    names: &BTreeSet<String>,
) -> Result<PreparedOperatorSuccessorLaunch, BuildAndLaunchError> {
    let rebind_refused = |code: &'static str| {
        move |error: anyhow::Error| {
            BuildAndLaunchError::from(super::launch_rebind::rebind_refused_by(
                code,
                &format!("{error:#}"),
                names,
            ))
        }
    };
    let source_metadata = state
        .state_store
        .get_launch_metadata(source_thread_id)?
        .ok_or_else(|| anyhow::anyhow!("source {source_thread_id} has no launch metadata"))?;
    let source_capsule = state
        .state_store
        .admitted_launch_capsule(source_thread_id)?
        .ok_or_else(|| anyhow::anyhow!("source {source_thread_id} has no admitted launch capsule"))
        .map_err(rebind_refused(super::launch_rebind::REBIND_NOT_PERMITTED))?;
    ryeos_app::state_store::require_rebindable(&source_capsule, names)
        .map_err(rebind_refused(super::launch_rebind::REBIND_NOT_PERMITTED))?;
    // The seed comes from the runtime database's working copy. It must still
    // describe the capsule the state store rooted, or nothing is derived from
    // it: launch preparation and secret delivery both run from the seed.
    source_metadata
        .require_admitted_by(&source_capsule)
        .map_err(rebind_refused(
            super::launch_rebind::REBIND_SOURCE_NOT_ADMITTED,
        ))?;
    let source_prepared_launch = admitted_prepared_runtime_launch(&source_capsule)?;
    let rebound_runtime_facts = admitted_runtime_fact_contract(&source_capsule)?;
    let successor_metadata = source_metadata
        .operator_rebind_successor_seed(
            source_thread_id,
            &source_capsule,
            resume.clone(),
            handler_context,
            names,
        )
        .map_err(rebind_refused(
            super::launch_rebind::REBIND_INVOCATION_REFUSED,
        ))?
        .with_covering_authority(covering_authority_for(
            &handler_context.fingerprint,
            Some(handler_context),
        ));
    let mut prepared = Box::pin(prepare_successor_launch_in_mode(
        state,
        successor_thread_id,
        resume,
        SuccessorMode::Operator,
        Some(source_thread_id),
        Some(&successor_metadata),
        None,
        Some(names),
        super::runner::ResumeSnapshotProof::Recorded(source_thread_id),
    ))
    .await?;
    let rebound = super::launch_rebind::ReboundLaunch::between(
        source_thread_id,
        &rebound_runtime_facts,
        &source_prepared_launch,
        &prepared.authority.prepared_launch,
        names,
    )
    .map_err(BuildAndLaunchError::Internal)?;
    prepared.launch_claim = Some(
        ThreadLaunchClaim::acquire_fresh(state, successor_thread_id)
            .map_err(BuildAndLaunchError::Internal)?,
    );
    Ok(PreparedOperatorSuccessorLaunch {
        prepared,
        rebound: Some(rebound),
    })
}

/// Reprepare a stranded operator successor against its actual durable ID and
/// birth identity. This produces a fresh attempt audit but never captures or
/// publishes a replacement snapshot.
pub async fn prepare_existing_operator_successor_launch(
    state: &AppState,
    successor_thread_id: &str,
    launch_metadata: &ryeos_app::launch_metadata::RuntimeLaunchMetadata,
) -> Result<PreparedOperatorSuccessorLaunch, BuildAndLaunchError> {
    let resume = launch_metadata.resume_context.as_ref().ok_or_else(|| {
        anyhow::anyhow!("operator successor {successor_thread_id} has no persisted ResumeContext")
    })?;
    Ok(PreparedOperatorSuccessorLaunch {
        prepared: prepare_successor_launch(
            state,
            successor_thread_id,
            resume,
            SuccessorMode::Operator,
            None,
            Some(launch_metadata),
            None,
            super::runner::ResumeSnapshotProof::Recorded(successor_thread_id),
        )
        .await?,
        // The successor already exists: it is prepared from the capsule its
        // birth rooted, and nothing is prepared again.
        rebound: None,
    })
}

/// Reprepare an already-authoritative MACHINE successor using its imported
/// target-local runtime seed. Cross-site adoption installs that seed only
/// after the one-successor writer grant has been verified and the transferred
/// head has been published locally; launch therefore must not derive anything
/// from a source-node runtime row.
pub async fn prepare_existing_machine_successor_launch(
    state: &AppState,
    successor_thread_id: &str,
    launch_metadata: &ryeos_app::launch_metadata::RuntimeLaunchMetadata,
) -> Result<PreparedMachineSuccessorLaunch, BuildAndLaunchError> {
    let admitted_isolation = launch_metadata.isolation.as_ref().ok_or_else(|| {
        anyhow::anyhow!(
            "remote machine successor {successor_thread_id} has no target isolation admission"
        )
    })?;
    let current_isolation = state
        .isolation
        .admission_class_provenance()
        .map_err(|error| {
            BuildAndLaunchError::Internal(anyhow::anyhow!(
                "resolve current target isolation class: {error}"
            ))
        })?;
    if !admitted_isolation.has_same_admission_class(&current_isolation) {
        return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
            "remote machine successor {successor_thread_id} target isolation class changed after admission"
        )));
    }
    let resume = launch_metadata.resume_context.as_ref().ok_or_else(|| {
        anyhow::anyhow!("machine successor {successor_thread_id} has no persisted ResumeContext")
    })?;
    let mut prepared = prepare_successor_launch(
        state,
        successor_thread_id,
        resume,
        SuccessorMode::Machine,
        None,
        Some(launch_metadata),
        None,
        super::runner::ResumeSnapshotProof::Recorded(successor_thread_id),
    )
    .await?;
    prepared.resume_context = resume.clone();
    prepared.launch_metadata = launch_metadata.clone();
    prepared.authority.launch_metadata = Some(launch_metadata.clone());
    // This successor is already authoritative and visible: target adoption
    // imported its signed `created` row and target-local runtime seed before
    // this preparation begins.  Leave the carrier unclaimed so the launch
    // boundary acquires the existing-row claim atomically.  A fresh claim is
    // reserved only before publishing a newly-created local successor.
    prepared.launch_claim = None;
    Ok(PreparedMachineSuccessorLaunch { prepared })
}

pub async fn prepare_machine_successor_launch(
    state: &AppState,
    successor_thread_id: &str,
    resume: &ryeos_app::launch_metadata::ResumeContext,
    source_thread_id: &str,
) -> Result<PreparedMachineSuccessorLaunch, BuildAndLaunchError> {
    prepare_machine_successor_launch_with_bootstrap(
        state,
        successor_thread_id,
        resume,
        source_thread_id,
        ryeos_app::launch_metadata::ContinuationRuntimeBootstrap::PredecessorNativeCheckpoint,
    )
    .await
}

/// Prepare a machine successor after a higher-level authority has already
/// restored its exact state. This remains a normal chain-folding machine
/// continuation, but the managed runtime itself must cold-start rather than
/// consuming its own predecessor checkpoint.
pub async fn prepare_externally_restored_machine_successor_launch(
    state: &AppState,
    successor_thread_id: &str,
    resume: &ryeos_app::launch_metadata::ResumeContext,
    source_thread_id: &str,
) -> Result<PreparedMachineSuccessorLaunch, BuildAndLaunchError> {
    prepare_machine_successor_launch_with_bootstrap(
        state,
        successor_thread_id,
        resume,
        source_thread_id,
        ryeos_app::launch_metadata::ContinuationRuntimeBootstrap::ExternallyRestoredState,
    )
    .await
}

/// The launch metadata a machine successor of `source_thread_id` starts
/// from: the source's continuation seed with its sealed capsule bound to the
/// continuation invocation. Preparation builds on it; a parked run's
/// successor is recorded with it alone.
fn machine_successor_seed(
    state: &AppState,
    resume: &ryeos_app::launch_metadata::ResumeContext,
    source_thread_id: &str,
    bootstrap: ryeos_app::launch_metadata::ContinuationRuntimeBootstrap,
) -> anyhow::Result<ryeos_app::launch_metadata::RuntimeLaunchMetadata> {
    let source_metadata = state
        .state_store
        .get_launch_metadata(source_thread_id)?
        .ok_or_else(|| anyhow::anyhow!("source {source_thread_id} has no launch metadata"))?;
    let sealed = source_metadata
        .sealed_root_request
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("source {source_thread_id} has no admitted launch capsule"))?
        .for_continuation_invocation(resume)?;
    Ok(source_metadata
        .continuation_successor_seed(resume.clone())
        .with_continuation_source(source_thread_id)
        .with_continuation_runtime_bootstrap(bootstrap)
        .with_sealed_root_request(sealed))
}

/// The launch metadata of a parked run's machine successor, recorded
/// without preparing it. Preparing a successor admits it against the owner's
/// live grant, which a parked run's owner no longer holds; nothing launches
/// from this row until the resume sweep prepares it, through the full launch
/// gate, once the owner holds the refused step again.
pub fn parked_machine_successor_metadata(
    state: &AppState,
    resume: &ryeos_app::launch_metadata::ResumeContext,
    source_thread_id: &str,
) -> anyhow::Result<ryeos_app::launch_metadata::RuntimeLaunchMetadata> {
    machine_successor_seed(
        state,
        resume,
        source_thread_id,
        ryeos_app::launch_metadata::ContinuationRuntimeBootstrap::PredecessorNativeCheckpoint,
    )
}

async fn prepare_machine_successor_launch_with_bootstrap(
    state: &AppState,
    successor_thread_id: &str,
    resume: &ryeos_app::launch_metadata::ResumeContext,
    source_thread_id: &str,
    bootstrap: ryeos_app::launch_metadata::ContinuationRuntimeBootstrap,
) -> Result<PreparedMachineSuccessorLaunch, BuildAndLaunchError> {
    let successor_metadata = machine_successor_seed(state, resume, source_thread_id, bootstrap)?;
    // Preparation re-admits the successor from its sealed capsule: the
    // resolution closure, launch policy and realization state it carries
    // across awaits make this the largest future on the continuation path.
    // Heap-allocate it so the request handler that awaits it stays small
    // on the runtime worker's stack.
    let mut prepared = Box::pin(prepare_successor_launch(
        state,
        successor_thread_id,
        resume,
        SuccessorMode::Machine,
        Some(source_thread_id),
        Some(&successor_metadata),
        None,
        super::runner::ResumeSnapshotProof::Recorded(source_thread_id),
    ))
    .await?;

    // A machine continuation is another segment of the same admitted launch,
    // not a fresh launch identity. Preparing it may materialize a pinned
    // project snapshot into a request-owned checkout, but that ephemeral path
    // must never replace the source's durable ResumeContext. The state boundary
    // verifies exact equality before committing the continuation edge.
    prepared.resume_context = resume.clone();
    prepared.launch_metadata = prepared
        .launch_metadata
        .clone()
        .with_resume_context(resume.clone());
    prepared.authority.launch_metadata = Some(prepared.launch_metadata.clone());
    prepared.launch_claim = Some(
        ThreadLaunchClaim::acquire_fresh(state, successor_thread_id)
            .map_err(BuildAndLaunchError::Internal)?,
    );

    Ok(PreparedMachineSuccessorLaunch { prepared })
}

/// Prepare one cross-site machine successor without consulting or creating a
/// source-node runtime row on this node. The chain-reachable admitted launch
/// capsule is the sole portable program authority; this node independently
/// rebinds its sealed invocation, admits local persistent sessions,
/// realization and isolation, and returns a held preparation with no launch
/// claim or process.
pub async fn prepare_remote_machine_successor_launch(
    state: &AppState,
    successor_thread_id: &str,
    source_thread_id: &str,
    source_launch_capsule: &ryeos_state::objects::AdmittedLaunchCapsule,
    resume_rebind: &ryeos_app::worker_handoff::RemoteResumeContextRebind,
    target_accounting_scope: Option<ryeos_state::objects::AdmittedAccountingScope>,
    verified_snapshot: &str,
) -> Result<PreparedMachineSuccessorLaunch, BuildAndLaunchError> {
    source_launch_capsule.validate()?;
    let (target_resume, target_sealed) =
        ryeos_app::thread_lifecycle::SealedRootExecutionRequest::for_remote_worker_adoption_from_capsule(
            source_launch_capsule,
            resume_rebind,
        )
        .map_err(BuildAndLaunchError::Internal)?;
    let mut template = ryeos_app::launch_metadata::RuntimeLaunchMetadata::admitted(format!(
        "sha256:{}",
        state.node_policy.generation_digest()
    ))
    .with_launch_driver(source_launch_capsule.launch_driver)
    .with_admitted_artifact_identity(source_launch_capsule.artifact_identity.clone())
    .with_admitted_execution_closure(source_launch_capsule.execution_closure.clone())
    .with_execution_realization_hash(source_launch_capsule.execution_realization_hash.clone())
    .with_resume_context(target_resume.clone())
    .with_continuation_source(source_thread_id)
    .with_continuation_runtime_bootstrap(
        ryeos_app::launch_metadata::ContinuationRuntimeBootstrap::ExternallyRestoredState,
    )
    .with_sealed_root_request(target_sealed);
    template.accounting_scope = target_accounting_scope;
    let mut prepared = prepare_successor_launch(
        state,
        successor_thread_id,
        &target_resume,
        SuccessorMode::Machine,
        None,
        Some(&template),
        Some(source_launch_capsule),
        super::runner::ResumeSnapshotProof::VerifiedPlacement(verified_snapshot),
    )
    .await?;
    // The authority pass above needs the complete transferred capsule to
    // validate the portable program. Once that pass is complete, the foreign
    // substrate hash is no longer admission authority: clear it before the
    // target node mints its own execution-realization evidence.
    prepared.launch_metadata.execution_realization_hash = None;
    let realization_contract_ref = prepared
        .authority
        .selected_runtime
        .canonical_ref
        .to_string();
    let realization_contract_digest = prepared
        .authority
        .selected_runtime
        .raw_content_digest
        .clone();
    let selected_resources = state
        .execution_resources
        .select(
            prepared
                .authority
                .prepared_launch
                .target_requirement
                .as_ref(),
        )
        .map_err(BuildAndLaunchError::Internal)?;
    let realization_admission = super::execution_realization::admit_or_verify(
        state,
        &prepared.launch_metadata,
        prepared.authority.effective_program.resolution(),
        prepared
            .authority
            .effective_program
            .effective_definition_digest()
            .as_str(),
        &realization_contract_ref,
        &realization_contract_digest,
        selected_resources.selections(),
        prepared.authority.pending_external_realization.as_mut(),
    )
    .map_err(BuildAndLaunchError::Internal)?;
    if prepared.authority.pending_external_realization.is_none() {
        prepared.authority.pending_external_realization = realization_admission.publication;
    }
    prepared.launch_metadata = prepared
        .launch_metadata
        .clone()
        .with_execution_realization_hash(realization_admission.hash);
    prepared.authority.selected_resources = Some(selected_resources);
    prepared.resume_context = target_resume.clone();
    prepared.launch_metadata.isolation = Some(
        state
            .isolation
            .admission_class_provenance()
            .map_err(|error| {
                BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "resolve target isolation admission class: {error}"
                ))
            })?,
    );
    prepared.launch_metadata = prepared
        .launch_metadata
        .clone()
        .with_resume_context(target_resume.clone())
        .with_continuation_source(source_thread_id);
    prepared.authority.launch_metadata = Some(prepared.launch_metadata.clone());
    Ok(PreparedMachineSuccessorLaunch { prepared })
}

/// Launch a newly persisted operator successor with the exact authoritative
/// output computed before its row and ResumeContext were created.
pub async fn launch_prepared_operator_successor(
    state: AppState,
    successor_id: &str,
    mut prepared: PreparedOperatorSuccessorLaunch,
    launch_handoff: &LaunchHandoff,
) -> Result<SuccessorLaunchOutcome, BuildAndLaunchError> {
    let prepared_claim = prepared.prepared.launch_claim.take();
    let result = launch_successor_inner_with_claim(
        state,
        successor_id,
        SuccessorMode::Operator,
        Some(launch_handoff),
        Some(prepared.prepared),
        prepared_claim,
    )
    .await;
    match &result {
        Err(BuildAndLaunchError::LaunchPreparation(error)) => {
            launch_handoff.publish_dispatch_failure(error.as_ref())
        }
        Err(error) => launch_handoff.publish_failure(
            "operator_successor_launch_failed",
            error.to_string(),
            500,
            error.retryable_launch_interruption(),
        ),
        // Another task owns the exact successor. Do not claim launch success
        // and do not manufacture an internal error: report truthful transient
        // contention so the caller may retry after the owner crosses handoff.
        Ok(SuccessorLaunchOutcome::Skipped("already_claimed")) if launch_handoff.is_pending() => {
            launch_handoff.publish_failure(
                "operator_successor_launch_in_progress",
                format!("operator successor {successor_id} launch is already in progress"),
                409,
                true,
            );
        }
        Ok(SuccessorLaunchOutcome::Skipped(reason)) if launch_handoff.is_pending() => {
            launch_handoff.publish_failure(
                "operator_successor_not_handed_off",
                format!("operator successor launch skipped: {reason}"),
                409,
                true,
            );
        }
        Ok(_) => {}
    }
    result
}

/// Launch a newly persisted machine successor with the exact authoritative
/// output computed before its row and ResumeContext became observable.
pub async fn launch_prepared_machine_successor(
    state: AppState,
    successor_id: &str,
    mut prepared: PreparedMachineSuccessorLaunch,
) -> Result<SuccessorLaunchOutcome, BuildAndLaunchError> {
    let prepared_claim = prepared.prepared.launch_claim.take();
    launch_successor_inner_with_claim(
        state,
        successor_id,
        SuccessorMode::Machine,
        None,
        Some(prepared.prepared),
        prepared_claim,
    )
    .await
}

/// Launch a machine successor while exposing the same attachment-before-
/// release handoff used by fresh and operator launches.  Portable worker
/// restore waits for this boundary; the execution task itself remains
/// detached and may run indefinitely after the initiating client leaves.
pub async fn launch_prepared_machine_successor_with_handoff(
    state: AppState,
    successor_id: &str,
    mut prepared: PreparedMachineSuccessorLaunch,
    launch_handoff: &LaunchHandoff,
) -> Result<SuccessorLaunchOutcome, BuildAndLaunchError> {
    let prepared_claim = prepared.prepared.launch_claim.take();
    launch_successor_inner_with_claim(
        state,
        successor_id,
        SuccessorMode::Machine,
        Some(launch_handoff),
        Some(prepared.prepared),
        prepared_claim,
    )
    .await
}

/// Persist ownership of a stranded MACHINE successor and enqueue its terminal
/// launch work. Unlike [`launch_successor`], this recovery boundary returns as
/// soon as the owned claim has been transferred into the detached task.
pub fn prepare_and_spawn_successor_recovery(
    state: AppState,
    successor_id: &str,
) -> Result<RecoveryLaunchOutcome, BuildAndLaunchError> {
    prepare_and_spawn_successor_recovery_inner(state, successor_id, SuccessorMode::Machine)
}

/// Operator-continuation counterpart of
/// [`prepare_and_spawn_successor_recovery`]. The detached run still injects the
/// persisted operator stimulus and retains the live API's terminal semantics.
pub fn prepare_and_spawn_operator_successor_recovery(
    state: AppState,
    successor_id: &str,
) -> Result<RecoveryLaunchOutcome, BuildAndLaunchError> {
    prepare_and_spawn_successor_recovery_inner(state, successor_id, SuccessorMode::Operator)
}

fn prepare_and_spawn_successor_recovery_inner(
    state: AppState,
    successor_id: &str,
    mode: SuccessorMode,
) -> Result<RecoveryLaunchOutcome, BuildAndLaunchError> {
    let claim = match ThreadLaunchClaim::acquire(&state, successor_id) {
        Ok(ThreadLaunchClaimOutcome::Claimed(claim)) => *claim,
        Ok(ThreadLaunchClaimOutcome::AlreadyClaimed) => {
            return Ok(RecoveryLaunchOutcome::Skipped("already_claimed"));
        }
        Err(error) if super::launch_claim::is_launch_admission_closed(&error) => {
            tracing::info!(
                thread_id = %successor_id,
                "successor recovery skipped: daemon is shutting down"
            );
            return Ok(RecoveryLaunchOutcome::Skipped("admission_closed"));
        }
        Err(error) => return Err(error.into()),
    };
    let successor_id = successor_id.to_string();
    let state_tasks = state.state_tasks.clone();
    if state_tasks
        .spawn(async move {
            if !ryeos_app::recovery_execution_gate::wait_if_armed().await {
                return;
            }
            match launch_successor_inner_with_claim(
                state,
                &successor_id,
                mode,
                None,
                None,
                Some(claim),
            )
            .await
            {
                Ok(SuccessorLaunchOutcome::Launched(_)) => {}
                Ok(SuccessorLaunchOutcome::Skipped(reason)) => tracing::debug!(
                    thread_id = %successor_id,
                    reason,
                    "prepared successor recovery skipped"
                ),
                Err(error) => tracing::error!(
                    thread_id = %successor_id,
                    error = %error,
                    "prepared successor recovery failed"
                ),
            }
        })
        .is_err()
    {
        // Shutdown closed the tracker. The future was dropped unrun, and
        // dropping it released the launch claim it owned, so the row is as
        // if never launched and the next start recovers it.
        return Ok(RecoveryLaunchOutcome::Skipped("admission_closed"));
    }
    Ok(RecoveryLaunchOutcome::Enqueued)
}

fn launch_successor_inner<'a>(
    state: AppState,
    successor_id: &'a str,
    mode: SuccessorMode,
    launch_handoff: Option<&'a LaunchHandoff>,
    prepared_successor: Option<PreparedSuccessorLaunch>,
) -> impl std::future::Future<Output = Result<SuccessorLaunchOutcome, BuildAndLaunchError>> + 'a {
    launch_successor_inner_with_claim(
        state,
        successor_id,
        mode,
        launch_handoff,
        prepared_successor,
        None,
    )
}

async fn launch_successor_inner_with_claim(
    state: AppState,
    successor_id: &str,
    mode: SuccessorMode,
    launch_handoff: Option<&LaunchHandoff>,
    prepared_successor: Option<PreparedSuccessorLaunch>,
    prepared_claim: Option<ThreadLaunchClaim>,
) -> Result<SuccessorLaunchOutcome, BuildAndLaunchError> {
    // Claim the launch FIRST — the sole authorization to spawn, and the
    // serialization point for the status + budget guards below.
    let claim = match prepared_claim {
        Some(claim) => claim,
        None => match ThreadLaunchClaim::acquire(&state, successor_id)? {
            ThreadLaunchClaimOutcome::Claimed(claim) => *claim,
            // Another launcher (live dispatch or a concurrent reconcile) owns the
            // window. Benign no-op — must NOT burn the attempt budget or finalize.
            ThreadLaunchClaimOutcome::AlreadyClaimed => {
                return Ok(SuccessorLaunchOutcome::Skipped("already_claimed"));
            }
        },
    };
    let launch_owner = claim
        .canonical_owner()
        .map_err(BuildAndLaunchError::Internal)?;

    // Status guard under the claim: ONLY a `created` row is launchable. A
    // successor already `running`/terminal (a duplicate trigger, or a stale-lease
    // reclaim of a still-live launch) must never be relaunched — release the
    // claim and skip WITHOUT finalizing (the row is fine, just not ours to run).
    let successor = match state.threads.get_thread(successor_id) {
        Ok(Some(s)) => s,
        Ok(None) => {
            return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                "launch_successor: thread not found: {successor_id}"
            )));
        }
        Err(e) => return Err(e.into()),
    };
    if successor.status != ryeos_state::objects::ThreadStatus::Created.as_str() {
        return Ok(SuccessorLaunchOutcome::Skipped("not_created"));
    }
    if let Some(reason) = attached_identity_launch_blocker(&state, &successor)? {
        return Ok(SuccessorLaunchOutcome::Skipped(reason));
    }

    // Refusal guard (defense-in-depth): a follow-resume successor is driven ONLY by
    // the follow-resume path, which first copies the parent's checkpoint in and
    // splices the child's result. A machine/operator relaunch of it here would run
    // it WITHOUT that result — corrupting the resume. Refuse. Fail closed if the
    // marker read errors: never machine-launch a possibly-follow successor.
    if let Some(source) = successor.upstream_thread_id.as_deref() {
        match state
            .state_store
            .is_follow_resume_successor(source, successor_id)
        {
            Ok(true) => {
                return Ok(SuccessorLaunchOutcome::Skipped("follow_resume_successor"));
            }
            Ok(false) => {}
            Err(e) => {
                tracing::warn!(
                    successor_id,
                    error = %e,
                    "follow-resume marker read failed; refusing successor launch"
                );
                return Ok(SuccessorLaunchOutcome::Skipped("follow_marker_error"));
            }
        }
    }

    // Chain root captured BEFORE `successor` moves into launch_claimed_successor: a
    // continuation successor can itself sit in a followed child chain, so a failed
    // launch (budget-exhausted or pre-run defect) that finalizes it must wake the
    // followed parent — same liveness class as the follow-child / native-resume
    // paths. `finalize_failed_and_kick_follow` is a no-op kick for non-follow chains.
    let successor_chain_root_id = successor.chain_root_id.clone();

    // Attempt budget — MACHINE path only. Enforced HERE, after a successful claim
    // and the `created` check, so a lost claim (`AlreadyClaimed`) or a
    // non-launchable row never burns it. Bounds the TOTAL auto-launch attempts per
    // successor (live + reconcile combined); on exhaustion the successor is
    // finalized rather than relaunched forever. This is a per-successor relaunch
    // cap, NOT a chain-depth cap (a separate, open concern, which is why auto
    // machine continuation stays opt-in). The OPERATOR path skips this: an
    // operator follow-up is an explicit user action, not an autonomous relaunch.
    if mode == SuccessorMode::Machine {
        let attempts = match state.state_store.get_resume_attempts(successor_id) {
            Ok(n) => n,
            Err(e) => return Err(e.into()),
        };
        let max = ryeos_app::thread_lifecycle::MAX_CONTINUATION_AUTO_ATTEMPTS;
        if attempts >= max {
            if let Err(error) = finalize_failed_and_kick_follow(
                &state,
                successor_id,
                &successor_chain_root_id,
                &launch_owner,
                json!({
                    "error": format!("continuation auto-launch budget exhausted ({attempts}/{max})")
                }),
            ) {
                return Err(BuildAndLaunchError::Internal(error.context(
                    "finalize continuation after auto-launch budget exhaustion",
                )));
            }
            return Ok(SuccessorLaunchOutcome::Skipped("budget_exhausted"));
        }
        if let Err(e) = state.state_store.bump_resume_attempts(successor_id) {
            return Err(e.into());
        }
    }

    // Rebuild + run while the owned claim guard remains in this future. It is
    // released on every return, including cancellation and panic unwind.
    // The rebuild-and-run state machine carries the successor's whole
    // admitted authority, envelope and managed-runtime launch across its
    // awaits; it lives on the heap so building it inside a runtime worker
    // never costs that worker's stack.
    let result = Box::pin(launch_claimed_successor(
        &state,
        successor,
        mode,
        launch_handoff,
        prepared_successor,
        None,
    ))
    .await;

    match result {
        Ok(native) => Ok(SuccessorLaunchOutcome::Launched(native)),
        // A node capability report that could not be read just now is not a
        // defect: the successor stays `created` for its caller's retry or
        // reconcile to re-drive. Every other failure finalizes below.
        Err(e) if e.node_report_unreadable() => Err(e),
        Err(e) => {
            // A pre-run launch DEFECT (absent ResumeContext, snapshot-pinned
            // source, capability drift, envelope rebuild) would otherwise leave
            // the successor stuck at `created`. `run_claimed_thread_row` already
            // finalizes in-run failures, and finalize-if-needed is idempotent, so
            // finalizing here covers the pre-run case too without double-finalizing.
            // Kick too: this successor may sit in a followed child chain.
            if let Err(cleanup_error) = finalize_failed_and_kick_follow(
                &state,
                successor_id,
                &successor_chain_root_id,
                &launch_owner,
                json!({ "error": e.to_string() }),
            ) {
                return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "successor launch failed: {e}; terminal cleanup also failed: {cleanup_error}"
                )));
            }
            Err(e)
        }
    }
}

/// Inner half of the successor launch, run once the claim is held and the
/// successor is confirmed `created`: rebuild the execution from the seeded
/// `ResumeContext` and run the existing row. `mode` selects stimulus and an
/// optional exact-capability assertion; every successor keeps the capability
/// closure sealed by the admitted capsule.
async fn launch_claimed_successor(
    state: &AppState,
    successor: ryeos_app::state_store::ThreadDetail,
    mode: SuccessorMode,
    launch_handoff: Option<&LaunchHandoff>,
    prepared_successor: Option<PreparedSuccessorLaunch>,
    pre_pinned_checkpoint_authority: Option<Arc<lillux::PinnedDirectory>>,
) -> Result<NativeLaunchResult, BuildAndLaunchError> {
    let successor_id = successor.thread_id.clone();
    // A continuation successor must link upstream (chain-fold) and carry the
    // predecessor's captured launch identity (the create path guarantees both;
    // absence is a hard defect, not a silent skip).
    let previous_thread_id = successor.upstream_thread_id.clone().ok_or_else(|| {
        anyhow::anyhow!("launch_successor: {successor_id} has no upstream_thread_id")
    })?;
    let launch_metadata = state
        .state_store
        .get_launch_metadata(&successor_id)?
        .ok_or_else(|| {
            anyhow::anyhow!("launch_successor: {successor_id} has no launch metadata")
        })?;
    let resume = launch_metadata.resume_context.clone().ok_or_else(|| {
        anyhow::anyhow!("launch_successor: {successor_id} has no captured ResumeContext")
    })?;

    // Rebuild ExecutionParams from the captured identity (re-resolves the item as
    // its own kind, restores principal / hints / sites verbatim). Provenance
    // selection happens inside — a pushed-head record rebuilds the pinned
    // checkout + overlay engine, a snapshot-scoped record without a pushed-head
    // ref fails loudly before any resolution runs.
    let (params, prepared_authority) = match prepared_successor {
        Some(prepared) => {
            if prepared.thread_id != successor_id {
                return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "precomputed authority names successor {}, not persisted successor {successor_id}",
                    prepared.thread_id
                )));
            }
            if mode != prepared.mode {
                return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "precomputed successor authority supplied to the wrong launch mode"
                )));
            }
            if prepared
                .source_thread_id
                .as_deref()
                .is_some_and(|source| source != previous_thread_id.as_str())
            {
                return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "precomputed authority does not match persisted successor source"
                )));
            }
            if !prepared.resume_context.eq(&resume) {
                return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "precomputed authority does not match persisted successor identity"
                )));
            }
            (
                prepared.execution,
                Some((prepared.authority, prepared.launch_audit)),
            )
        }
        None => {
            let sealed = launch_metadata
                .sealed_root_request
                .as_ref()
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "launch_successor: {successor_id} has no sealed admitted request"
                    )
                })?;
            (
                crate::execution::runner::execution_params_from_sealed_root_request(
                    state,
                    &successor_id,
                    &resume,
                    sealed,
                    None,
                )?,
                None,
            )
        }
    };
    // The managed run path takes the working dir separately from the provenance;
    // derive it FROM the provenance so a pushed-head successor runs in its
    // re-materialised checkout, never the (ephemeral) spawn-time path.
    let project_path = params.provenance.effective_path().to_path_buf();

    // Machine: fold the chain with NO new stimulus and assert the predecessor's
    // captured caps equal the capsule. Operator: inject the seeded input while
    // preserving that same sealed capability closure, which the follow-up
    // sender must cover.
    let (suppress_stimulus, capability_policy) = match mode {
        // Machine and Follow both fold the chain and assert captured capability
        // identity; they differ only in checkpoint sourcing. Operator injects
        // input but still consumes the admitted capsule unchanged.
        SuccessorMode::Machine | SuccessorMode::Follow => (
            true,
            CapabilityPolicy::ExactPinned(resume.effective_caps.as_slice()),
        ),
        SuccessorMode::Operator => {
            require_sender_covers_sealed_caps(
                &resume.requested_by,
                &resume.effective_caps,
                &resume.item_ref,
            )?;
            (
                false,
                CapabilityPolicy::ExactPinned(resume.effective_caps.as_slice()),
            )
        }
    };

    let launch_params = BuildAndLaunchParams {
        state,
        lifecycle_authority: resume.lifecycle_authority,
        launch_timings: None,
        // Propagate the predecessor's runtime identity so this successor
        // re-seeds the same runtime for the NEXT continuation turn.
        runtime_ref: resume.runtime_ref.as_deref(),
        acting_principal: &params.acting_principal,
        handler_context: params.handler_context.as_ref(),
        resolved: &params.resolved,
        project_path: &project_path,
        provenance: &params.provenance,
        parameters: &params.parameters,
        metadata_required_secrets: &params.resolved.resolved_item.metadata.required_secrets,
        pre_minted_thread_id: None,
        initial_facets: Default::default(),
        previous_thread_id: Some(&previous_thread_id),
        parent_execution_context: None,
        effect_authority: launch_metadata.effect_authority.as_ref(),
        suppress_stimulus,
        capability_policy,
        checkpoint_resume_mode: match mode {
            SuccessorMode::Machine => {
                machine_continuation_checkpoint_resume_mode(&launch_metadata, &successor_id)?
            }
            SuccessorMode::Operator => CheckpointResumeMode::None,
            // The follow-resume launcher already copied the predecessor's
            // checkpoint into this successor's dir and spliced the child
            // result, so resume from its OWN dir — do NOT re-copy.
            SuccessorMode::Follow => CheckpointResumeMode::SameThread,
        },
        pre_pinned_checkpoint_authority,
        // The machine-launch counter bounds only the created-successor
        // pre-attachment window. After attachment, native resume owns its own
        // same-thread crash budget. Operator/follow launches did not consume
        // the machine counter.
        rearm_native_resume_budget_after_attach: mode == SuccessorMode::Machine,
        launch_handoff,
    };
    // Each run future holds the rebuilt launch envelope and the managed
    // runtime attachment across its awaits; heap-allocate it so the two
    // arms are not both reserved inline in this frame.
    match prepared_authority {
        Some((authority, launch_audit)) => {
            Box::pin(run_claimed_thread_row_with_authority(
                launch_params,
                successor,
                authority,
                launch_audit,
            ))
            .await
        }
        None => Box::pin(run_claimed_thread_row(launch_params, successor)).await,
    }
}

/// Inner half of a SAME-THREAD native-resume crash recovery, run once the claim
/// is held: rebuild the execution from this thread's own seeded `ResumeContext`
/// and re-run the existing row through the managed runtime path (which builds the
/// `LaunchEnvelope` the runtime needs — `spawn_item` cannot). Mirrors
/// `launch_claimed_successor`, but it is the SAME thread (no upstream/braid), so
/// `previous_thread_id` is `None`, there is no copy-forward, and `RYEOS_RESUME=1`
/// makes the runtime load its OWN checkpoint.
async fn finalize_recovered_hosted_candidate_disposition(
    state: &AppState,
    thread_id: &str,
    launch_owner: &str,
    project_authority: &ryeos_state::objects::ExecutionProjectAuthority,
    provenance: Option<&ryeos_app::execution_provenance::ExecutionProvenance>,
) -> Result<NativeLaunchResult, BuildAndLaunchError> {
    let terminal_publication = project_authority.terminal_publication().ok_or_else(|| {
        BuildAndLaunchError::Internal(anyhow::anyhow!(
            "recovered hosted candidate has no terminal publication authority"
        ))
    })?;
    if !matches!(
        terminal_publication,
        ryeos_state::objects::PinnedTerminalPublication::RetainResult
            | ryeos_state::objects::PinnedTerminalPublication::RetainCurrentHead { .. }
    ) {
        return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
            "recovered hosted candidate does not have retain-result authority"
        )));
    }
    let candidate_session = state
        .state_store
        .dedicated_session(thread_id)?
        .ok_or_else(|| {
            BuildAndLaunchError::Internal(anyhow::anyhow!(
                "recovered hosted candidate session disappeared"
            ))
        })?;
    let workspace = state
        .state_store
        .execution_workspace(&candidate_session.workspace_id)?
        .ok_or_else(|| {
            BuildAndLaunchError::Internal(anyhow::anyhow!(
                "recovered hosted candidate workspace disappeared"
            ))
        })?;
    let workspace_already_closed = if workspace.state
        == ryeos_app::runtime_db::WorkspaceState::Closed
    {
        true
    } else if workspace.state == ryeos_app::runtime_db::WorkspaceState::Freezing
        && workspace.launch_owner.as_deref() == Some(launch_owner)
        && workspace.process_identity.is_none()
    {
        false
    } else {
        return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
            "recovered hosted candidate workspace is neither closed nor frozen under the current claim"
        )));
    };
    let output_context = super::workspace_output_capture_context(state, thread_id, &workspace)?;
    let storage_authority = super::pinned_state_authority(state)?;
    let candidate_generation =
        super::verified_frozen_generation(&storage_authority, &workspace, output_context.as_ref())?
            .ok_or_else(|| {
                BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "recovered hosted candidate workspace has no frozen generation"
                ))
            })?;
    let candidate_snapshot_hash = candidate_generation.snapshot_hash.as_str();
    if !workspace_already_closed {
        let provenance = provenance.ok_or_else(|| {
            BuildAndLaunchError::Internal(anyhow::anyhow!(
                "recovered frozen hosted candidate has no retained workspace provenance"
            ))
        })?;
        let workspace_lifeline = provenance.workspace_lifeline();
        if let Err(error) = super::runner::close_terminal_workspace(
            state,
            workspace_lifeline.as_ref(),
            thread_id,
            terminal_publication,
            Some(candidate_snapshot_hash),
        ) {
            return Err(BuildAndLaunchError::Internal(error.context(
                "close recovered hosted candidate workspace before disposition",
            )));
        }
    }
    if candidate_session.candidate_disposition
        == ryeos_app::runtime_db::DedicatedCandidateDisposition::RetainedForReview
    {
        state
            .state_store
            .settle_dedicated_candidate_retained_for_review(thread_id, candidate_snapshot_hash)
            .map_err(BuildAndLaunchError::Internal)?;
        ryeos_app::dedicated_session_service::notify_projection_change(thread_id);
    }
    let terminal_session = loop {
        let session = state
            .state_store
            .dedicated_session(thread_id)?
            .ok_or_else(|| {
                BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "recovered hosted session projection disappeared"
                ))
            })?;
        if session.candidate_snapshot_hash.as_deref() != Some(candidate_snapshot_hash) {
            return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                "recovered hosted session candidate differs from its frozen workspace"
            )));
        }
        if session.state == "terminal" {
            break session;
        }
        if !matches!(
            session.state.as_str(),
            "frozen" | "verifying" | "qualifying" | "publish_ready" | "publishing" | "discarding"
        ) {
            return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                "recovered hosted candidate entered invalid disposition state {}",
                session.state
            )));
        }
        if !state.state_store.process_attachment_admission_is_open() {
            let _ = state.state_store.reset_resume_attempts(thread_id);
            return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                "recovered hosted candidate disposition interrupted by daemon shutdown"
            )));
        }
        tokio::select! {
            result = ryeos_app::dedicated_session_service::wait_for_projection_change(
                state,
                thread_id,
                session.updated_at_ms,
                std::time::Duration::from_secs(24 * 60 * 60),
            ) => {
                result.map_err(BuildAndLaunchError::Internal)?;
            }
            _ = state.state_store.wait_for_process_attachment_admission_close() => {
                let _ = state.state_store.reset_resume_attempts(thread_id);
                return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "recovered hosted candidate disposition interrupted by daemon shutdown"
                )));
            }
        }
    };
    let has_nonpublication_disposition = matches!(
        terminal_session.publication_result.as_deref(),
        Some("discarded" | "retained_for_review")
    );
    if terminal_session.terminal_reason.as_deref() != Some("completed") {
        return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
            "recovered hosted candidate has no completed terminal disposition"
        )));
    }
    if !has_nonpublication_disposition {
        ryeos_app::dedicated_session_service::verify_terminal_candidate_publication(
            state,
            &terminal_session,
            candidate_snapshot_hash,
        )
        .map_err(BuildAndLaunchError::Internal)?;
    }
    let runtime_result = ryeos_runtime::envelope::dedicated_session_terminal_result(
        thread_id.to_owned(),
        ryeos_app::dedicated_session_service::canonical_terminal_session_projection(
            state, thread_id,
        )
        .map_err(BuildAndLaunchError::Internal)?,
    );
    let terminal_status = runtime_terminal_status(runtime_result.status);
    let fallback = fallback_finalization(thread_id, &runtime_result, terminal_status);
    let mut root_terminalization =
        ryeos_app::hosted_operation::begin_hosted_root_terminalization_async(
            &state.state_store,
            thread_id,
        )
        .await
        .map_err(BuildAndLaunchError::Internal)?;
    let finalized = state.threads.finalize_thread_with_managed_envelope_owned(
        &fallback.params,
        fallback.managed_envelope,
        launch_owner,
        Some(&candidate_generation),
    )?;
    root_terminalization.commit();
    kick_launch_window_for_terminal(state, &finalized.chain_root_id);
    kick_follow_resume_if_ready(state, &finalized.chain_root_id);
    Ok(NativeLaunchResult {
        thread: serde_json::to_value(&finalized)?,
        result_project_snapshot_hash: Some(candidate_snapshot_hash.to_owned()),
        dispatch: None,
        result: json!({
            "success": fallback.runtime_result.success,
            "status": fallback.runtime_result.status,
            "result": fallback.runtime_result.result,
            "outputs": fallback.runtime_result.outputs,
            "cost": fallback.runtime_result.cost,
            "warnings": fallback.runtime_result.warnings,
        }),
    })
}

fn load_candidate_integration_completion_fact(
    state: &AppState,
    thread: &ryeos_app::state_store::ThreadDetail,
    resume: &ryeos_app::launch_metadata::ResumeContext,
    sealed: &ryeos_app::thread_lifecycle::SealedRootExecutionRequest,
    authority: &ryeos_app::thread_lifecycle::CandidateEvaluationAuthority,
) -> Result<
    Option<ryeos_app::thread_lifecycle::CandidateIntegrationProcessCompletionFact>,
    BuildAndLaunchError,
> {
    if !matches!(
        &authority.purpose,
        ryeos_app::thread_lifecycle::CandidateOperationPurpose::Integrate { .. }
    ) {
        return Ok(None);
    }
    if thread.thread_id != thread.chain_root_id {
        return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
            "candidate integration recovery is not attached to its own root"
        )));
    }
    let capsule_hash = thread
        .admitted_launch_capsule_hash
        .as_deref()
        .ok_or_else(|| {
            BuildAndLaunchError::Internal(anyhow::anyhow!(
                "candidate integration recovery has no admitted capsule"
            ))
        })?;
    let capsule = state
        .state_store
        .admitted_launch_capsule(&thread.thread_id)?
        .ok_or_else(|| {
            BuildAndLaunchError::Internal(anyhow::anyhow!(
                "candidate integration admitted capsule disappeared"
            ))
        })?;
    if capsule.content_hash()? != capsule_hash
        || capsule.sealed_invocation != serde_json::to_value(sealed)?
        || capsule.project_authority != resume.project_authority
        || sealed.candidate_evaluation_authority() != Some(authority)
    {
        return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
            "candidate integration capsule contradicts its recovery authority"
        )));
    }
    let operation_id =
        ryeos_app::thread_lifecycle::CandidateIntegrationProcessCompletionFact::operation_id(
            authority,
            &thread.thread_id,
            capsule_hash,
        )?;
    let lookup = ryeos_app::authoritative_root_fact::lookup(
        state,
        &thread.thread_id,
        ryeos_app::thread_lifecycle::CANDIDATE_INTEGRATION_PROCESS_COMPLETED_EVENT,
        &operation_id,
    )?;
    if lookup.count > 1 {
        return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
            "candidate integration completion fact is duplicated"
        )));
    }
    let Some(payload) = lookup.payload else {
        return if lookup.count == 0 {
            Ok(None)
        } else {
            Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                "candidate integration completion fact payload is unavailable"
            )))
        };
    };
    let fact: ryeos_app::thread_lifecycle::CandidateIntegrationProcessCompletionFact =
        serde_json::from_value(payload).map_err(|error| {
            BuildAndLaunchError::Internal(anyhow::anyhow!(
                "decode candidate integration completion fact: {error}"
            ))
        })?;
    fact.validate_for(authority, &thread.thread_id, capsule_hash)?;
    Ok(Some(fact))
}

fn verify_recovered_candidate_integration_generation(
    state: &AppState,
    source_candidate_snapshot_hash: &str,
    result_candidate_snapshot_hash: &str,
) -> Result<(), BuildAndLaunchError> {
    let authority = super::pinned_state_authority(state)?;
    let guard = authority.acquire_shared_guard()?;
    authority.ensure_guard(&guard)?;
    let cas = authority.cas_store()?;
    let source = ryeos_state::project_materialization::VerifiedProjectSnapshotClosure::load(
        &cas,
        source_candidate_snapshot_hash,
    )?;
    let result = ryeos_state::project_materialization::VerifiedProjectSnapshotClosure::load(
        &cas,
        result_candidate_snapshot_hash,
    )?;
    if source.snapshot().effective_policy_hash != result.snapshot().effective_policy_hash {
        return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
            "candidate integration changed the admitted snapshot policy"
        )));
    }
    if result_candidate_snapshot_hash != source_candidate_snapshot_hash
        && !result
            .snapshot()
            .parent_hashes
            .iter()
            .any(|parent| parent == source_candidate_snapshot_hash)
    {
        return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
            "candidate integration result is not a direct descendant of its sealed source"
        )));
    }
    Ok(())
}

fn finalize_recovered_candidate_integration(
    state: &AppState,
    thread_id: &str,
    launch_owner: &str,
    resume: &ryeos_app::launch_metadata::ResumeContext,
    authority: &ryeos_app::thread_lifecycle::CandidateEvaluationAuthority,
    fact: &ryeos_app::thread_lifecycle::CandidateIntegrationProcessCompletionFact,
    provenance: &ryeos_app::execution_provenance::ExecutionProvenance,
) -> Result<NativeLaunchResult, BuildAndLaunchError> {
    let result_generation = super::prepare_stopped_managed_runtime_terminal_project_result(
        state,
        provenance,
        thread_id,
        launch_owner,
    )?
    .ok_or_else(|| {
        BuildAndLaunchError::Internal(anyhow::anyhow!(
            "completed candidate integration produced no retained generation"
        ))
    })?;
    let result_snapshot_hash = result_generation.snapshot_hash.clone();
    verify_recovered_candidate_integration_generation(
        state,
        &authority.candidate_snapshot_hash,
        &result_snapshot_hash,
    )?;
    let completion = fact.canonical_completion(&result_snapshot_hash)?;
    let mut terminalization = ryeos_app::hosted_operation::begin_hosted_root_terminalization(
        &state.state_store,
        thread_id,
    )?;
    let finalized = state.threads.finalize_from_completion_owned(
        thread_id,
        launch_owner,
        &completion,
        Some(&result_generation),
    )?;
    terminalization.commit();

    let terminal_publication =
        resume
            .project_authority
            .terminal_publication()
            .ok_or_else(|| {
                BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "candidate integration recovery has no terminal publication authority"
                ))
            })?;
    let workspace_lifeline = provenance.workspace_lifeline();
    if let Err(error) = super::runner::close_terminal_workspace(
        state,
        workspace_lifeline.as_ref(),
        thread_id,
        terminal_publication,
        Some(&result_snapshot_hash),
    ) {
        // Keep the reconstruction cleanup owner armed. A successful return
        // would disarm it and discard the only original view lifeline while
        // same-daemon reconciliation is correctly forbidden to recreate it.
        return Err(BuildAndLaunchError::Internal(error.context(
            "recovered candidate integration finalized but workspace closure is unresolved",
        )));
    }
    kick_launch_window_for_terminal(state, &finalized.chain_root_id);
    kick_follow_resume_if_ready(state, &finalized.chain_root_id);
    Ok(NativeLaunchResult {
        thread: serde_json::to_value(&finalized)?,
        result_project_snapshot_hash: Some(result_snapshot_hash),
        dispatch: None,
        result: json!({
            "success":true,
            "status":"completed",
            "result":completion.result,
            "outputs":Value::Null,
            "cost":Value::Null,
            "warnings":[],
        }),
    })
}

async fn launch_claimed_native_resume(
    state: &AppState,
    thread: ryeos_app::state_store::ThreadDetail,
    launch_owner: &str,
    live_provenance: Option<ryeos_app::execution_provenance::ExecutionProvenance>,
) -> Result<NativeLaunchResult, BuildAndLaunchError> {
    // Reconstruction itself can create a new view on cold recovery, before
    // the managed launch installs its ordinary lifecycle guard. Retain the
    // original owner across that entire fallible interval as well.
    let mut preparation_owner =
        super::process_attachment::LifecycleOwnerGuard::new(state, &thread.thread_id);
    if let Some(provenance) = live_provenance.as_ref()
        && !provenance.is_borrowed_child()
        && let Some(workspace) = provenance.workspace_lifeline()
    {
        preparation_owner.track_owned_workspace_lifeline(workspace)?;
    }
    let result = launch_claimed_native_resume_inner(
        state,
        thread,
        launch_owner,
        live_provenance,
        &mut preparation_owner,
    )
    .await;
    if result.is_ok() {
        preparation_owner.disarm();
    }
    result
}

async fn launch_claimed_native_resume_inner(
    state: &AppState,
    thread: ryeos_app::state_store::ThreadDetail,
    launch_owner: &str,
    live_provenance: Option<ryeos_app::execution_provenance::ExecutionProvenance>,
    preparation_owner: &mut super::process_attachment::LifecycleOwnerGuard,
) -> Result<NativeLaunchResult, BuildAndLaunchError> {
    let thread_id = thread.thread_id.clone();
    let launch_metadata = state
        .state_store
        .get_launch_metadata(&thread_id)?
        .ok_or_else(|| anyhow::anyhow!("native resume: {thread_id} has no launch metadata"))?;
    let resume = launch_metadata.resume_context.clone().ok_or_else(|| {
        anyhow::anyhow!("native resume: {thread_id} has no captured ResumeContext")
    })?;
    let sealed = launch_metadata
        .sealed_root_request
        .as_ref()
        .ok_or_else(|| {
            anyhow::anyhow!("native resume: {thread_id} has no sealed admitted request")
        })?;
    if let Some(provenance) = live_provenance.as_ref() {
        super::runner::handoff_live_workspace_for_retry(
            state,
            provenance,
            &thread_id,
            launch_owner,
        )?;
    }

    if let Some(authority) = sealed.candidate_evaluation_authority()
        && matches!(
            &authority.purpose,
            ryeos_app::thread_lifecycle::CandidateOperationPurpose::Integrate { .. }
        )
    {
        let fact =
            load_candidate_integration_completion_fact(state, &thread, &resume, sealed, authority)?;
        let workspace = state
            .state_store
            .execution_workspace_for_thread(&thread_id)?
            .ok_or_else(|| {
                BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "candidate integration recovery workspace disappeared"
                ))
            })?;
        if workspace.thread_id.as_deref() != Some(thread_id.as_str())
            || workspace.base_snapshot != authority.candidate_snapshot_hash
        {
            return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                "candidate integration workspace contradicts its sealed source generation"
            )));
        }
        match (workspace.state, fact.as_ref()) {
            (ryeos_app::runtime_db::WorkspaceState::Ready, None) => {}
            (ryeos_app::runtime_db::WorkspaceState::Active, None) => {
                return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "candidate integration stopped after process contact without durable successful completion"
                )));
            }
            (ryeos_app::runtime_db::WorkspaceState::Freezing, None) => {
                return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "candidate integration entered its freeze journal without durable successful completion"
                )));
            }
            (
                ryeos_app::runtime_db::WorkspaceState::Ready
                | ryeos_app::runtime_db::WorkspaceState::Active
                | ryeos_app::runtime_db::WorkspaceState::Freezing,
                Some(fact),
            ) => {
                let provenance = match live_provenance.clone() {
                    Some(provenance) => Some(provenance),
                    None => {
                        crate::execution::runner::retained_workspace_provenance_for_native_resume(
                            state,
                            &thread_id,
                            launch_owner,
                            &resume,
                            preparation_owner,
                        )?
                    }
                }
                .ok_or_else(|| {
                    BuildAndLaunchError::Internal(anyhow::anyhow!(
                        "completed candidate integration lost its retained workspace authority"
                    ))
                })?;
                let (provenance, _) =
                    crate::execution::runner::candidate_evaluation_provenance_from_resume_context(
                        state,
                        &thread_id,
                        &resume,
                        authority,
                        Some(provenance),
                    )?;
                return finalize_recovered_candidate_integration(
                    state,
                    &thread_id,
                    launch_owner,
                    &resume,
                    authority,
                    fact,
                    &provenance,
                );
            }
            (state, _) => {
                return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "candidate integration cannot recover from workspace state {state}"
                )));
            }
        }
    }

    let recovered_candidate_workspace_id = state
        .state_store
        .dedicated_session(&thread_id)?
        .filter(|session| {
            matches!(
                session.state.as_str(),
                "frozen"
                    | "verifying"
                    | "qualifying"
                    | "publish_ready"
                    | "publishing"
                    | "discarding"
                    | "terminal"
            ) && session.candidate_snapshot_hash.is_some()
        })
        .map(|session| session.workspace_id);
    if let Some(workspace_id) = recovered_candidate_workspace_id.as_deref()
        && state
            .state_store
            .execution_workspace(workspace_id)?
            .is_some_and(|workspace| {
                workspace.state == ryeos_app::runtime_db::WorkspaceState::Closed
            })
    {
        return finalize_recovered_hosted_candidate_disposition(
            state,
            &thread_id,
            launch_owner,
            &resume.project_authority,
            None,
        )
        .await;
    }

    // Provenance selection (pushed-head rebuild / live-fs / loud refusal)
    // happens inside; working dir + runtime registry then follow the
    // provenance so the resumed run resolves against the pinned overlay
    // engine when the original spawn was pushed-head.
    tracing::debug!(
        thread_id = %thread_id,
        recovery_stage = "workspace-reconstruction",
        "managed native recovery stage"
    );
    let retained_provenance = match live_provenance {
        Some(provenance) => Some(provenance),
        None => crate::execution::runner::retained_workspace_provenance_for_native_resume(
            state,
            &thread_id,
            launch_owner,
            &resume,
            preparation_owner,
        )?,
    };
    tracing::debug!(
        thread_id = %thread_id,
        recovery_stage = "workspace-reconstructed",
        "managed native recovery stage"
    );
    if recovered_candidate_workspace_id.is_some()
        && let Some(provenance) = retained_provenance.as_ref()
    {
        return finalize_recovered_hosted_candidate_disposition(
            state,
            &thread_id,
            launch_owner,
            &resume.project_authority,
            Some(provenance),
        )
        .await;
    }
    tracing::debug!(
        thread_id = %thread_id,
        recovery_stage = "sealed-request-reconstruction",
        "managed native recovery stage"
    );
    let params = crate::execution::runner::execution_params_from_sealed_root_request(
        state,
        &thread_id,
        &resume,
        sealed,
        retained_provenance,
    )?;
    tracing::debug!(
        thread_id = %thread_id,
        recovery_stage = "sealed-request-reconstructed",
        "managed native recovery stage"
    );
    let project_path = params.provenance.effective_path().to_path_buf();

    if !params.provenance.is_borrowed_child()
        && let Some(workspace) = params.provenance.workspace_lifeline()
    {
        preparation_owner.track_owned_workspace_lifeline(workspace)?;
    }

    tracing::debug!(
        thread_id = %thread_id,
        recovery_stage = "launch-preparation",
        "managed native recovery stage"
    );
    let result = run_claimed_thread_row(
        BuildAndLaunchParams {
            state,
            lifecycle_authority: resume.lifecycle_authority,
            launch_timings: None,
            runtime_ref: resume.runtime_ref.as_deref(),
            acting_principal: &params.acting_principal,
            handler_context: params.handler_context.as_ref(),
            resolved: &params.resolved,
            project_path: &project_path,
            provenance: &params.provenance,
            parameters: &params.parameters,
            metadata_required_secrets: &params.resolved.resolved_item.metadata.required_secrets,
            pre_minted_thread_id: None,
            initial_facets: Default::default(),
            // SAME thread, not a successor — no chain braid.
            previous_thread_id: None,
            parent_execution_context: None,
            effect_authority: launch_metadata.effect_authority.as_ref(),
            // Crash resume folds no new stimulus; it reloads its own checkpoint.
            suppress_stimulus: true,
            // Pin the captured authority verbatim (same as a machine relaunch).
            capability_policy: CapabilityPolicy::ExactPinned(resume.effective_caps.as_slice()),
            checkpoint_resume_mode: CheckpointResumeMode::SameThread,
            pre_pinned_checkpoint_authority: None,
            rearm_native_resume_budget_after_attach: false,
            launch_handoff: None,
        },
        thread,
    )
    .await;
    tracing::debug!(
        thread_id = %thread_id,
        recovery_stage = "launch-preparation-settled",
        succeeded = result.is_ok(),
        "managed native recovery stage"
    );
    drop(params);
    result
}

fn attached_identity_launch_blocker(
    state: &AppState,
    thread: &ryeos_app::state_store::ThreadDetail,
) -> anyhow::Result<Option<&'static str>> {
    if thread.runtime.stop_intent.is_some() {
        return Ok(Some("stop_requested"));
    }
    let Some(identity) = thread.runtime.process_identity.as_ref() else {
        return Ok(None);
    };
    use ryeos_app::process::IdentityLiveness;
    match ryeos_app::process::execution_group_liveness(identity) {
        IdentityLiveness::Alive => return Ok(Some("live_process")),
        IdentityLiveness::Unavailable => return Ok(Some("process_liveness_unavailable")),
        IdentityLiveness::DeadOrStale => {}
    }
    match ryeos_app::process::execution_liveness(identity) {
        IdentityLiveness::Alive => return Ok(Some("group_identity_lost")),
        IdentityLiveness::Unavailable => return Ok(Some("process_liveness_unavailable")),
        IdentityLiveness::DeadOrStale => {}
    }
    // A vanished same-boot group leader does not prove that every descendant
    // left the process group. Only startup's exact live-group teardown, which
    // compare-clears before collecting a launch intent, or a boot boundary may
    // remove the attachment. Generic launch paths must never bypass quarantine.
    match ryeos_app::process::execution_identity_is_current_boot(identity) {
        Ok(true) => return Ok(Some("same_boot_process_identity_quarantined")),
        Ok(false) => {}
        Err(_) => return Ok(Some("process_identity_boot_unavailable")),
    }
    if state
        .state_store
        .clear_thread_process_if_matches(&thread.thread_id, identity)?
    {
        Ok(None)
    } else {
        Ok(Some("process_identity_changed"))
    }
}

/// Every cause of an error, outermost first, joined by `: `. A typed error's
/// alternate formatting prints only its own message, so a failure that crosses
/// a typed boundary would otherwise be logged without its cause.
fn error_cause_chain(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        text.push_str(": ");
        text.push_str(&cause.to_string());
        source = cause.source();
    }
    text
}

/// Claim-guarded entry for a SAME-THREAD native-resume crash recovery (the
/// reconciler's `NativeResume` for a runtime-registry kind, e.g. graph). Claims
/// the launch lease (so only one launcher acts), skips a thread that already
/// reached a terminal status, then rebuilds + re-runs through the managed path.
/// The resume-attempt budget is enforced upstream by `reconcile::decide_resume`.
pub async fn launch_existing_native_resume(
    state: AppState,
    thread_id: &str,
) -> Result<SuccessorLaunchOutcome, BuildAndLaunchError> {
    launch_existing_native_resume_with_claim(state, thread_id, None).await
}

/// Persist ownership of a managed same-thread resume and enqueue its terminal
/// runtime work. The returned `Enqueued` boundary is safe for startup readiness:
/// the detached future owns the SQLite claim before this function returns.
pub fn prepare_and_spawn_existing_native_resume_recovery(
    state: AppState,
    thread_id: &str,
) -> Result<RecoveryLaunchOutcome, BuildAndLaunchError> {
    let claim = match ThreadLaunchClaim::acquire(&state, thread_id)? {
        ThreadLaunchClaimOutcome::Claimed(claim) => *claim,
        ThreadLaunchClaimOutcome::AlreadyClaimed => {
            return Ok(RecoveryLaunchOutcome::Skipped("already_claimed"));
        }
    };
    let thread_id = thread_id.to_string();
    let state_tasks = state.state_tasks.clone();
    if state_tasks.spawn(async move {
        if !ryeos_app::recovery_execution_gate::wait_if_armed().await {
            return;
        }
        let launch_state = state.clone();
        match launch_existing_native_resume_with_claim(state, &thread_id, Some(claim)).await {
            Ok(SuccessorLaunchOutcome::Launched(_)) => {}
            Ok(SuccessorLaunchOutcome::Skipped(reason)) => tracing::debug!(
                thread_id = %thread_id,
                reason,
                "prepared managed native resume skipped"
            ),
            Err(error)
                if !launch_state
                    .state_store
                    .process_attachment_admission_is_open() =>
            {
                tracing::info!(
                    thread_id = %thread_id,
                    error = %error,
                    "prepared managed native resume interrupted by daemon shutdown; row retained"
                )
            }
            Err(error) => tracing::error!(
                thread_id = %thread_id,
                error = %error_cause_chain(&error),
                "prepared managed native resume failed"
            ),
        }
    })
    .is_err()
    {
        // Shutdown closed the tracker. The future was dropped unrun, and
        // dropping it released the launch claim it owned, so the row is as
        // if never launched and the next start recovers it.
        return Ok(RecoveryLaunchOutcome::Skipped("admission_closed"));
    }
    Ok(RecoveryLaunchOutcome::Enqueued)
}

/// Enqueue the first launch of a fresh root whose atomic birth committed before
/// its process attached. This consumes the sealed admitted request and never
/// sets checkpoint-resume semantics because the item has not executed yet.
pub fn prepare_and_spawn_admitted_root_recovery(
    state: AppState,
    thread_id: &str,
) -> Result<RecoveryLaunchOutcome, BuildAndLaunchError> {
    let claim = match ThreadLaunchClaim::acquire(&state, thread_id)? {
        ThreadLaunchClaimOutcome::Claimed(claim) => *claim,
        ThreadLaunchClaimOutcome::AlreadyClaimed => {
            return Ok(RecoveryLaunchOutcome::Skipped("already_claimed"));
        }
    };
    let thread_id = thread_id.to_string();
    let state_tasks = state.state_tasks.clone();
    if state_tasks.spawn(async move {
        if !ryeos_app::recovery_execution_gate::wait_if_armed().await {
            return;
        }
        let launch_owner = match claim.canonical_owner() {
            Ok(owner) => owner,
            Err(error) => {
                tracing::error!(thread_id = %thread_id, %error, "serialize admitted-root recovery owner");
                return;
            }
        };
        let launch_state = state.clone();
        let launch_result = launch_admitted_root_with_claim(state, &thread_id, claim).await;
        match launch_result {
            Ok(SuccessorLaunchOutcome::Launched(_)) => {}
            Ok(SuccessorLaunchOutcome::Skipped(reason)) => tracing::debug!(
                thread_id = %thread_id,
                reason,
                "prepared admitted-root recovery skipped"
            ),
            Err(error) if error.retryable_launch_interruption() => tracing::warn!(
                thread_id = %thread_id,
                error = %error,
                "prepared admitted-root recovery hit a transient interruption; retaining created admission"
            ),
            Err(error) => {
                tracing::error!(
                    thread_id = %thread_id,
                    error = %error,
                    "prepared admitted-root recovery is permanently invalid; finalizing"
                );
                if let Err(finalize_error) = launch_state.threads.finalize_if_nonterminal_owned(
                    &ThreadFinalizeParams {
                        thread_id: thread_id.clone(),
                        status: "failed".to_string(),
                        outcome_code: Some("admitted_root_recovery_invalid".to_string()),
                        result: None,
                        error: Some(json!({
                            "code": "admitted_root_recovery_invalid",
                            "message": error.to_string(),
                        })),
                        metadata: None,
                        artifacts: Vec::new(),
                        final_cost: None,
                        summary_json: None,
                    },
                    &launch_owner,
                ) {
                    tracing::error!(
                        thread_id = %thread_id,
                        error = %finalize_error,
                        "failed to settle invalid admitted-root recovery"
                    );
                }
            }
        }
    })
    .is_err()
    {
        // Shutdown closed the tracker. The future was dropped unrun, and
        // dropping it released the launch claim it owned, so the row is as
        // if never launched and the next start recovers it.
        return Ok(RecoveryLaunchOutcome::Skipped("admission_closed"));
    }
    Ok(RecoveryLaunchOutcome::Enqueued)
}

async fn launch_admitted_root_with_claim(
    state: AppState,
    thread_id: &str,
    claim: ThreadLaunchClaim,
) -> Result<SuccessorLaunchOutcome, BuildAndLaunchError> {
    let launch_owner = claim
        .canonical_owner()
        .map_err(BuildAndLaunchError::Internal)?;
    let thread = state
        .threads
        .get_thread(thread_id)?
        .ok_or_else(|| anyhow::anyhow!("admitted root not found: {thread_id}"))?;
    if thread.status != ryeos_state::objects::ThreadStatus::Created.as_str()
        || thread.upstream_thread_id.is_some()
    {
        return Ok(SuccessorLaunchOutcome::Skipped("not_fresh_created_root"));
    }
    if let Some(reason) = attached_identity_launch_blocker(&state, &thread)? {
        return Ok(SuccessorLaunchOutcome::Skipped(reason));
    }
    let metadata = state
        .state_store
        .get_launch_metadata(thread_id)?
        .ok_or_else(|| anyhow::anyhow!("admitted root {thread_id} has no launch metadata"))?;
    let resume = metadata
        .resume_context
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("admitted root {thread_id} has no resume authority"))?;
    let sealed = metadata.sealed_root_request.as_ref().ok_or_else(|| {
        anyhow::anyhow!("admitted root {thread_id} has no sealed admitted request")
    })?;
    let execution = crate::execution::runner::execution_params_from_sealed_root_request(
        &state, thread_id, resume, sealed, None,
    )?;
    let project_path = execution.provenance.effective_path().to_path_buf();
    let chain_root_id = thread.chain_root_id.clone();
    let result = run_claimed_thread_row(
        BuildAndLaunchParams {
            state: &state,
            lifecycle_authority: resume.lifecycle_authority,
            launch_timings: None,
            runtime_ref: resume.runtime_ref.as_deref(),
            acting_principal: &execution.acting_principal,
            handler_context: execution.handler_context.as_ref(),
            resolved: &execution.resolved,
            project_path: &project_path,
            provenance: &execution.provenance,
            parameters: &execution.parameters,
            metadata_required_secrets: &execution.resolved.resolved_item.metadata.required_secrets,
            pre_minted_thread_id: None,
            initial_facets: Default::default(),
            previous_thread_id: None,
            parent_execution_context: None,
            effect_authority: metadata.effect_authority.as_ref(),
            suppress_stimulus: false,
            capability_policy: CapabilityPolicy::ExactPinned(resume.effective_caps.as_slice()),
            checkpoint_resume_mode: CheckpointResumeMode::None,
            pre_pinned_checkpoint_authority: None,
            rearm_native_resume_budget_after_attach: false,
            launch_handoff: None,
        },
        thread,
    )
    .await;
    match result {
        Ok(native) => Ok(SuccessorLaunchOutcome::Launched(native)),
        Err(error) => Err(settle_claimed_launch_failure(
            &state,
            thread_id,
            &chain_root_id,
            &launch_owner,
            error,
            "admitted root launch",
        )),
    }
}

async fn launch_existing_native_resume_with_claim(
    state: AppState,
    thread_id: &str,
    prepared_claim: Option<ThreadLaunchClaim>,
) -> Result<SuccessorLaunchOutcome, BuildAndLaunchError> {
    let claim = match prepared_claim {
        Some(claim) => claim,
        None => match ThreadLaunchClaim::acquire(&state, thread_id)? {
            ThreadLaunchClaimOutcome::Claimed(claim) => *claim,
            ThreadLaunchClaimOutcome::AlreadyClaimed => {
                return Ok(SuccessorLaunchOutcome::Skipped("already_claimed"));
            }
        },
    };
    let launch_owner = claim
        .canonical_owner()
        .map_err(BuildAndLaunchError::Internal)?;

    let thread = match state.threads.get_thread(thread_id) {
        Ok(Some(t)) => t,
        Ok(None) => {
            return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                "native resume: thread not found: {thread_id}"
            )));
        }
        Err(e) => return Err(e.into()),
    };

    // A terminal thread is already done (a duplicate trigger or a stale-lease
    // reclaim of a settled row) — release and skip without finalizing. A
    // non-terminal (crashed `running`/`created`) row is the resume target.
    if ryeos_state::objects::ThreadStatus::from_str_lossy(&thread.status)
        .is_some_and(|s| s.is_terminal())
    {
        return Ok(SuccessorLaunchOutcome::Skipped("terminal"));
    }

    // Any attached identity blocks or is exact-cleared before relaunch,
    // regardless of lifecycle status (`created` can already be attached).
    if let Some(reason) = attached_identity_launch_blocker(&state, &thread)? {
        return Ok(SuccessorLaunchOutcome::Skipped(reason));
    }

    // Capture the chain root BEFORE `thread` moves into the launcher: a native-
    // resume target can itself be a follow child, and a failed relaunch finalizes it
    // (flipping the awaiting waiter to `ready`) — so the parent must be kicked here
    // too, not left for the next restart.
    let child_chain_root_id = thread.chain_root_id.clone();
    let result = launch_claimed_native_resume(&state, thread, &launch_owner, None).await;

    match result {
        Ok(native) => Ok(SuccessorLaunchOutcome::Launched(native)),
        Err(e) => {
            if let Err(cleanup_error) = finalize_failed_and_kick_follow(
                &state,
                thread_id,
                &child_chain_root_id,
                &launch_owner,
                json!({ "error": e.to_string() }),
            ) {
                return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "native resume launch failed: {e}; terminal cleanup also failed: \
                     {cleanup_error}"
                )));
            }
            Err(e)
        }
    }
}

/// Inner half of a follow-child launch (claim held): rebuild the execution from
/// the child's seeded launch identity and run the FRESH child row through the
/// managed runtime path (which builds the `LaunchEnvelope` the runtime needs —
/// `spawn_item` cannot). Mirrors `launch_claimed_native_resume`, but the child is
/// a FRESH root launch, not a resume: it injects its opening stimulus
/// (`suppress_stimulus = false`) and is not a checkpoint resume. It is its own
/// chain root, so `previous_thread_id` is `None`. For an unlaunched follow-child
/// row ONLY, the seeded `ResumeContext.effective_caps` carries the PARENT's
/// effective caps (the bounding authority for `FollowChildHybrid`), not the
/// child's own — `run_claimed_thread_row` overwrites launch metadata with the
/// child's actual composed caps once policy resolution succeeds.
async fn launch_claimed_follow_child(
    state: &AppState,
    thread: ryeos_app::state_store::ThreadDetail,
    provenance_override: Option<ryeos_app::execution_provenance::ExecutionProvenance>,
    parent_context: Option<crate::dispatch::ParentExecutionContext>,
    launch_handoff: Option<&LaunchHandoff>,
    prepared_child: Option<PreparedFollowChildLaunch>,
) -> Result<NativeLaunchResult, BuildAndLaunchError> {
    let thread_id = thread.thread_id.clone();
    // A follow child is a FRESH ROOT: no upstream braid, its own chain root.
    // Reject a continuation-shaped row (a sign the caller created it wrong).
    if thread.upstream_thread_id.is_some() {
        return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
            "follow child {thread_id} must be a fresh root but has upstream {:?}",
            thread.upstream_thread_id
        )));
    }
    if thread.chain_root_id != thread.thread_id {
        return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
            "follow child {thread_id} must be its own chain root (chain_root = {})",
            thread.chain_root_id
        )));
    }
    let metadata = state
        .state_store
        .get_launch_metadata(&thread_id)?
        .ok_or_else(|| {
            anyhow::anyhow!("follow child: {thread_id} has no seeded launch identity")
        })?;
    let sealed_origin_chain = metadata
        .resume_context
        .as_ref()
        .and_then(|resume| resume.evaluator_origin_chain.clone());
    let persisted_parent_context =
        metadata
            .follow_parent_context
            .map(|p| crate::dispatch::ParentExecutionContext {
                parent_thread_id: p.parent_thread_id,
                hard_limits: p.hard_limits,
                depth: p.depth,
                accounting_scope: p.accounting_scope,
                thread_ceiling: p.thread_ceiling,
                evaluator_origin_chain: sealed_origin_chain,
                hook_owned: false,
            });
    let sealed_root_request = metadata.sealed_root_request.ok_or_else(|| {
        anyhow::anyhow!("follow child: {thread_id} has no sealed root execution request")
    })?;
    let identity = metadata.resume_context.ok_or_else(|| {
        anyhow::anyhow!("follow child: {thread_id} has no seeded launch identity")
    })?;
    let (params, parent_context, prepared_authority, launch_audit) = match prepared_child {
        Some(prepared) => {
            if prepared.thread_id != thread_id {
                return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "precomputed child authority names {}, not persisted child {thread_id}",
                    prepared.thread_id
                )));
            }
            if prepared.resume_context != identity {
                return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "precomputed child authority does not match persisted launch identity"
                )));
            }
            let launch_audit = prepared.launch_audit;
            (
                prepared.execution,
                prepared.parent_context,
                Some(prepared.authority),
                launch_audit,
            )
        }
        None => {
            let parent_context = parent_context.or(persisted_parent_context).ok_or_else(|| {
                anyhow::anyhow!("follow child: {thread_id} has no persisted parent context")
            })?;
            // Recovery reconstructs the exact admitted root identity from
            // the sealed request. A live caller may still override only the
            // borrowed workspace provenance.
            let params = crate::execution::runner::execution_params_from_sealed_root_request(
                state,
                &thread_id,
                &identity,
                &sealed_root_request,
                provenance_override,
            )?;
            (
                params,
                parent_context,
                None,
                LaunchAuditDisposition::AppendForAttempt,
            )
        }
    };
    // Working dir + runtime registry follow the FINAL provenance (post-
    // override), so the hot path runs in the parent's workspace with the
    // parent's request engine.
    let project_path = params.provenance.effective_path().to_path_buf();

    let parent_effective_caps = identity.parent_delegation_caps.as_deref().ok_or_else(|| {
        anyhow::anyhow!("follow child {thread_id} has no parent delegation authority")
    })?;

    let launch_params = BuildAndLaunchParams {
        state,
        lifecycle_authority: identity.lifecycle_authority,
        launch_timings: None,
        runtime_ref: identity.runtime_ref.as_deref(),
        acting_principal: &params.acting_principal,
        handler_context: params.handler_context.as_ref(),
        resolved: &params.resolved,
        project_path: &project_path,
        provenance: &params.provenance,
        parameters: &params.parameters,
        metadata_required_secrets: &params.resolved.resolved_item.metadata.required_secrets,
        pre_minted_thread_id: None,
        initial_facets: Default::default(),
        // A follow child is its OWN root chain, never a continuation braid.
        previous_thread_id: None,
        // A fresh launch injects its opening stimulus.
        suppress_stimulus: false,
        // Source-aware bounding against the parent: child-declared grants are
        // bounded against the parent's effective caps; the child keeps its own
        // manifest runtime authority.
        capability_policy: CapabilityPolicy::FollowChildHybrid {
            parent_effective_caps,
        },
        // Fresh launch, not a checkpoint resume.
        checkpoint_resume_mode: CheckpointResumeMode::None,
        pre_pinned_checkpoint_authority: None,
        rearm_native_resume_budget_after_attach: false,
        // Clamp the child to the parent's hard limits + launch at parent depth
        // + 1 on the hot path; reconcile reconstructs the persisted parent
        // execution context below rather than silently granting root limits.
        parent_execution_context: Some(&parent_context),
        effect_authority: metadata.effect_authority.as_ref(),
        launch_handoff,
    };
    let canonical_ref = params.resolved.item_ref.clone();
    // The admission chain is the caller's live project's, never a pinned
    // generation's snapshot directory.
    let admission_project = params.provenance.original_project_path().to_path_buf();
    // Each run future holds the rebuilt launch envelope and the managed
    // runtime attachment across its awaits; heap-allocate it so the two arms
    // are not both reserved inline in this frame.
    let outcome = match prepared_authority {
        Some(authority) => {
            Box::pin(run_claimed_thread_row_with_authority(
                launch_params,
                thread,
                authority,
                launch_audit,
            ))
            .await
        }
        None => Box::pin(run_claimed_thread_row(launch_params, thread)).await,
    };
    // A follow or detached child never passes `build_and_launch`, so its
    // refusal is recorded here, on the same project admission chain and under
    // the same stage mapping. It names the child's thread and is recorded once
    // per child: a re-drive of the same child appends nothing.
    if let Err(error) = &outcome
        && follow_child_error_is_a_refusal(error)
    {
        let (stage, reason_code) = admission_stage_for(error);
        if let Err(emission) = ryeos_app::admission_events::append_admission_refused(
            &state.state_store,
            ryeos_app::admission_events::AdmissionRefused {
                project_path: &admission_project,
                canonical_ref: &canonical_ref,
                stage,
                reason_code: &reason_code,
                detail: &error.to_string(),
                acting_principal: &params.acting_principal,
                thread_id: Some(&thread_id),
            },
        ) {
            tracing::warn!(
                error = %emission,
                child = %thread_id,
                "follow-child admission evidence emission failed; launch outcome unaffected"
            );
        }
    }
    outcome
}

/// Claim-guarded entry to launch a pre-created, pre-seeded follow CHILD row
/// through the managed runtime path. Reconcile uses this unacknowledged form;
/// live child creation uses [`launch_prepared_follow_child`] and waits for its
/// explicit spawn-task handoff while the runtime continues detached.
/// Idempotent + crash-safe like `launch_existing_native_resume`: claims the lease
/// (a dead launcher's claim is reclaimable), skips a terminal or live-process row,
/// and finalizes on a pre-run defect.
pub async fn launch_follow_child(
    state: AppState,
    child_id: &str,
    provenance_override: Option<ryeos_app::execution_provenance::ExecutionProvenance>,
    // Parent execution ceiling, built from the parent's live callback cap on the
    // hot launch so the child is clamped to the parent's hard limits and launched
    // at parent depth + 1 — the same context a normal callback-dispatched child
    // gets. `None` on a reconcile relaunch (like `provenance_override`): the
    // persisted parent context recorded at birth is used instead; a child without
    // one is refused.
    parent_context: Option<crate::dispatch::ParentExecutionContext>,
) -> Result<SuccessorLaunchOutcome, BuildAndLaunchError> {
    launch_follow_child_with_claim(
        state,
        child_id,
        provenance_override,
        parent_context,
        None,
        None,
        None,
    )
    .await
}

/// Launch a just-created child with the exact authority prepared before birth.
/// The handoff is published only after the runtime spawn task owns that
/// authority and its secret values.
pub async fn launch_prepared_follow_child(
    state: AppState,
    child_id: &str,
    prepared: PreparedFollowChildLaunch,
    launch_handoff: &LaunchHandoff,
) -> Result<SuccessorLaunchOutcome, BuildAndLaunchError> {
    let result = launch_follow_child_with_claim(
        state,
        child_id,
        None,
        None,
        Some(launch_handoff),
        Some(prepared),
        None,
    )
    .await;
    match &result {
        Err(BuildAndLaunchError::LaunchPreparation(error)) => {
            launch_handoff.publish_dispatch_failure(error.as_ref())
        }
        Err(error) => {
            launch_handoff.publish_failure("child_launch_failed", error.to_string(), 500, false)
        }
        Ok(SuccessorLaunchOutcome::Skipped(reason)) if launch_handoff.is_pending() => {
            launch_handoff.publish_failure(
                "child_launch_not_handed_off",
                format!("child launch skipped: {reason}"),
                409,
                true,
            );
        }
        Ok(_) => {}
    }
    result
}

/// Persist ownership of a stranded follow child and enqueue the reconcile-parity
/// launch (captured provenance and parent execution context, no live overrides).
pub fn prepare_and_spawn_follow_child_recovery(
    state: AppState,
    child_id: &str,
) -> Result<RecoveryLaunchOutcome, BuildAndLaunchError> {
    prepare_and_spawn_follow_child(state, child_id, None, None)
}

/// Claim and detach a follow-child launch while preserving any live borrowed
/// provenance and parent ceiling. This is the durable handoff used by both the
/// callback hot path and the no-override recovery wrapper above.
pub fn prepare_and_spawn_follow_child(
    state: AppState,
    child_id: &str,
    provenance_override: Option<ryeos_app::execution_provenance::ExecutionProvenance>,
    parent_context: Option<crate::dispatch::ParentExecutionContext>,
) -> Result<RecoveryLaunchOutcome, BuildAndLaunchError> {
    let claim = match ThreadLaunchClaim::acquire(&state, child_id)? {
        ThreadLaunchClaimOutcome::Claimed(claim) => *claim,
        ThreadLaunchClaimOutcome::AlreadyClaimed => {
            return Ok(RecoveryLaunchOutcome::Skipped("already_claimed"));
        }
    };
    let child_id = child_id.to_string();
    // The launch future is built on this worker's stack before the task takes
    // it; its claim-and-run state machine is boxed so that build costs a
    // pointer here rather than the whole follow-child launch.
    let state_tasks = state.state_tasks.clone();
    if state_tasks
        .spawn(async move {
            if !ryeos_app::recovery_execution_gate::wait_if_armed().await {
                return;
            }
            match Box::pin(launch_follow_child_with_claim(
                state,
                &child_id,
                provenance_override,
                parent_context,
                None,
                None,
                Some(claim),
            ))
            .await
            {
                Ok(SuccessorLaunchOutcome::Launched(_)) => {}
                Ok(SuccessorLaunchOutcome::Skipped(reason)) => tracing::debug!(
                    child_thread_id = %child_id,
                    reason,
                    "prepared follow-child recovery skipped"
                ),
                Err(error) => tracing::error!(
                    child_thread_id = %child_id,
                    error = %error,
                    "prepared follow-child recovery failed"
                ),
            }
        })
        .is_err()
    {
        // Shutdown closed the tracker. The future was dropped unrun, and
        // dropping it released the launch claim it owned, so the row is as
        // if never launched and the next start recovers it.
        return Ok(RecoveryLaunchOutcome::Skipped("admission_closed"));
    }
    Ok(RecoveryLaunchOutcome::Enqueued)
}

async fn launch_follow_child_with_claim(
    state: AppState,
    child_id: &str,
    provenance_override: Option<ryeos_app::execution_provenance::ExecutionProvenance>,
    parent_context: Option<crate::dispatch::ParentExecutionContext>,
    launch_handoff: Option<&LaunchHandoff>,
    prepared_child: Option<PreparedFollowChildLaunch>,
    prepared_claim: Option<ThreadLaunchClaim>,
) -> Result<SuccessorLaunchOutcome, BuildAndLaunchError> {
    let claim = match prepared_claim {
        Some(claim) => claim,
        None => match ThreadLaunchClaim::acquire(&state, child_id)? {
            ThreadLaunchClaimOutcome::Claimed(claim) => *claim,
            ThreadLaunchClaimOutcome::AlreadyClaimed => {
                return Ok(SuccessorLaunchOutcome::Skipped("already_claimed"));
            }
        },
    };
    let launch_owner = claim
        .canonical_owner()
        .map_err(BuildAndLaunchError::Internal)?;

    let thread = match state.threads.get_thread(child_id) {
        Ok(Some(t)) => t,
        Ok(None) => {
            return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                "follow child: thread not found: {child_id}"
            )));
        }
        Err(e) => return Err(e.into()),
    };

    // Cancellation tombstones are checked after claiming, so admission and an
    // ancestor cancel cannot race into a spawn. Finalize this never-launched row
    // with the cause the durable facts give — a halt of its cohort by the
    // shared spend budget, or an ancestor cancel — and wake its own follow
    // chain immediately. A halt that tombstoned this row while this launch held
    // its claim left the row to this launcher.
    if state
        .state_store
        .launch_window_is_cancelled(&thread.chain_root_id)?
    {
        let chain_root = thread.chain_root_id.clone();
        let cause = ryeos_app::cascade::tombstone_cause(&state, &thread)?;
        ryeos_app::cascade::finalize_tombstoned_launch(
            &state,
            &thread.thread_id,
            &launch_owner,
            cause,
        )?;
        state.state_store.discard_window_member(&chain_root)?;
        kick_launch_window_after_discard(&state);
        kick_follow_resume_if_ready(&state, &chain_root);
        return Ok(SuccessorLaunchOutcome::Skipped("cancelled"));
    }

    // A terminal row is already done (a duplicate trigger or a stale-lease reclaim
    // of a settled child) — release and skip without finalizing.
    if ryeos_state::objects::ThreadStatus::from_str_lossy(&thread.status)
        .is_some_and(|s| s.is_terminal())
    {
        return Ok(SuccessorLaunchOutcome::Skipped("terminal"));
    }

    // Exact process identity supersedes the old pgid-only liveness check and
    // covers the created-but-already-attached launch window as well.
    if let Some(reason) = attached_identity_launch_blocker(&state, &thread)? {
        return Ok(SuccessorLaunchOutcome::Skipped(reason));
    }

    // This entry point owns only the never-launched created-root window. Once a
    // child has started, ordinary native-resume recovery owns it; replaying the
    // opening stimulus here would turn a crash resume into a second fresh run.
    if thread.status != ryeos_state::objects::ThreadStatus::Created.as_str() {
        return Ok(SuccessorLaunchOutcome::Skipped("already_started"));
    }

    // The prepare-and-run state machine carries the child's whole admitted
    // authority, envelope and managed-runtime launch across its awaits; it
    // lives on the heap so building it inside a runtime worker never costs
    // that worker's stack.
    #[cfg(feature = "test-support")]
    let planted_refusal = super::fault_injection::take(super::fault_injection::Site::FollowLaunch)
        .is_some()
        .then(|| {
            BuildAndLaunchError::LaunchPreparation(Box::new(
                DispatchError::LaunchPreparationFailed {
                    code: "follow_launch_planted_refusal".to_owned(),
                    message: "a test seam refused this follow child's launch".to_owned(),
                    classification: "configuration".to_owned(),
                    binding: None,
                    details: Box::new(std::collections::BTreeMap::new()),
                },
            ))
        });
    #[cfg(not(feature = "test-support"))]
    let planted_refusal: Option<BuildAndLaunchError> = None;
    let result = match planted_refusal {
        Some(refusal) => Err(refusal),
        None => {
            Box::pin(launch_claimed_follow_child(
                &state,
                thread,
                provenance_override,
                parent_context,
                launch_handoff,
                prepared_child,
            ))
            .await
        }
    };

    match result {
        Ok(native) => Ok(SuccessorLaunchOutcome::Launched(native)),
        // The child is its own chain root, so its id is the chain root the
        // follow waiter keys on.
        Err(error) => Err(settle_claimed_launch_failure(
            &state,
            child_id,
            child_id,
            &launch_owner,
            error,
            "follow-child launch",
        )),
    }
}

/// Settle a claimed `created` row whose launch failed before it ran, and
/// return the failure to report.
///
/// A node capability report that could not be read just now leaves the row
/// `created` and untouched: its recovery owner re-drives it (the periodic
/// follow reconciler for a follow child, recovery for an admitted root).
/// Any other failure, other transient ones included, finalizes the
/// row failed and wakes the launch window and any follow parent waiting on
/// `chain_root_id`, so a parent resumes live rather than at the next
/// restart.
fn settle_claimed_launch_failure(
    state: &AppState,
    thread_id: &str,
    chain_root_id: &str,
    launch_owner: &str,
    error: BuildAndLaunchError,
    launch: &str,
) -> BuildAndLaunchError {
    if error.node_report_unreadable() {
        return error;
    }
    // A launch refused while it was being prepared leaves the typed failure
    // a claimed root's refusal leaves (`launch_refusal_failure`), so a
    // waiting follow parent reads the refusal's own code from its child.
    let stored = match &error {
        BuildAndLaunchError::LaunchPreparation(dispatch_error) => {
            launch_refusal_failure(thread_id, dispatch_error.as_ref())
        }
        _ => json!({ "error": error.to_string() }),
    };
    match finalize_failed_and_kick_follow(state, thread_id, chain_root_id, launch_owner, stored) {
        Ok(()) => error,
        Err(cleanup_error) => BuildAndLaunchError::Internal(anyhow::anyhow!(
            "{launch} failed: {error}; terminal cleanup also failed: {cleanup_error}"
        )),
    }
}

/// Finalize a thread as failed on a pre-run / relaunch defect, then wake any follow
/// parent waiting on its chain. A no-op kick for non-follow threads. Used by EVERY
/// launch error path that can finalize a follow child (fresh follow-child launch,
/// native-resume relaunch) so a child that dies during (re)launch never leaves its
/// parent suspended until the next restart. Pass `child_chain_root_id` captured
/// BEFORE the `ThreadDetail` is moved into the launcher.
pub fn finalize_failed_and_kick_follow(
    state: &AppState,
    thread_id: &str,
    child_chain_root_id: &str,
    launch_owner: &str,
    error: Value,
) -> anyhow::Result<()> {
    let outcome = crate::dispatch::finalize_method_thread_if_needed(
        state,
        thread_id,
        launch_owner,
        "failed",
        Some(error),
    )?;
    if outcome != crate::dispatch::MethodFinalizeOutcome::PreservedForShutdown {
        kick_launch_window_for_terminal(state, child_chain_root_id);
        kick_follow_resume_if_ready(state, child_chain_root_id);
    }
    Ok(())
}

static GLOBAL_LIVE_FANOUT_LIMIT: std::sync::OnceLock<Option<u32>> = std::sync::OnceLock::new();

/// Arm the node-wide ceiling on launched-and-live window members across ALL
/// fanouts — the cross-project load valve. The daemon arms it once at boot
/// from the mandatory node-signed execution policy. The unarmed state exists
/// only before boot publication; current policy rejects a zero ceiling.
pub fn arm_global_live_fanout_limit(limit: Option<u32>) {
    let _ = GLOBAL_LIVE_FANOUT_LIMIT.set(limit.filter(|n| *n > 0));
}

pub(crate) fn global_live_fanout_limit() -> Option<u32> {
    GLOBAL_LIVE_FANOUT_LIMIT.get().copied().flatten()
}

/// Launch a window-admitted child on the reconcile-parity path. Preparation
/// persists the claim before detaching, so releasing/admitting a window member
/// never leaves only an unclaimed in-memory spawn request behind.
pub(crate) fn launch_admitted_window_member(state: &AppState, child_thread_id: &str) {
    match prepare_and_spawn_follow_child_recovery(state.clone(), child_thread_id) {
        Ok(RecoveryLaunchOutcome::Enqueued) => {}
        Ok(RecoveryLaunchOutcome::Skipped(reason)) => tracing::debug!(
            child_thread_id,
            reason,
            "window-admitted child launch skipped"
        ),
        Err(error) => tracing::error!(
            child_thread_id,
            error = %error,
            "window-admitted child launch preparation failed"
        ),
    }
}

/// Release the window row of a member whose chain settled at `tip`. A member
/// refused by the shared spend budget halts its window in the same store step
/// (see `launch_window_release_halting`); any other member is a plain
/// release. Returns the halted window's tombstoned members and the members
/// admitted into the freed capacity.
fn release_settled_window_member(
    state: &AppState,
    chain_root_id: &str,
    tip: &ryeos_app::state_store::ThreadDetail,
    now_ms: i64,
) -> anyhow::Result<ryeos_app::runtime_db::LaunchWindowHalt> {
    if ryeos_app::cascade::tip_refused_by_shared_budget(state, tip)? {
        return state.state_store.launch_window_release_halting(
            chain_root_id,
            global_live_fanout_limit(),
            now_ms,
        );
    }
    Ok(ryeos_app::runtime_db::LaunchWindowHalt {
        cancelled: Vec::new(),
        admitted: state.state_store.launch_window_release(
            chain_root_id,
            global_live_fanout_limit(),
            now_ms,
        )?,
    })
}

/// Settle the members a halting release tombstoned and wake the following
/// parent once its whole cohort is terminal. Running siblings are untouched.
/// The halt is already durable, so a crash before this runs, or an error from
/// it, strands nothing: the startup and periodic tombstoned-member repair
/// (`ryeos_app::cascade::repair_cancelled_window_members`) settles the same
/// members with the budget-exhausted cause it reads back from the ledger.
fn settle_halted_window_members(
    state: &AppState,
    halted_by: &str,
    cancelled: &[String],
) -> anyhow::Result<()> {
    if cancelled.is_empty() {
        return Ok(());
    }
    tracing::info!(
        halted_by,
        cancelled = cancelled.len(),
        "shared spend budget refused a launch-window member — halting its window",
    );
    // The halt is durable and its members are still `created`: a crash here
    // leaves exactly the tombstoned, unsettled members recovery must settle.
    #[cfg(feature = "crash-qualification-test-support")]
    reach_launch_window_halt_crash_cut();
    let settled = ryeos_app::cascade::settle_budget_halted_members(state, cancelled)?;
    for chain_root_id in &settled {
        kick_follow_resume_if_ready(state, chain_root_id);
    }
    Ok(())
}

/// Park the settling thread forever at the halted-but-unsettled boundary when
/// the qualification environment selects it, after announcing it on stderr.
/// The harness SIGKILLs the daemon there, so the halted members are never
/// settled by the release that halted them.
#[cfg(feature = "crash-qualification-test-support")]
fn reach_launch_window_halt_crash_cut() {
    const BOUNDARY: &str = "halted_unsettled";
    let selected = std::env::var_os(ryeos_app::env_contract::LAUNCH_WINDOW_HALT_TEST_CUT_ENV);
    if selected.as_deref() != Some(OsStr::new(BOUNDARY)) {
        return;
    }
    eprintln!(
        "{}launch_window_halt:{BOUNDARY}",
        ryeos_app::env_contract::TEST_CRASH_CUT_REACHED_PREFIX
    );
    loop {
        std::thread::park();
    }
}

/// Release a launch-window slot when a member CHAIN reaches a hard terminal
/// and launch the queued members admitted in its place. `thread_continued`
/// keeps the slot. Called from every live finalize seam (alongside
/// `kick_follow_resume_if_ready`); a chain holding no window row is the
/// common case and returns immediately.
pub fn kick_launch_window_for_terminal(state: &AppState, chain_root_id: &str) {
    match state.state_store.launch_window_is_member(chain_root_id) {
        Ok(true) => {}
        Ok(false) => return,
        Err(e) => {
            tracing::warn!(chain_root_id, error = %e, "launch-window membership check failed");
            return;
        }
    }
    let tip = match ryeos_app::cascade::chain_hard_terminal_tip(state, chain_root_id) {
        Ok(Some(tip)) => tip,
        Ok(None) => return,
        Err(e) => {
            tracing::warn!(chain_root_id, error = %e, "launch-window terminal check failed");
            return;
        }
    };
    match release_settled_window_member(
        state,
        chain_root_id,
        &tip,
        lillux::time::timestamp_millis(),
    ) {
        Ok(release) => {
            if let Err(e) = settle_halted_window_members(state, chain_root_id, &release.cancelled) {
                tracing::warn!(chain_root_id, error = %e, "settling halted launch-window members failed");
            }
            for id in release.admitted {
                tracing::info!(
                    child_thread_id = %id,
                    freed_by = %chain_root_id,
                    "launch-window slot freed — launching queued member",
                );
                launch_admitted_window_member(state, &id);
            }
        }
        Err(e) => {
            tracing::warn!(chain_root_id, error = %e, "launch-window release failed");
        }
    }
}

/// Refill globally available launch-window capacity after cancellation removed
/// a queued or admitted-but-unspawned member directly. Unlike terminal release,
/// the canceled row no longer exists to identify a source window; global FIFO
/// selection is therefore the only complete wakeup boundary.
pub fn kick_launch_window_after_discard(state: &AppState) {
    match state
        .state_store
        .launch_window_admit_global(global_live_fanout_limit(), lillux::time::timestamp_millis())
    {
        Ok(admitted) => {
            for id in admitted {
                tracing::info!(
                    child_thread_id = %id,
                    "discarded launch-window member freed capacity — launching queued member",
                );
                launch_admitted_window_member(state, &id);
            }
        }
        Err(error) => {
            tracing::warn!(error = %error, "launch-window admission after discard failed");
        }
    }
}

/// Startup/maintenance sweep for launch windows: release members whose
/// chain settled without a kick landing (the crash window), then admit and
/// launch queued members up to each window's width and the global ceiling.
/// Idempotent — every launch is claim-guarded, so a double-drive is a
/// benign skip. Run post-listener (launched runtimes call back immediately).
pub fn sweep_launch_windows(state: &AppState) {
    let now_ms = lillux::time::timestamp_millis();
    match state.state_store.launch_window_launched_members() {
        Ok(members) => {
            for chain in members {
                let terminal = ryeos_app::cascade::chain_hard_terminal_tip(state, &chain);
                match terminal {
                    Ok(Some(tip)) => {
                        match release_settled_window_member(state, &chain, &tip, now_ms) {
                            Ok(release) => {
                                if let Err(e) =
                                    settle_halted_window_members(state, &chain, &release.cancelled)
                                {
                                    tracing::warn!(chain_root_id = %chain, error = %e, "launch-window sweep halt settlement failed")
                                }
                                for id in release.admitted {
                                    launch_admitted_window_member(state, &id);
                                }
                            }
                            Err(e) => {
                                tracing::warn!(chain_root_id = %chain, error = %e, "launch-window sweep release failed")
                            }
                        }
                    }
                    Ok(None) => {}
                    Err(e) => {
                        tracing::warn!(chain_root_id = %chain, error = %e, "launch-window sweep terminal check failed")
                    }
                }
            }
        }
        Err(e) => tracing::warn!(error = %e, "launch-window sweep member listing failed"),
    }
    match state
        .state_store
        .launch_window_admit_global(global_live_fanout_limit(), now_ms)
    {
        Ok(admitted) => {
            for id in admitted {
                tracing::info!(
                    child_thread_id = %id,
                    "launch-window global sweep admission — launching queued member",
                );
                launch_admitted_window_member(state, &id);
            }
        }
        Err(e) => tracing::warn!(error = %e, "launch-window global sweep admission failed"),
    }
}

/// Strict startup counterpart to [`sweep_launch_windows`].
///
/// The periodic live sweep is deliberately best-effort, but startup must not
/// publish Ready until every launch-window mutation and admitted launch has
/// either acquired durable ownership or returned a benign classification.
/// Consequently this variant propagates every listing, terminality, admission,
/// and claim error to the startup coordinator.
pub fn prepare_launch_window_recovery(
    state: &AppState,
) -> Result<Vec<(String, RecoveryLaunchOutcome)>> {
    let now_ms = lillux::time::timestamp_millis();
    let mut outcomes = Vec::new();

    for chain_root_id in state.state_store.launch_window_launched_members()? {
        let Some(tip) = ryeos_app::cascade::chain_hard_terminal_tip(state, &chain_root_id)? else {
            continue;
        };
        let release = release_settled_window_member(state, &chain_root_id, &tip, now_ms)?;
        settle_halted_window_members(state, &chain_root_id, &release.cancelled)
            .with_context(|| format!("settle launch-window members halted by {chain_root_id}"))?;
        for child_thread_id in release.admitted {
            let outcome = prepare_and_spawn_follow_child_recovery(state.clone(), &child_thread_id)
                .with_context(|| {
                    format!(
                    "prepare launch-window child {child_thread_id} admitted after {chain_root_id}"
                )
                })?;
            outcomes.push((child_thread_id, outcome));
        }
    }

    for child_thread_id in state
        .state_store
        .launch_window_admit_global(global_live_fanout_limit(), now_ms)?
    {
        let outcome = prepare_and_spawn_follow_child_recovery(state.clone(), &child_thread_id)
            .with_context(|| {
                format!("prepare globally admitted launch-window child {child_thread_id}")
            })?;
        outcomes.push((child_thread_id, outcome));
    }

    Ok(outcomes)
}

/// If `child_chain_root_id`'s just-recorded terminal flipped a follow waiter to
/// `ready`, fire the parent-resume launch NOW (claim-guarded; a no-op otherwise).
/// Called from EVERY live finalize path a follow child can reach — the self-finalize
/// UDS handler, the executor-supervised fallback, the operator-cancel handler, and
/// the pre-run launch-failure arm — so a followed parent wakes live regardless of
/// how the child terminated, not only at the next startup `reconcile_follow`. Spawns
/// the launch detached so the finalize path (and its held locks) is never blocked on
/// the parent's whole resume. The waiter's `ready` state is the signal, so a
/// redundant call is a cheap claim-guarded no-op.
pub fn kick_follow_resume_if_ready(state: &AppState, child_chain_root_id: &str) {
    let waiter = match state
        .state_store
        .get_follow_waiter_by_child_chain(child_chain_root_id)
    {
        Ok(Some(w)) => w,
        // The common case: no parent awaits this chain.
        Ok(None) => return,
        Err(e) => {
            tracing::warn!(
                child_chain_root_id,
                error = %e,
                "follow-resume kick: waiter lookup failed"
            );
            return;
        }
    };
    // Only a `ready` waiter has a stored result to resume with. `waiting` (an
    // intermediate `continued` link) or `resuming`/cleared → no kick here.
    if waiter.phase != ryeos_app::runtime_db::follow_phase::READY {
        return;
    }
    let follow_key = waiter.follow_key;
    match prepare_and_spawn_follow_resume_recovery(state.clone(), &follow_key) {
        Ok(RecoveryLaunchOutcome::Enqueued) => {}
        Ok(RecoveryLaunchOutcome::Skipped(reason)) => {
            tracing::debug!(follow_key = %follow_key, reason, "follow-resume kick skipped");
        }
        Err(error) => {
            tracing::error!(follow_key = %follow_key, error = %error, "follow-resume kick failed");
        }
    }
}

/// Validate that `successor` really is the graph-follow-resume successor of
/// `parent_thread_id`: it must link upstream to the parent AND carry the
/// graph-follow-resume continuation marker. Returns `None` when valid, or the
/// fail-closed skip reason otherwise. Shared by the claimed launch path AND the
/// `AlreadyClaimed` waiter cleanup, so neither ever splices/launches — nor clears a
/// waiter — for a stale/corrupt row that is not this parent's follow successor.
fn follow_resume_successor_refusal(
    state: &AppState,
    parent_thread_id: &str,
    successor: &ryeos_app::state_store::ThreadDetail,
) -> Option<&'static str> {
    if successor.upstream_thread_id.as_deref() != Some(parent_thread_id) {
        tracing::warn!(
            parent = %parent_thread_id,
            successor_id = %successor.thread_id,
            upstream = ?successor.upstream_thread_id,
            "follow-resume: successor does not link back to the waiter's parent — refusing"
        );
        return Some("successor_mismatch");
    }
    match state
        .state_store
        .is_follow_resume_successor(parent_thread_id, &successor.thread_id)
    {
        Ok(true) => None,
        Ok(false) => {
            tracing::warn!(
                parent = %parent_thread_id,
                successor_id = %successor.thread_id,
                "follow-resume: successor lacks the graph-follow-resume marker — refusing"
            );
            Some("not_follow_successor")
        }
        Err(e) => {
            tracing::warn!(
                parent = %parent_thread_id,
                successor_id = %successor.thread_id,
                error = %e,
                "follow-resume: marker read failed — refusing"
            );
            Some("follow_marker_error")
        }
    }
}

/// Launch a suspended parent's follow-resume successor once the followed child's
/// terminal envelope is stored on the waiter (`ready`, or `resuming` when re-driven
/// after a crash). Claim-guarded and crash-safe: copies the parent's checkpoint
/// into the successor's dir and splices the child's canonical envelope as
/// `follow_result`, then runs the successor folding the chain (Follow mode). Clears
/// the waiter once the successor is durably launched — its own checkpoint now
/// carries the result, so reconcile can native-resume it independently. Idempotent
/// by `follow_key`: a re-drive of an already-launched successor skips.
pub async fn launch_follow_resume_successor(
    state: AppState,
    follow_key: &str,
) -> Result<SuccessorLaunchOutcome, BuildAndLaunchError> {
    launch_follow_resume_successor_with_claim(state, follow_key, None).await
}

/// Persist ownership of a ready follow-resume successor and enqueue the splice
/// and terminal launch. A waiter that is no longer ready is classified before
/// enqueue; `Enqueued` always transfers an owned SQLite claim into the task.
pub fn prepare_and_spawn_follow_resume_recovery(
    state: AppState,
    follow_key: &str,
) -> Result<RecoveryLaunchOutcome, BuildAndLaunchError> {
    use ryeos_app::runtime_db::follow_phase;

    let waiter = state
        .state_store
        .get_follow_waiter_by_key(follow_key)?
        .ok_or_else(|| {
            BuildAndLaunchError::Internal(anyhow::anyhow!(
                "follow-resume: waiter not found: {follow_key}"
            ))
        })?;
    if waiter.phase != follow_phase::READY && waiter.phase != follow_phase::RESUMING {
        return Ok(RecoveryLaunchOutcome::Skipped("not_ready"));
    }
    let successor_id = waiter.parent_successor_thread_id.clone().ok_or_else(|| {
        BuildAndLaunchError::Internal(anyhow::anyhow!(
            "follow-resume: waiter {follow_key} has no parent successor"
        ))
    })?;
    let claim = match ThreadLaunchClaim::acquire(&state, &successor_id)? {
        ThreadLaunchClaimOutcome::Claimed(claim) => *claim,
        ThreadLaunchClaimOutcome::AlreadyClaimed => {
            // Preserve the live launcher's waiter-cleanup semantics: if this is
            // provably the right successor and it already advanced, the owning
            // launcher has durably consumed the waiter even though we did not
            // win its claim.
            if let Some(successor) = state.threads.get_thread(&successor_id)?
                && follow_resume_successor_refusal(&state, &waiter.parent_thread_id, &successor)
                    .is_none()
                && successor.status != ryeos_state::objects::ThreadStatus::Created.as_str()
            {
                let _ = state.state_store.clear_follow_waiter(follow_key);
            }
            return Ok(RecoveryLaunchOutcome::Skipped("already_claimed"));
        }
    };
    let follow_key = follow_key.to_string();
    let state_tasks = state.state_tasks.clone();
    if state_tasks
        .spawn(async move {
            if !ryeos_app::recovery_execution_gate::wait_if_armed().await {
                return;
            }
            match launch_follow_resume_successor_with_claim(state, &follow_key, Some(claim)).await {
                Ok(SuccessorLaunchOutcome::Launched(_)) => {}
                Ok(SuccessorLaunchOutcome::Skipped(reason)) => tracing::debug!(
                    follow_key = %follow_key,
                    reason,
                    "prepared follow-resume recovery skipped"
                ),
                Err(error) => tracing::error!(
                    follow_key = %follow_key,
                    error = %error,
                    "prepared follow-resume recovery failed"
                ),
            }
        })
        .is_err()
    {
        // Shutdown closed the tracker. The future was dropped unrun, and
        // dropping it released the launch claim it owned, so the row is as
        // if never launched and the next start recovers it.
        return Ok(RecoveryLaunchOutcome::Skipped("admission_closed"));
    }
    Ok(RecoveryLaunchOutcome::Enqueued)
}

async fn launch_follow_resume_successor_with_claim(
    state: AppState,
    follow_key: &str,
    prepared_claim: Option<ThreadLaunchClaim>,
) -> Result<SuccessorLaunchOutcome, BuildAndLaunchError> {
    use ryeos_app::runtime_db::follow_phase;

    let waiter = state
        .state_store
        .get_follow_waiter_by_key(follow_key)?
        .ok_or_else(|| {
            BuildAndLaunchError::Internal(anyhow::anyhow!(
                "follow-resume: waiter not found: {follow_key}"
            ))
        })?;

    // Only a waiter whose child has reached terminal (`ready`) — or one already
    // mid-resume (`resuming`, re-driven after a crash) — has a result to resume.
    if waiter.phase != follow_phase::READY && waiter.phase != follow_phase::RESUMING {
        return Ok(SuccessorLaunchOutcome::Skipped("not_ready"));
    }
    let successor_id = waiter.parent_successor_thread_id.clone().ok_or_else(|| {
        BuildAndLaunchError::Internal(anyhow::anyhow!(
            "follow-resume: waiter {follow_key} has no parent successor"
        ))
    })?;

    // Claim the successor launch — the serialization point (concurrent reconcile +
    // live drives) and the sole authorization to run it.
    let claim = match prepared_claim {
        Some(claim) => claim,
        None => match ThreadLaunchClaim::acquire(&state, &successor_id)? {
            ThreadLaunchClaimOutcome::Claimed(claim) => *claim,
            ThreadLaunchClaimOutcome::AlreadyClaimed => {
                // Another launcher holds the claim. Retire the waiter ONLY if the
                // successor is a VALID follow-resume successor of THIS parent (upstream +
                // marker) that has already advanced past `created` (the resume ran) — so
                // it does not sit `resuming` until a future restart. Fail closed: a
                // stale/corrupt waiter pointing at an unrelated claimed row is never
                // cleared blindly. Still `created` → a concurrent follow launcher is
                // mid-splice/launch and owns the clear.
                match state.threads.get_thread(&successor_id) {
                    Ok(Some(s)) => {
                        if follow_resume_successor_refusal(&state, &waiter.parent_thread_id, &s)
                            .is_none()
                            && s.status != ryeos_state::objects::ThreadStatus::Created.as_str()
                        {
                            let _ = state.state_store.clear_follow_waiter(follow_key);
                        }
                    }
                    Ok(None) => {}
                    Err(e) => tracing::warn!(
                        follow_key,
                        successor_id,
                        error = %e,
                        "follow-resume: claim held; failed to inspect successor for waiter cleanup"
                    ),
                }
                return Ok(SuccessorLaunchOutcome::Skipped("already_claimed"));
            }
        },
    };
    let launch_owner = claim
        .canonical_owner()
        .map_err(BuildAndLaunchError::Internal)?;

    // The followed child's terminal is stored on the ready waiter and this
    // launcher holds the successor's claim, but nothing has reached the
    // suspended parent: no splice, no successor launch. A restart here must
    // deliver the stored terminal exactly once.
    #[cfg(feature = "crash-qualification-test-support")]
    reach_follow_delivery_crash_cut().await;

    let result = launch_follow_resume_claimed(&state, &waiter, &successor_id).await;

    match result {
        Ok(SuccessorLaunchOutcome::Launched(native)) => {
            // Durably launched: the successor's own checkpoint now carries the
            // spliced result, so it is independently reconcile-recoverable. Retire
            // the waiter.
            let _ = state.state_store.clear_follow_waiter(follow_key);
            Ok(SuccessorLaunchOutcome::Launched(native))
        }
        // Skips leave the waiter for a later drive (or it was already cleared by the
        // not-created branch below).
        Ok(skipped) => Ok(skipped),
        Err(e) => {
            // A transient filesystem/CAS interruption leaves the successor
            // `created` and the waiter `resuming`. Preserve both so the periodic
            // follow reconciler can safely re-drive the idempotent checkpoint
            // splice and launch. Deterministic defects still terminalize below.
            if e.retryable_launch_interruption() {
                tracing::warn!(
                    follow_key,
                    successor_id,
                    error = %e,
                    "follow-resume launch interrupted; leaving waiter for reconcile"
                );
                return Err(e);
            }
            // A failed parent-resume finalizes the successor. If THIS parent chain is
            // itself the child of an OUTER follow (nested follow), that finalize flips
            // the outer waiter to ready — so kick it. The follow-resume successor
            // lives in the parent's chain, so the parent chain root IS its chain root.
            // No-op for a non-nested resume.
            if let Err(cleanup_error) = finalize_failed_and_kick_follow(
                &state,
                &successor_id,
                &waiter.parent_chain_root_id,
                &launch_owner,
                json!({ "error": e.to_string() }),
            ) {
                return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "follow-resume launch failed: {e}; terminal cleanup also failed: \
                     {cleanup_error}"
                )));
            }
            state
                .state_store
                .clear_follow_waiter(follow_key)
                .map_err(BuildAndLaunchError::Internal)?;
            Err(e)
        }
    }
}

/// Park the delivering task forever at the terminal-stored-but-undelivered
/// boundary when the qualification environment selects it, after announcing it
/// on stderr. The harness SIGKILLs the daemon there, so neither the splice nor
/// the successor launch can run after the waiter's durable terminal.
#[cfg(feature = "crash-qualification-test-support")]
async fn reach_follow_delivery_crash_cut() {
    const BOUNDARY: &str = "terminal_marked";
    let selected = std::env::var_os(ryeos_app::env_contract::FOLLOW_DELIVERY_TEST_CUT_ENV);
    if selected.as_deref() != Some(std::ffi::OsStr::new(BOUNDARY)) {
        return;
    }
    eprintln!(
        "{}follow_delivery:{BOUNDARY}",
        ryeos_app::env_contract::TEST_CRASH_CUT_REACHED_PREFIX
    );
    std::future::pending::<()>().await;
}

fn append_follow_terminal_envelope(
    budget: &mut RuntimeJsonArrayBudget,
    envelopes: &mut Vec<Value>,
    envelope: Value,
    index: u32,
) -> Result<(), BuildAndLaunchError> {
    budget.append(&envelope).map_err(|error| {
        BuildAndLaunchError::Internal(anyhow::anyhow!(
            "follow-resume: terminal-envelope cohort exceeded runtime JSON bounds at child index {index}: {error}"
        ))
    })?;
    envelopes.push(envelope);
    Ok(())
}

fn validate_follow_waiter_cardinality(
    fanout: bool,
    expected_children: u32,
) -> Result<(), BuildAndLaunchError> {
    if expected_children == 0 {
        return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
            "follow-resume: waiter must declare at least one child"
        )));
    }
    if !fanout && expected_children != 1 {
        return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
            "follow-resume: non-fanout waiter must declare exactly one child, received {expected_children}"
        )));
    }
    Ok(())
}

fn follow_resume_payload(
    fanout: bool,
    mut envelopes: Vec<Value>,
) -> Result<Value, BuildAndLaunchError> {
    if !fanout {
        if envelopes.len() != 1 {
            return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
                "follow-resume: non-fanout cohort must contain exactly one terminal envelope, received {}",
                envelopes.len()
            )));
        }
        let envelope = envelopes.pop().expect("cardinality checked above");
        validate_checkpoint_shape(&envelope, "follow terminal envelope").map_err(|error| {
            BuildAndLaunchError::Internal(anyhow::anyhow!(
                "follow-resume: terminal envelope exceeded runtime JSON bounds: {error}"
            ))
        })?;
        return Ok(envelope);
    }
    let statuses: Vec<FanoutItemStatus> = envelopes
        .iter()
        .enumerate()
        .map(|(index, envelope)| {
            let status = ryeos_runtime::envelope::follow_envelope_terminal_status(envelope)
                .map_err(|error| {
                    BuildAndLaunchError::Internal(anyhow::anyhow!(
                        "follow-resume: invalid terminal envelope at child index {index}: {error}"
                    ))
                })?;
            Ok(if status.is_success() {
                FanoutItemStatus::Completed
            } else {
                FanoutItemStatus::Failed
            })
        })
        .collect::<Result<Vec<_>, BuildAndLaunchError>>()?;
    let failed = statuses
        .iter()
        .filter(|status| **status == FanoutItemStatus::Failed)
        .count();
    let expected = envelopes.len();
    let mut fields = serde_json::Map::with_capacity(5);
    fields.insert("fanout".to_string(), Value::Bool(true));
    fields.insert("items".to_string(), Value::Array(envelopes));
    fields.insert("statuses".to_string(), serde_json::to_value(statuses)?);
    fields.insert("failed".to_string(), serde_json::to_value(failed)?);
    fields.insert("expected".to_string(), serde_json::to_value(expected)?);
    let payload = Value::Object(fields);
    validate_checkpoint_shape(&payload, "follow fanout resume payload").map_err(|error| {
        BuildAndLaunchError::Internal(anyhow::anyhow!(
            "follow-resume: fanout payload exceeded runtime JSON bounds: {error}"
        ))
    })?;
    Ok(payload)
}

async fn launch_follow_resume_claimed(
    state: &AppState,
    waiter: &ryeos_app::runtime_db::FollowWaiter,
    successor_id: &str,
) -> Result<SuccessorLaunchOutcome, BuildAndLaunchError> {
    let successor = state.threads.get_thread(successor_id)?.ok_or_else(|| {
        BuildAndLaunchError::Internal(anyhow::anyhow!(
            "follow-resume: successor not found: {successor_id}"
        ))
    })?;

    // Marker validation BEFORE mutating anything: prove this successor really is the
    // graph-follow-resume successor of the waiter's parent. A splice + fold-the-
    // chain launch of the wrong row would run someone else's thread with the child's
    // result. Fail closed — a mismatch or marker-read error skips WITHOUT launching
    // (and without clearing the waiter: suspected corruption is left for inspection).
    if let Some(reason) =
        follow_resume_successor_refusal(state, &waiter.parent_thread_id, &successor)
    {
        return Ok(SuccessorLaunchOutcome::Skipped(reason));
    }

    // Only a `created` successor is launchable. A running/terminal row means the
    // resume already fired (or is live) — the waiter's job is done, so retire it and
    // skip WITHOUT re-splicing a live successor's checkpoint (which could corrupt an
    // in-flight resume).
    if successor.status != ryeos_state::objects::ThreadStatus::Created.as_str() {
        let _ = state.state_store.clear_follow_waiter(&waiter.follow_key);
        return Ok(SuccessorLaunchOutcome::Skipped("not_created"));
    }
    if let Some(reason) = attached_identity_launch_blocker(state, &successor)? {
        return Ok(SuccessorLaunchOutcome::Skipped(reason));
    }

    validate_follow_waiter_cardinality(waiter.fanout, waiter.expected_children)?;

    // Do not reserve from database cardinality or retain independently-valid
    // envelopes into an unbounded cohort. Each fanout child is admitted against
    // the aggregate checkpoint shape before it enters the vector.
    let mut envelopes = Vec::new();
    let mut fanout_budget = waiter.fanout.then(|| {
        RuntimeJsonArrayBudget::with_limits(
            "follow fanout terminal-envelope cohort",
            checkpoint_shape_limits(),
        )
    });
    for index in 0..waiter.expected_children {
        let child = state
            .state_store
            .get_follow_child(&waiter.follow_key, index)?
            .ok_or_else(|| {
                BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "follow-resume: missing child index {index}"
                ))
            })?;
        let envelope = child.terminal_envelope.ok_or_else(|| {
            BuildAndLaunchError::Internal(anyhow::anyhow!(
                "follow-resume: child index {index} has no terminal envelope"
            ))
        })?;
        if let Some(budget) = fanout_budget.as_mut() {
            append_follow_terminal_envelope(budget, &mut envelopes, envelope, index)?;
        } else {
            validate_checkpoint_shape(&envelope, "follow terminal envelope").map_err(|error| {
                BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "follow-resume: terminal envelope at child index {index} exceeded runtime JSON bounds: {error}"
                ))
            })?;
            envelopes.push(envelope);
        }
    }
    let terminal_envelope = follow_resume_payload(waiter.fanout, envelopes)?;

    // Mark resuming (ready→resuming; idempotent on resuming) BEFORE mutating the
    // successor's checkpoint, so a crash mid-resume is re-driven by reconcile.
    state
        .state_store
        .mark_follow_resuming(&waiter.follow_key)
        .map_err(|e| BuildAndLaunchError::Internal(anyhow::anyhow!(e)))?;

    // Seed the successor's checkpoint = parent's checkpoint + the child's canonical
    // envelope spliced under `follow_result`. The successor is `created` (not yet
    // running), so writing its checkpoint here races nothing.
    let prev_dir = ryeos_app::launch_metadata::daemon_checkpoint_dir(
        &state.config.app_root,
        &waiter.parent_thread_id,
    );
    let predecessor_authority = lillux::PinnedDirectory::open(&prev_dir)
        .map_err(|error| {
            BuildAndLaunchError::Internal(anyhow::anyhow!(
                "follow-resume: pin predecessor checkpoint directory: {error}"
            ))
        })?
        .ok_or_else(|| {
            BuildAndLaunchError::Internal(anyhow::anyhow!(
                "follow-resume: predecessor {} has no checkpoint directory",
                waiter.parent_thread_id
            ))
        })?;
    let successor_state_dir =
        ryeos_app::launch_metadata::daemon_thread_state_dir(&state.config.app_root, successor_id);
    let successor_state_authority = lillux::PinnedDirectory::open_or_create(&successor_state_dir)
        .map_err(|error| {
        BuildAndLaunchError::Internal(anyhow::anyhow!(
            "follow-resume: pin successor thread-state directory: {error}"
        ))
    })?;
    let successor_checkpoint_authority = Arc::new(
        successor_state_authority
            .open_or_create_child(
                OsStr::new(ryeos_app::launch_metadata::CHECKPOINTS_SUBDIR),
                0o700,
            )
            .map_err(|error| {
                BuildAndLaunchError::Internal(anyhow::anyhow!(
                    "follow-resume: pin successor checkpoint directory: {error}"
                ))
            })?,
    );
    let spliced = ryeos_runtime::checkpoint::CheckpointWriter::copy_latest_with_splice_pinned(
        &predecessor_authority,
        &successor_checkpoint_authority,
        ryeos_runtime::checkpoint::FOLLOW_RESULT_KEY,
        terminal_envelope,
    )
    .map_err(|e| BuildAndLaunchError::Internal(anyhow::anyhow!("follow-resume splice: {e}")))?;
    if !spliced {
        return Err(BuildAndLaunchError::Internal(anyhow::anyhow!(
            "follow-resume: predecessor {} has no checkpoint to resume from",
            waiter.parent_thread_id
        )));
    }

    launch_claimed_successor(
        state,
        successor,
        SuccessorMode::Follow,
        None,
        None,
        Some(successor_checkpoint_authority),
    )
    .await
    .map(SuccessorLaunchOutcome::Launched)
}

fn parent_limits_from_context(
    parent_execution_context: Option<&crate::dispatch::ParentExecutionContext>,
) -> anyhow::Result<Option<HardLimits>> {
    let parent_limits_value = parent_execution_context.map(|ctx| &ctx.hard_limits);
    parent_limits_value
        .filter(|v| match v {
            Value::Null => false,
            Value::Object(m) => !m.is_empty(),
            _ => true,
        })
        .map(|v| serde_json::from_value(v.clone()))
        .transpose()
        .map_err(|e| anyhow::anyhow!("failed to parse parent_limits: {e}"))
}

fn launch_depth_from_context(
    parent_execution_context: Option<&crate::dispatch::ParentExecutionContext>,
) -> u32 {
    parent_execution_context
        .map(|ctx| ctx.depth.saturating_add(1))
        .unwrap_or(0)
}

fn prompt_inputs_from_parameters(parameters: &Value) -> Value {
    let mut inputs = parameters.clone();
    if let Some(obj) = inputs.as_object_mut() {
        for k in ryeos_runtime::callback::RESERVED_CONTROL_KEYS {
            obj.remove(*k);
        }
    }
    inputs
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unadmitted_resume_project_is_a_typed_forbidden_launch_refusal() {
        // Context added on the way up must not hide the refusal.
        let error = anyhow::Error::new(crate::execution::runner::ResumeProjectNotAdmitted(
            "checkout is not registered".to_owned(),
        ))
        .context("prepare successor");
        match successor_preparation_error(error) {
            BuildAndLaunchError::LaunchPreparation(inner) => {
                assert_eq!(inner.code(), "resume_project_not_admitted");
                assert_eq!(inner.http_status(), axum::http::StatusCode::FORBIDDEN);
                assert!(inner.to_string().contains("checkout is not registered"));
            }
            other => panic!("expected a typed launch refusal, got {other}"),
        }
        assert!(matches!(
            successor_preparation_error(anyhow::anyhow!("unrelated")),
            BuildAndLaunchError::Internal(_)
        ));
    }

    #[test]
    fn operator_reachable_financial_refusals_are_typed_launch_policy_refusals() {
        // A paid thread continued on a node with no accounting ledger, and a
        // finite hard spend limit meeting an unproven spend bound: both can
        // follow an operator's continuation, so both carry a stable code and
        // a forbidden status instead of an internal fault.
        for (error, code, expected) in [
            (
                accounting_ledger_unavailable(&"a".repeat(64)),
                ACCOUNTING_LEDGER_UNAVAILABLE,
                "accounting ledger is unavailable",
            ),
            (
                hard_spend_bound_ineligible("5", "advisory_only", None),
                HARD_SPEND_BOUND_INELIGIBLE,
                "ineligible for hard spend",
            ),
        ] {
            assert_eq!(error.code(), code);
            assert_eq!(error.http_status(), axum::http::StatusCode::FORBIDDEN);
            assert!(error.to_string().contains(expected), "{error}");
            match BuildAndLaunchError::from(error) {
                BuildAndLaunchError::LaunchPreparation(inner) => {
                    assert!(matches!(
                        *inner,
                        DispatchError::LaunchPolicyForbidden { .. }
                    ));
                }
                other => panic!("expected a typed launch refusal, got {other}"),
            }
        }
    }

    #[test]
    fn a_finite_limit_on_an_untariffed_route_names_the_route_and_the_fix() {
        let error = hard_spend_bound_ineligible(
            "4",
            "advisory_only",
            Some(("bundle-default", "some-model")),
        );
        assert_eq!(error.code(), HARD_SPEND_BOUND_INELIGIBLE);
        assert_eq!(error.http_status(), axum::http::StatusCode::FORBIDDEN);
        let message = error.to_string();
        for expected in [
            "hard spend limit 4 requires a mechanically proven spend bound",
            "provider `bundle-default`, model `some-model`",
            "this route",
            "has no signed spend tariff; choose a model with one in `ryeos setup`, or run \
             without spend_usd",
        ] {
            assert!(message.contains(expected), "{expected}: {message}");
        }
    }

    use crate::execution::limits::{LimitCaps, LimitValues};

    fn grant_backed_context(digest: &str) -> ryeos_app::handler_context::HandlerContext {
        ryeos_app::handler_context::HandlerContext::new_with_grant_authority(
            "fp:grantee".to_owned(),
            vec![],
            ryeos_node_runtime::identity::AuthorizedKeyPrincipalClass::LocalClient,
            None,
            ryeos_engine::principal_contract::AuthenticatedGrantAuthority {
                principal_grant_hash: digest.to_owned(),
                forwarding: None,
            },
        )
    }

    #[test]
    fn a_fresh_root_records_the_grant_digest_it_authenticated_under() {
        let digest = "ab".repeat(32);
        let context = grant_backed_context(&digest);
        let metadata = with_root_covering_authority(
            ryeos_app::launch_metadata::RuntimeLaunchMetadata::default(),
            "fp:grantee",
            Some(&context),
        );
        let authority = metadata.covering_authority.expect("covering authority");
        assert_eq!(authority.principal, "fp:grantee");
        assert_eq!(authority.grant_digest.as_deref(), Some(digest.as_str()));
    }

    #[test]
    fn a_seeded_covering_authority_is_kept() {
        let seeded = ryeos_app::launch_metadata::CoveringAuthority {
            principal: "fp:seed".to_owned(),
            grant_digest: None,
        };
        let metadata = with_root_covering_authority(
            ryeos_app::launch_metadata::RuntimeLaunchMetadata::default()
                .with_covering_authority(seeded.clone()),
            "fp:grantee",
            Some(&grant_backed_context(&"cd".repeat(32))),
        );
        assert_eq!(metadata.covering_authority, Some(seeded));
    }

    #[test]
    fn retained_launch_error_keeps_only_typed_bounded_stage_diagnostics() {
        let secret = format!(
            "sentinel-secret Authorization: Bearer token /private/path ENV_VALUE={} ",
            "x".repeat(MAX_RETAINED_LAUNCH_ERROR_BYTES * 2)
        );
        let internal = anyhow::Error::new(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            secret.clone(),
        ))
        .context("unreviewed dynamic recovery detail")
        .context(
            crate::execution::persistent_session::SessionCapsuleVerificationStage::SourceClosure,
        );
        let error = BuildAndLaunchError::Internal(internal);
        let retained = retained_launch_preparation_error(&error);
        let encoded = lillux::canonical_json(&retained).unwrap();

        assert_eq!(retained["code"], "launch_preparation_failed");
        assert_eq!(retained["retryable"], true);
        assert_eq!(
            retained["stages"],
            json!(["session-capsule/source-closure"])
        );
        assert!(encoded.len() <= MAX_RETAINED_LAUNCH_ERROR_BYTES);
        assert!(!encoded.contains("sentinel-secret"));
        assert!(!encoded.contains("Authorization"));
        assert!(!encoded.contains("/private/path"));
        assert!(!encoded.contains("ENV_VALUE"));
        assert!(!encoded.contains("unreviewed dynamic recovery detail"));

        let nonretryable = retained_launch_preparation_error(&BuildAndLaunchError::Internal(
            anyhow::anyhow!("another sentinel secret"),
        ));
        assert_eq!(nonretryable["code"], "launch_preparation_failed");
        assert_eq!(nonretryable["retryable"], false);
        assert!(nonretryable.get("stages").is_none());
        assert!(
            !lillux::canonical_json(&nonretryable)
                .unwrap()
                .contains("another sentinel secret")
        );
    }

    #[test]
    fn post_wait_failure_is_persisted_before_lifecycle_cleanup() {
        use std::sync::{Arc, Mutex};

        struct DropRecord {
            label: &'static str,
            events: Arc<Mutex<Vec<&'static str>>>,
        }

        impl Drop for DropRecord {
            fn drop(&mut self) {
                self.events.lock().unwrap().push(self.label);
            }
        }

        let observed_order = |launch_failed, settled_owned_wait| {
            let events = Arc::new(Mutex::new(Vec::new()));
            drop_managed_launch_guards(
                DropRecord {
                    label: "failure",
                    events: Arc::clone(&events),
                },
                DropRecord {
                    label: "lifecycle",
                    events: Arc::clone(&events),
                },
                failure_precedes_lifecycle_cleanup(launch_failed, settled_owned_wait),
            );
            Arc::try_unwrap(events).unwrap().into_inner().unwrap()
        };

        assert_eq!(observed_order(true, true), ["failure", "lifecycle"]);
        assert_eq!(observed_order(true, false), ["lifecycle", "failure"]);
        assert_eq!(observed_order(false, true), ["lifecycle", "failure"]);
    }

    #[test]
    fn rotated_resume_cancellation_drops_failure_before_settled_cleanup() {
        use std::sync::{Arc, Mutex};

        struct DropRecord {
            label: &'static str,
            events: Arc<Mutex<Vec<&'static str>>>,
        }

        impl Drop for DropRecord {
            fn drop(&mut self) {
                self.events.lock().unwrap().push(self.label);
            }
        }

        let events = Arc::new(Mutex::new(Vec::new()));
        {
            // This is the declaration order used only after the predecessor's
            // exact attached wait has settled. Async cancellation drops locals
            // in reverse order, preserving the real failure before cleanup.
            let _lifecycle = DropRecord {
                label: "lifecycle",
                events: Arc::clone(&events),
            };
            let _failure = DropRecord {
                label: "failure",
                events: Arc::clone(&events),
            };
        }
        assert_eq!(
            Arc::try_unwrap(events).unwrap().into_inner().unwrap(),
            ["failure", "lifecycle"]
        );
    }

    #[test]
    fn replay_continuation_runtime_cold_starts_its_machine_successor() {
        let replayed =
            effective_checkpoint_resume_mode(CheckpointResumeMode::MachineContinuation, true);
        assert!(!replayed.injects_resume_env());
        assert!(!replayed.copies_predecessor_checkpoint());
        let checkpointed =
            effective_checkpoint_resume_mode(CheckpointResumeMode::MachineContinuation, false);
        assert!(checkpointed.injects_resume_env());
        assert!(checkpointed.copies_predecessor_checkpoint());
        // Same-thread crash recovery is unaffected.
        assert_eq!(
            effective_checkpoint_resume_mode(CheckpointResumeMode::SameThread, true),
            CheckpointResumeMode::SameThread
        );
    }

    #[test]
    fn machine_continuation_uses_its_durable_runtime_state_bootstrap() {
        let predecessor = ryeos_app::launch_metadata::RuntimeLaunchMetadata::default()
            .with_continuation_source("T-source")
            .with_continuation_runtime_bootstrap(
                ryeos_app::launch_metadata::ContinuationRuntimeBootstrap::PredecessorNativeCheckpoint,
            );
        assert_eq!(
            machine_continuation_checkpoint_resume_mode(&predecessor, "T-successor").unwrap(),
            CheckpointResumeMode::MachineContinuation
        );

        let restored = ryeos_app::launch_metadata::RuntimeLaunchMetadata::default()
            .with_continuation_source("T-source")
            .with_continuation_runtime_bootstrap(
                ryeos_app::launch_metadata::ContinuationRuntimeBootstrap::ExternallyRestoredState,
            );
        let restored_mode =
            machine_continuation_checkpoint_resume_mode(&restored, "T-successor").unwrap();
        assert_eq!(
            restored_mode,
            CheckpointResumeMode::ExternallyRestoredContinuation
        );
        assert!(!restored_mode.injects_resume_env());
        assert!(!restored_mode.copies_predecessor_checkpoint());

        let error = machine_continuation_checkpoint_resume_mode(
            &ryeos_app::launch_metadata::RuntimeLaunchMetadata::default(),
            "T-successor",
        )
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("no durable runtime-state bootstrap")
        );
    }

    fn executor_verification_probe(label: &str) -> ExecutorVerificationProbe {
        ExecutorVerificationProbe {
            bundle_generation_fingerprint: format!(
                "test-generation-{label}-{}",
                rand::random::<u64>()
            ),
            node_trust_fingerprint: format!("test-trust-{label}"),
            root_trust_class: ryeos_engine::resolution::TrustClass::TrustedBundle,
            host_triple: "test-host".to_owned(),
            executor_ref: format!("native:{label}"),
            manifest_refs: Vec::new(),
        }
    }

    fn executor_verification_chain(
        probe: &ExecutorVerificationProbe,
        blob_len: u64,
    ) -> VerifiedNativeExecutorChain {
        VerifiedNativeExecutorChain {
            key: VerifiedExecutorChainKey {
                probe: probe.clone(),
                bundle_root: PathBuf::from("/test/bundle"),
                signed_manifest_ref_digest: "a".repeat(64),
                manifest_object_hash: "b".repeat(64),
                item_source_object_hash: "c".repeat(64),
                blob_hash: "d".repeat(64),
                blob_len,
                mode: 0o500,
                signer_fingerprint: "e".repeat(64),
            },
        }
    }

    #[test]
    fn executor_verification_waiter_shares_exact_leader_blob_and_chain() {
        let probe = executor_verification_probe("shared-success");
        let mut owner = match lookup_or_claim_executor_verification(&probe, false) {
            ExecutorVerificationCacheLookup::Owner(owner) => owner,
            _ => panic!("first lookup must own the verification"),
        };
        let pending = match lookup_or_claim_executor_verification(&probe, false) {
            ExecutorVerificationCacheLookup::Wait(pending) => pending,
            _ => panic!("concurrent lookup must wait"),
        };
        owner.reserve_blob_bytes(4).unwrap();
        let (leader_chain, leader_blob) = owner
            .publish(executor_verification_chain(&probe, 3), vec![1_u8, 2, 3])
            .unwrap();
        let (waiter_chain, waiter_blob) = pending.wait().unwrap();
        assert!(Arc::ptr_eq(&leader_chain, &waiter_chain));
        assert!(Arc::ptr_eq(&leader_blob, &waiter_blob));
        assert_eq!(waiter_blob.as_slice(), &[1, 2, 3]);
    }

    #[test]
    fn executor_verification_waiter_receives_exact_leader_failure_without_caching_it() {
        let probe = executor_verification_probe("shared-failure");
        let owner = match lookup_or_claim_executor_verification(&probe, false) {
            ExecutorVerificationCacheLookup::Owner(owner) => owner,
            _ => panic!("first lookup must own the verification"),
        };
        let pending = match lookup_or_claim_executor_verification(&probe, false) {
            ExecutorVerificationCacheLookup::Wait(pending) => pending,
            _ => panic!("concurrent lookup must wait"),
        };
        let leader_error = owner.fail(MaterializationError::Internal(
            "shared leader failure".to_owned(),
        ));
        let waiter_error = match pending.wait() {
            Err(error) => error,
            Ok(_) => panic!("waiter must receive the leader failure"),
        };
        assert!(Arc::ptr_eq(&leader_error, &waiter_error));
        drop(pending);

        match lookup_or_claim_executor_verification(&probe, false) {
            ExecutorVerificationCacheLookup::Owner(owner) => drop(owner),
            _ => panic!("terminal failure must not become a reusable cache entry"),
        }
    }

    #[test]
    fn executor_verification_failure_releases_its_blob_reservation() {
        let probe = executor_verification_probe("reservation-failure");
        let budget = Arc::new(ExecutorVerificationBlobBudget::default());
        let pending = Arc::new(PendingExecutorVerification::default());
        let mut owner = ExecutorVerificationFlight {
            probe,
            pending,
            blob_budget: Arc::clone(&budget),
            reserved_blob_bytes: None,
            complete: false,
        };
        owner.reserve_blob_bytes(17).unwrap();
        assert_eq!(budget.resident_bytes(), 17);
        drop(owner.fail(MaterializationError::Internal(
            "release reservation".to_owned(),
        )));
        assert_eq!(budget.resident_bytes(), 0);
    }

    #[test]
    fn executor_verification_resident_byte_boundary_is_exact() {
        let max = EXECUTOR_VERIFICATION_MAX_RESIDENT_BLOB_BYTES;
        assert_eq!(checked_executor_blob_reservation(max - 1, 1), Some(max));
        assert_eq!(checked_executor_blob_reservation(max - 1, 2), None);
        assert_eq!(checked_executor_blob_reservation(max, 1), None);
        assert_eq!(checked_executor_blob_reservation(u64::MAX, 1), None);
    }

    #[test]
    fn native_executor_blob_size_boundary_is_exact() {
        assert!(native_executor_size_is_admissible(
            MAX_NATIVE_EXECUTOR_BYTES
        ));
        assert!(!native_executor_size_is_admissible(
            MAX_NATIVE_EXECUTOR_BYTES + 1
        ));
    }

    #[test]
    fn follow_fanout_payload_uses_closed_item_statuses() {
        let payload = follow_resume_payload(
            true,
            vec![
                json!({
                    "projection": ryeos_runtime::envelope::FOLLOW_ACTION_RESULT_PROJECTION,
                    "success": true,
                    "child_thread_id": "T-follow-child-1",
                    "status": "completed",
                    "result": {"answer": 1},
                    "cost": null,
                }),
                json!({
                    "projection": ryeos_runtime::envelope::FOLLOW_ACTION_RESULT_PROJECTION,
                    "success": false,
                    "child_thread_id": "T-follow-child-2",
                    "status": "failed",
                    "result": {"error": "boom"},
                    "cost": null,
                }),
            ],
        )
        .unwrap();
        let statuses: Vec<FanoutItemStatus> =
            serde_json::from_value(payload["statuses"].clone()).unwrap();
        assert_eq!(
            statuses,
            vec![FanoutItemStatus::Completed, FanoutItemStatus::Failed,]
        );
        assert_eq!(payload["failed"], 1);
    }

    #[test]
    fn follow_cohort_rejects_aggregate_before_retaining_child() {
        let limits = ryeos_runtime::EvaluationLimits {
            max_result_bytes: 20,
            ..ryeos_runtime::EvaluationLimits::default()
        };
        let mut budget = RuntimeJsonArrayBudget::with_limits("follow cohort", limits);
        let mut envelopes = Vec::new();

        append_follow_terminal_envelope(&mut budget, &mut envelopes, json!("first"), 0).unwrap();
        let error = append_follow_terminal_envelope(
            &mut budget,
            &mut envelopes,
            json!("second-is-too-large"),
            1,
        )
        .unwrap_err();

        assert!(error.to_string().contains("child index 1"));
        assert_eq!(envelopes, vec![json!("first")]);
        assert_eq!(budget.elements(), 1);
    }

    #[test]
    fn non_fanout_waiter_requires_exactly_one_child_before_collection() {
        let error = validate_follow_waiter_cardinality(false, 0).unwrap_err();
        assert!(error.to_string().contains("at least one child"));
        for expected_children in [2, u32::MAX] {
            let error = validate_follow_waiter_cardinality(false, expected_children).unwrap_err();
            assert!(error.to_string().contains("exactly one child"));
        }
        validate_follow_waiter_cardinality(false, 1).unwrap();
        let error = validate_follow_waiter_cardinality(true, 0).unwrap_err();
        assert!(error.to_string().contains("at least one child"));
        validate_follow_waiter_cardinality(true, 2).unwrap();
    }

    fn caps(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn inventory_filter_uses_schema_declared_capability_template() {
        let admission = ryeos_engine::kind_registry::InventoryAdmissionPolicy {
            capability_template: "ryeos.execute.{kind}.{bare_id}".to_string(),
        };
        let allowed =
            ryeos_engine::canonical_ref::CanonicalRef::parse("action:example/api/read").unwrap();
        let sibling =
            ryeos_engine::canonical_ref::CanonicalRef::parse("action:example/api/write").unwrap();
        let knowledge =
            ryeos_engine::canonical_ref::CanonicalRef::parse("knowledge:example/context").unwrap();

        assert!(inventory_ref_is_authorized(
            &allowed,
            Some(&admission),
            &caps(&["ryeos.execute.action.example/api/read"])
        ));
        assert!(!inventory_ref_is_authorized(
            &sibling,
            Some(&admission),
            &caps(&["ryeos.execute.action.example/api/read"])
        ));
        assert!(inventory_ref_is_authorized(
            &sibling,
            Some(&admission),
            &caps(&["ryeos.execute.action.example/api/*"])
        ));
        assert!(
            inventory_ref_is_authorized(&knowledge, None, &[]),
            "an inventoried kind without an admission declaration remains visible"
        );
    }

    /// Test shim over the two-source [`apply_capability_policy`].
    fn apply_policy(
        declared: &[&str],
        runtime_manifest: &[&str],
        policy: CapabilityPolicy<'_>,
    ) -> Result<Vec<String>, BuildAndLaunchError> {
        apply_capability_policy(
            caps(declared),
            caps(runtime_manifest),
            policy,
            "i",
            "fp:caller",
        )
    }

    fn refusal_parts(error: BuildAndLaunchError) -> (String, String) {
        match error {
            BuildAndLaunchError::LaunchPreparation(inner) => match *inner {
                DispatchError::LaunchPolicyForbidden { code, message, .. } => (code, message),
                other => panic!("expected typed launch-policy refusal, got {other:?}"),
            },
            other => panic!("expected typed launch-policy refusal, got {other:?}"),
        }
    }

    #[test]
    fn root_admission_runs_with_exactly_declared_and_manifest_caps() {
        // A caller that covers the declared cap runs the thread with exactly
        // declared and manifest caps, not the caller's wider scopes.
        let scopes = caps(&["ryeos.execute.tool.*", "ryeos.execute.service.*"]);
        let out = apply_policy(
            &["ryeos.execute.tool.echo"],
            &["ryeos.get.vault.child/oauth"],
            CapabilityPolicy::RootAdmission {
                caller_scopes: &scopes,
            },
        )
        .unwrap();
        assert_eq!(
            out,
            caps(&["ryeos.execute.tool.echo", "ryeos.get.vault.child/oauth"])
        );
    }

    const STATE_ACCESS: &str = "ryeos.write.bundle-state.central-auth/realm-a";

    #[test]
    fn bundle_state_namespace_needs_the_callers_own_use_grant() {
        // The caller's grant, not anything the item composed, opens the home.
        let granted = caps(&["ryeos.use.bundle-state.central-auth/realm-a"]);
        let out = apply_policy(
            &[],
            &[STATE_ACCESS],
            CapabilityPolicy::RootAdmission {
                caller_scopes: &granted,
            },
        )
        .unwrap();
        assert_eq!(out, caps(&[STATE_ACCESS]));

        // A grant for a sibling namespace, an execute wildcard, or nothing at
        // all is refused with the typed code, naming the cure.
        for scopes in [
            caps(&["ryeos.use.bundle-state.central-auth/realm-b"]),
            caps(&["ryeos.execute.*"]),
            caps(&[]),
        ] {
            let error = apply_policy(
                &[],
                &[STATE_ACCESS],
                CapabilityPolicy::RootAdmission {
                    caller_scopes: &scopes,
                },
            )
            .unwrap_err();
            let (code, message) = refusal_parts(error);
            assert_eq!(code, "bundle_state_namespace_denied");
            assert!(
                message.contains("ryeos.use.bundle-state.central-auth/realm-a")
                    && message.contains("fp:caller"),
                "{message}"
            );
        }
        // A wildcard use grant for the bundle covers every namespace.
        let wildcard = caps(&["ryeos.use.bundle-state.central-auth/*"]);
        assert!(
            apply_policy(
                &[],
                &[STATE_ACCESS],
                CapabilityPolicy::RootAdmission {
                    caller_scopes: &wildcard,
                }
            )
            .is_ok()
        );
    }

    #[test]
    fn follow_child_keeps_only_a_state_namespace_its_parent_held() {
        let execute = "ryeos.execute.tool.child/run";
        let parent_with = caps(&[execute, STATE_ACCESS]);
        let kept = apply_policy(
            &[],
            &[STATE_ACCESS],
            CapabilityPolicy::FollowChildHybrid {
                parent_effective_caps: &parent_with,
            },
        )
        .unwrap();
        assert_eq!(kept, caps(&[STATE_ACCESS]));

        // A parent that held no namespace (or another one) cannot hand the
        // child a home: the child has no caller to present the use cap.
        for parent in [
            caps(&[execute]),
            caps(&[execute, "ryeos.write.bundle-state.central-auth/realm-b"]),
        ] {
            let error = apply_policy(
                &[],
                &[STATE_ACCESS],
                CapabilityPolicy::FollowChildHybrid {
                    parent_effective_caps: &parent,
                },
            )
            .unwrap_err();
            let (code, _) = refusal_parts(error);
            assert_eq!(code, "bundle_state_namespace_denied");
        }
    }

    #[test]
    fn exact_pinned_continuation_reuses_the_sealed_state_access() {
        // The sealed set already carries the access cap the first admission
        // minted after the caller check; a continuation has no caller scopes
        // and must neither re-judge them nor drift.
        let sealed = caps(&[STATE_ACCESS]);
        let out =
            apply_policy(&[], &[STATE_ACCESS], CapabilityPolicy::ExactPinned(&sealed)).unwrap();
        assert_eq!(out, sealed);
    }

    #[test]
    fn state_home_refusals_carry_their_codes_and_statuses() {
        use ryeos_bundle::runtime_authority::StateHomeRefusal;

        for (refusal, code, status) in [
            (
                StateHomeRefusal::Undeclared {
                    bundle_id: "b".into(),
                    detail: "d".into(),
                },
                "bundle_state_home_undeclared",
                422,
            ),
            (
                StateHomeRefusal::NamespaceInvalid { detail: "d".into() },
                "bundle_state_namespace_invalid",
                400,
            ),
            (
                StateHomeRefusal::NamespaceDenied {
                    bundle_id: "b".into(),
                    namespace: "n".into(),
                    caller: "fp:x".into(),
                },
                "bundle_state_namespace_denied",
                403,
            ),
            (
                StateHomeRefusal::Unavailable { detail: "d".into() },
                "bundle_state_home_unavailable",
                503,
            ),
        ] {
            let BuildAndLaunchError::LaunchPreparation(inner) = state_home_launch_error(refusal)
            else {
                panic!("a state home refusal is a launch-preparation refusal");
            };
            assert_eq!(inner.code(), code);
            assert_eq!(inner.http_status().as_u16(), status, "{code}");
        }
    }

    #[test]
    fn root_admission_refuses_every_uncovered_declared_cap() {
        let scopes = caps(&["ryeos.execute.tool.echo"]);
        let error = apply_policy(
            &[
                "ryeos.execute.tool.echo",
                "ryeos.execute.service.bundle/list",
                "ryeos.fetch.knowledge.x/y",
            ],
            &[],
            CapabilityPolicy::RootAdmission {
                caller_scopes: &scopes,
            },
        )
        .unwrap_err();
        let (code, message) = refusal_parts(error);
        assert_eq!(code, "caller_capability_not_covered");
        assert!(message.contains("`ryeos.execute.service.bundle/list`"));
        assert!(message.contains("`ryeos.fetch.knowledge.x/y`"));
        assert!(!message.contains("`ryeos.execute.tool.echo`"));
        assert!(message.contains("fp:caller"));
        assert!(message.contains("narrow the item's `requires.capabilities.declared`"));
    }

    #[test]
    fn preflight_coverage_refuses_with_the_code_root_admission_would_use() {
        let scopes = caps(&["ryeos.execute.tool.echo"]);
        let error = require_declared_caps_covered(
            caps(&[
                "ryeos.execute.tool.echo",
                "ryeos.execute.service.bundle/list",
            ]),
            &scopes,
            "route:arc/ingest",
            "directive:arc/ingest",
        )
        .unwrap_err();
        let DispatchError::LaunchPolicyForbidden { code, message, .. } = error else {
            panic!("expected a launch-policy refusal");
        };
        assert_eq!(code, "caller_capability_not_covered");
        assert!(message.contains("route:arc/ingest"));
        assert!(message.contains("`ryeos.execute.service.bundle/list`"));
        assert!(!message.contains("`ryeos.execute.tool.echo`"));
        assert!(message.contains("authority.capabilities"));
        assert!(message.contains("narrow the item's `requires.capabilities.declared`"));
    }

    #[test]
    fn preflight_coverage_admits_a_covering_caller_and_refuses_reserved_declarations() {
        assert!(
            require_declared_caps_covered(
                caps(&["ryeos.execute.tool.echo"]),
                &caps(&["ryeos.execute.tool.*"]),
                "fp:caller",
                "directive:x",
            )
            .is_ok()
        );
        assert!(matches!(
            require_declared_caps_covered(
                caps(&["ryeos.get.vault.child/oauth"]),
                &caps(&["*"]),
                "fp:caller",
                "directive:x",
            ),
            Err(DispatchError::CapabilityRejected { .. })
        ));
    }

    #[test]
    fn root_admission_wildcard_caller_covers_and_effective_set_stays_exact() {
        let scopes = caps(&["*"]);
        let out = apply_policy(
            &["ryeos.execute.tool.echo"],
            &[],
            CapabilityPolicy::RootAdmission {
                caller_scopes: &scopes,
            },
        )
        .unwrap();
        assert_eq!(out, caps(&["ryeos.execute.tool.echo"]));
    }

    #[test]
    fn root_admission_manifest_runtime_caps_need_no_caller_coverage() {
        let scopes: Vec<String> = Vec::new();
        let out = apply_policy(
            &[],
            &["ryeos.get.vault.child/oauth"],
            CapabilityPolicy::RootAdmission {
                caller_scopes: &scopes,
            },
        )
        .unwrap();
        assert_eq!(out, caps(&["ryeos.get.vault.child/oauth"]));
        // A scope-less caller still cannot cover a declared cap.
        assert!(
            apply_policy(
                &["ryeos.execute.tool.echo"],
                &[],
                CapabilityPolicy::RootAdmission {
                    caller_scopes: &scopes,
                }
            )
            .is_err()
        );
    }

    fn local_sender(scopes: &[&str]) -> ryeos_engine::contracts::EffectivePrincipal {
        ryeos_engine::contracts::EffectivePrincipal::Local(ryeos_engine::contracts::Principal {
            fingerprint: "fp:sender".to_owned(),
            scopes: caps(scopes),
        })
    }

    #[test]
    fn operator_follow_up_requires_sender_to_cover_sealed_caps() {
        let sealed = caps(&[
            "ryeos.execute.tool.echo",
            "ryeos.runtime.dedicated_session.start",
            "ryeos.get.vault.child/oauth",
        ]);
        // Covering sender (wildcards count); manifest runtime caps need no cover.
        require_sender_covers_sealed_caps(
            &local_sender(&["ryeos.execute.tool.*", "ryeos.runtime.dedicated_session.*"]),
            &sealed,
            "directive:d",
        )
        .unwrap();
        // Uncovering sender is refused with the typed code and every missing cap.
        let (code, message) = refusal_parts(
            require_sender_covers_sealed_caps(
                &local_sender(&["ryeos.execute.tool.echo"]),
                &sealed,
                "directive:d",
            )
            .unwrap_err(),
        );
        assert_eq!(code, "caller_capability_not_covered");
        assert!(message.contains("`ryeos.runtime.dedicated_session.start`"));
        assert!(message.contains("fp:sender"));
        assert!(!message.contains("ryeos.get.vault.child/oauth"));
    }

    #[test]
    fn operator_follow_up_pins_sealed_caps_and_refuses_item_drift() {
        // The operator follow-up uses the machine-continuation pin: the sealed
        // set is what runs, and a live item whose caps changed is refused.
        let sealed = caps(&["ryeos.execute.tool.echo", "ryeos.get.vault.child/oauth"]);
        let out = apply_policy(
            &["ryeos.execute.tool.echo"],
            &["ryeos.get.vault.child/oauth"],
            CapabilityPolicy::ExactPinned(&sealed),
        )
        .unwrap();
        assert_eq!(out, sealed);
        let error = apply_policy(
            &["ryeos.execute.tool.echo", "ryeos.execute.tool.extra"],
            &["ryeos.get.vault.child/oauth"],
            CapabilityPolicy::ExactPinned(&sealed),
        )
        .unwrap_err();
        assert!(error.to_string().contains("continuation capability drift"));
        // The admitted capsule path never re-unions live sources.
        assert_eq!(
            recover_admitted_effective_caps(
                &sealed,
                CapabilityPolicy::ExactPinned(&sealed),
                "tool:echo"
            )
            .unwrap(),
            sealed
        );
    }

    #[test]
    fn capability_policy_exact_pinned_requires_equality() {
        // Equal set (order-insensitive, across both sources) → ok.
        let pinned = caps(&["b", "a"]);
        let out = apply_policy(&["a"], &["b"], CapabilityPolicy::ExactPinned(&pinned)).unwrap();
        assert_eq!(out, caps(&["a", "b"]));
        // Drift (narrower OR wider) → rejected.
        let narrower = caps(&["a"]);
        assert!(apply_policy(&["a", "b"], &[], CapabilityPolicy::ExactPinned(&narrower)).is_err());
        let wider = caps(&["a", "b", "c"]);
        assert!(apply_policy(&["a", "b"], &[], CapabilityPolicy::ExactPinned(&wider)).is_err());
    }

    #[test]
    fn recovery_uses_exact_admitted_capability_closure() {
        let admitted = caps(&["ryeos.execute.tool.echo", "ryeos.get.vault.child/oauth"]);
        assert_eq!(
            recover_admitted_effective_caps(
                &admitted,
                CapabilityPolicy::RootAdmission { caller_scopes: &[] },
                "tool:echo"
            )
            .unwrap(),
            admitted
        );

        let parent = caps(&["ryeos.execute.tool.*"]);
        assert_eq!(
            recover_admitted_effective_caps(
                &admitted,
                CapabilityPolicy::FollowChildHybrid {
                    parent_effective_caps: &parent,
                },
                "tool:echo",
            )
            .unwrap(),
            admitted
        );

        let mismatched = caps(&["ryeos.execute.tool.echo"]);
        assert!(
            recover_admitted_effective_caps(
                &admitted,
                CapabilityPolicy::ExactPinned(&mismatched),
                "tool:echo",
            )
            .is_err()
        );
    }

    // ── Follow-child hybrid: source-aware bounding ──────────────────────
    // Declared (caller-delegated) caps must be covered by the parent and keep the
    // child's exact shape; manifest runtime caps are preserved without parent
    // coverage; the parent must imply the child's execute cap (admission).

    fn hybrid(parent: &[String]) -> CapabilityPolicy<'_> {
        CapabilityPolicy::FollowChildHybrid {
            parent_effective_caps: parent,
        }
    }

    #[test]
    fn follow_hybrid_parent_wildcard_narrows_to_child_exact() {
        // parent execute.tool.* covers child-declared execute.tool.echo; the child
        // keeps its exact shape, NOT the parent wildcard.
        let parent = caps(&["ryeos.execute.tool.*"]);
        let out = apply_policy(&["ryeos.execute.tool.echo"], &[], hybrid(&parent)).unwrap();
        assert_eq!(out, caps(&["ryeos.execute.tool.echo"]));
    }

    #[test]
    fn follow_hybrid_broad_parent_wildcard_does_not_leak() {
        // parent execute.* covers the child cap, but the result is still the
        // child's exact cap — the broad parent grant is never copied in.
        let parent = caps(&["ryeos.execute.*"]);
        let out = apply_policy(&["ryeos.execute.tool.echo"], &[], hybrid(&parent)).unwrap();
        assert_eq!(out, caps(&["ryeos.execute.tool.echo"]));
    }

    #[test]
    fn follow_hybrid_child_wildcard_requires_parent_coverage() {
        // parent has only the exact execute.tool.echo; a child-declared wildcard
        // execute.tool.* is wider than the parent grant → rejected.
        let parent = caps(&["ryeos.execute.tool.echo"]);
        assert!(apply_policy(&["ryeos.execute.tool.*"], &[], hybrid(&parent)).is_err());

        let narrow_parent = caps(&["ryeos.execute.tool.echo", "ryeos.get.vault.?"]);
        assert!(
            apply_policy(&["ryeos.get.vault.*"], &[], hybrid(&narrow_parent)).is_err(),
            "single-character value matching must not authorize a broader delegated pattern"
        );
    }

    #[test]
    fn follow_hybrid_admission_separate_from_run_set() {
        // parent can execute the child AND holds the delegated tool.echo; only the
        // child's declared cap lands in the run-set (admission cap is not added).
        let parent = caps(&["ryeos.execute.tool.echo", "ryeos.execute.tool.echo"]);
        let out = apply_policy(&["ryeos.execute.tool.echo"], &[], hybrid(&parent)).unwrap();
        assert_eq!(out, caps(&["ryeos.execute.tool.echo"]));
    }

    #[test]
    fn follow_hybrid_admission_cap_is_not_added_to_run_set() {
        // Parent may execute the child (admission cap `directive.child`) AND holds
        // the delegated `tool.echo` the child declares. The run-set is exactly the
        // child's declared cap — the execute-child admission grant is NOT inherited.
        let parent = caps(&["ryeos.execute.directive.child", "ryeos.execute.tool.echo"]);
        let out = apply_policy(&["ryeos.execute.tool.echo"], &[], hybrid(&parent)).unwrap();
        assert_eq!(out, caps(&["ryeos.execute.tool.echo"]));
    }

    #[test]
    fn follow_hybrid_missing_delegated_cap_rejected() {
        // parent may execute the child but does NOT hold the delegated tool.echo
        // the child declares → rejected (confused-deputy guard).
        let parent = caps(&["ryeos.execute.tool.echo"]);
        // Parent's execute authority is over the child item itself, but it lacks
        // the *delegated* grant the child declares.
        let out = apply_policy(&["ryeos.execute.service.threads/get"], &[], hybrid(&parent));
        let (code, message) = refusal_parts(out.unwrap_err());
        assert_eq!(code, "caller_capability_not_covered");
        assert!(message.contains("`ryeos.execute.service.threads/get`"));
    }

    #[test]
    fn follow_and_root_refuse_an_uncovered_cap_with_one_code_and_text() {
        // The same declared caps, held by a parent (follow) and by a caller
        // (root admission): the same refusal, naming the same caps.
        let declared = [
            "ryeos.execute.tool.echo",
            "ryeos.execute.service.bundle/list",
            "ryeos.fetch.knowledge.x/y",
        ];
        let held = caps(&["ryeos.execute.tool.echo"]);
        let follow = apply_policy(&declared, &[], hybrid(&held)).unwrap_err();
        let root = apply_policy(
            &declared,
            &[],
            CapabilityPolicy::RootAdmission {
                caller_scopes: &held,
            },
        )
        .unwrap_err();
        assert_eq!(refusal_parts(follow), refusal_parts(root));
    }

    #[test]
    fn a_child_keeps_the_authority_its_own_manifest_grants_and_the_parent_need_not_hold_it() {
        // The one coverage judgment the follow and inline (root admission)
        // paths share: the parent covers the child's declared cap, holds none
        // of the manifest runtime authority the child's own signed manifest
        // grants, and the child is admitted with both in its effective set.
        let declared = ["ryeos.execute.tool.echo"];
        let manifest = ["ryeos.append.bundle-events.echo/some_event"];
        let held = caps(&["ryeos.execute.tool.echo"]);
        assert!(!held.iter().any(|cap| cap == manifest[0]));
        let expected = caps(&[declared[0], manifest[0]]);
        let follow = apply_policy(&declared, &manifest, hybrid(&held)).unwrap();
        let inline = apply_policy(
            &declared,
            &manifest,
            CapabilityPolicy::RootAdmission {
                caller_scopes: &held,
            },
        )
        .unwrap();
        for admitted in [follow, inline] {
            let mut admitted = admitted;
            admitted.sort();
            let mut expected = expected.clone();
            expected.sort();
            assert_eq!(admitted, expected);
        }
        // The same parent still refuses a declared cap it lacks, whatever the
        // manifest grants.
        let lacking =
            apply_policy(&["ryeos.execute.tool.other"], &manifest, hybrid(&held)).unwrap_err();
        assert_eq!(refusal_parts(lacking).0, "caller_capability_not_covered");
    }

    fn write_materializer_fixture(
        bundle_root: &Path,
        bare_name: &str,
        signing_key: &lillux::crypto::Ed25519SigningKey,
    ) -> String {
        write_materializer_fixture_with_bytes(
            bundle_root,
            bare_name,
            signing_key,
            b"not reached by duplicate check",
        )
    }

    fn write_materializer_fixture_with_bytes(
        bundle_root: &Path,
        bare_name: &str,
        signing_key: &lillux::crypto::Ed25519SigningKey,
        bytes: &[u8],
    ) -> String {
        let ai_dir = bundle_root.join(ryeos_engine::AI_DIR);
        let cas = lillux::cas::CasStore::new(ai_dir.join("objects"));
        let blob_hash = cas.store_blob(bytes).unwrap();
        let item_ref = format!("bin/{}/{bare_name}", host_triple());
        let item_source = serde_json::json!({
            "kind": "item_source",
            "item_ref": item_ref.clone(),
            "content_blob_hash": blob_hash.clone(),
            "integrity": format!("sha256:{blob_hash}"),
            "mode": 0o755,
            "signature_info": null,
        });
        let item_source_hash = cas.store_object(&item_source).unwrap();
        let manifest = serde_json::json!({
            "kind": "source_manifest",
            "item_source_hashes": {
                item_ref: item_source_hash,
            },
        });
        let manifest_hash = cas.store_object(&manifest).unwrap();
        let ref_path = ai_dir.join(BUNDLE_MANIFEST_REF);
        std::fs::create_dir_all(ref_path.parent().unwrap()).unwrap();
        let signed_ref = lillux::signature::sign_content(
            &format!(
                "{}\n{manifest_hash}\n",
                ryeos_engine::executor_resolution::EXECUTOR_MANIFEST_REF_DOMAIN,
            ),
            signing_key,
            "#",
            None,
        );
        std::fs::write(ref_path, signed_ref).unwrap();

        lillux::signature::compute_fingerprint(&signing_key.public_key())
    }

    struct ExecutableMaterializerFixture {
        fingerprint: String,
        blob_hash: String,
        blob_path: PathBuf,
        bytes: Vec<u8>,
    }

    fn write_executable_materializer_fixture(
        bundle_root: &Path,
        bare_name: &str,
        signing_key: &lillux::crypto::Ed25519SigningKey,
    ) -> ExecutableMaterializerFixture {
        // A bounded host-native prefix keeps the arch check real without
        // copying the whole debug test binary past the executor size cap.
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(
            &mut std::io::Read::take(
                std::fs::File::open(std::env::current_exe().unwrap()).unwrap(),
                64 * 1024,
            ),
            &mut bytes,
        )
        .unwrap();
        let ai_dir = bundle_root.join(ryeos_engine::AI_DIR);
        let objects_root = ai_dir.join("objects");
        let cas = lillux::cas::CasStore::new(objects_root.clone());
        let blob_hash = cas.store_blob(&bytes).unwrap();
        let item_ref = format!("bin/{}/{bare_name}", host_triple());
        let item_source = serde_json::json!({
            "kind": "item_source",
            "item_ref": item_ref.clone(),
            "content_blob_hash": blob_hash.clone(),
            "integrity": format!("sha256:{blob_hash}"),
            "mode": 0o755,
            "signature_info": null,
        });
        let item_source_hash = cas.store_object(&item_source).unwrap();
        let manifest = serde_json::json!({
            "kind": "source_manifest",
            "item_source_hashes": {
                item_ref: item_source_hash,
            },
        });
        let manifest_hash = cas.store_object(&manifest).unwrap();
        let ref_path = ai_dir.join(BUNDLE_MANIFEST_REF);
        std::fs::create_dir_all(ref_path.parent().unwrap()).unwrap();
        let signed_ref = lillux::signature::sign_content(
            &format!(
                "{}\n{manifest_hash}\n",
                ryeos_engine::executor_resolution::EXECUTOR_MANIFEST_REF_DOMAIN,
            ),
            signing_key,
            "#",
            None,
        );
        std::fs::write(ref_path, signed_ref).unwrap();
        ExecutableMaterializerFixture {
            fingerprint: lillux::signature::compute_fingerprint(&signing_key.public_key()),
            blob_path: lillux::cas::shard_path(&objects_root, "blobs", &blob_hash, ""),
            blob_hash,
            bytes,
        }
    }

    fn materializer_trust_store(
        fixture: &ExecutableMaterializerFixture,
        signing_key: &lillux::crypto::Ed25519SigningKey,
    ) -> ryeos_engine::trust::TrustStore {
        ryeos_engine::trust::TrustStore::from_signers(vec![ryeos_engine::trust::TrustedSigner {
            fingerprint: fixture.fingerprint.clone(),
            verifying_key: signing_key.public_key(),
            label: None,
        }])
    }

    fn focused_test_generation_fingerprint(bundle_roots: &[PathBuf]) -> String {
        let mut generation_identity = Vec::new();
        for root in bundle_roots {
            generation_identity.extend_from_slice(root.as_os_str().as_encoded_bytes());
            generation_identity.push(0);
        }
        format!(
            "focused-test-generation:{}",
            lillux::cas::sha256_hex(&generation_identity)
        )
    }

    fn materialize_test_executor(
        bundle_roots: &[PathBuf],
        executor_ref: &str,
        cache_root: &Path,
        trust_store: &ryeos_engine::trust::TrustStore,
    ) -> Result<MaterializedExecutor, MaterializationError> {
        let bundle_generation_fingerprint = focused_test_generation_fingerprint(bundle_roots);
        let node_trust_fingerprint = trust_store.fingerprint();
        materialize_native_executor_in_generation(
            executor_ref,
            NativeExecutorMaterializationContext {
                bundle_roots,
                cache_root,
                trust_store,
                root_trust_class: ryeos_engine::resolution::TrustClass::TrustedBundle,
                bundle_generation_fingerprint: &bundle_generation_fingerprint,
                node_trust_fingerprint: &node_trust_fingerprint,
                launch_timings: None,
            },
        )
    }

    static MATERIALIZER_TEST_MUTEX: Mutex<()> = Mutex::new(());

    fn materializer_test_guard() -> std::sync::MutexGuard<'static, ()> {
        MATERIALIZER_TEST_MUTEX
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    #[cfg(target_os = "linux")]
    fn write_admitted_executor_blob(cas_root: &Path, bytes: &[u8]) -> String {
        lillux::cas::CasStore::new(cas_root.to_path_buf())
            .store_blob(bytes)
            .unwrap()
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn managed_recovery_reopens_exact_admitted_executor_from_cas() {
        let _guard = materializer_test_guard();
        let tmp = tempfile::tempdir().unwrap();
        let bare = "admitted-recovery-executor";
        let content_hash = write_admitted_executor_blob(tmp.path(), b"previous signed executor");
        let manifest_hash = "b".repeat(64);
        let isolation = ryeos_engine::isolation::IsolationRuntime::disabled_for_authoring();

        let materialized = materialize_admitted_native_executor(
            &format!("native:{bare}"),
            tmp.path(),
            &isolation,
            &content_hash,
            &manifest_hash,
            "trusted-signer",
        )
        .unwrap();

        assert_eq!(materialized.content_hash, content_hash);
        assert_eq!(materialized.bundle_manifest_hash, manifest_hash);
        assert_eq!(materialized.bundle_signer_fingerprint, "trusted-signer");
        assert_eq!(
            materialized.verified_command.identity().content_hash,
            materialized.content_hash
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn managed_recovery_rejects_admitted_executor_blob_with_wrong_bytes() {
        let _guard = materializer_test_guard();
        let tmp = tempfile::tempdir().unwrap();
        let bare = "tampered-recovery-executor";
        let admitted_bytes = b"admitted executor bytes";
        let admitted_hash = write_admitted_executor_blob(tmp.path(), admitted_bytes);
        std::fs::write(
            lillux::cas::shard_path(tmp.path(), "blobs", &admitted_hash, ""),
            vec![b'x'; admitted_bytes.len()],
        )
        .unwrap();
        let isolation = ryeos_engine::isolation::IsolationRuntime::disabled_for_authoring();

        let error = materialize_admitted_native_executor(
            &format!("native:{bare}"),
            tmp.path(),
            &isolation,
            &admitted_hash,
            &"c".repeat(64),
            "trusted-signer",
        )
        .unwrap_err();

        assert!(
            error.to_string().contains("failed its content check"),
            "unexpected error: {error}"
        );
    }

    #[test]
    fn launch_node_requirements_are_judged_on_this_nodes_current_report() {
        use lillux::process_control::{HOST_PROVIDER, HostCapabilities, ProofSource};
        use ryeos_app::node_requirement_admission::NodeCapabilityReportReader;
        let requires = json!({
            "node": [{"name": "persistence:durable_state", "accept": ["measured", "trusted"]}],
            "credential_kinds": {"credential_profile": ["credential:private_home"]},
        });
        let node = |provided: &[&str]| {
            let mut view = HostCapabilities::default();
            for name in provided {
                view.provide(name, ProofSource::Measured, HOST_PROVIDER, "fixture");
            }
            let extensions = ryeos_app::extension_state::ExtensionState::new();
            extensions.insert(std::sync::Arc::new(NodeCapabilityReportReader::new(
                move || Ok(view.clone()),
            )));
            extensions
        };
        let met = admit_launch_node_requirements(
            &node(&["credential:private_home", "persistence:durable_state"]),
            "T-launch-requirements",
            "worker_execution:fixture/login",
            Some(&requires),
        )
        .unwrap();
        // The launch audit records which proof met each entry.
        let facts = launch_runtime_facts_payload(&BTreeMap::new(), &met);
        assert_eq!(
            facts["node_requirements_met_by"],
            json!({
                "requires.credential_kinds.credential_profile": {
                    "credential:private_home": {
                        "name": "credential:private_home",
                        "grade": "measured",
                        "provider": HOST_PROVIDER,
                    },
                },
                "requires.node": {
                    "persistence:durable_state": {
                        "name": "persistence:durable_state",
                        "grade": "measured",
                        "provider": HOST_PROVIDER,
                    },
                },
            })
        );
        // A node that lost the credential home refuses the launch whatever
        // authority it was prepared from: the judgement reads only this
        // node's report, never the capsule.
        let error = admit_launch_node_requirements(
            &node(&["persistence:durable_state"]),
            "T-launch-requirements",
            "worker_execution:fixture/login",
            Some(&requires),
        )
        .unwrap_err();
        let BuildAndLaunchError::NodeRequirementRefused(refused) = error else {
            panic!("not a node requirement refusal");
        };
        let reason = refused.message;
        assert!(
            reason.contains("requires.credential_kinds.credential_profile credential:private_home"),
            "{reason}"
        );
        let error = admit_launch_node_requirements(
            &node(&["persistence:durable_state"]),
            "T-launch-requirements",
            "worker_execution:fixture/login",
            Some(&requires),
        )
        .unwrap_err();
        assert!(!error.retryable_launch_interruption());
        let error = admit_launch_node_requirements(
            &ryeos_app::extension_state::ExtensionState::new(),
            "T-launch-requirements",
            "worker_execution:fixture/login",
            Some(&requires),
        )
        .unwrap_err();
        let BuildAndLaunchError::NodeRequirementRefused(refused) = &error else {
            panic!("not a node requirement refusal: {error}");
        };
        assert_eq!(refused.code.as_str(), "node_capability_report_absent");
        assert!(!error.retryable_launch_interruption());
        // A report that cannot be read just now is not a refusal: it is a
        // transient interruption, so a recovered execution stays recoverable
        // instead of being finalized as failed.
        let unreadable = ryeos_app::extension_state::ExtensionState::new();
        unreadable.insert(std::sync::Arc::new(NodeCapabilityReportReader::new(|| {
            Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "the capability report is being rewritten",
            )
            .into())
        })));
        let error = admit_launch_node_requirements(
            &unreadable,
            "T-launch-requirements",
            "worker_execution:fixture/login",
            Some(&requires),
        )
        .unwrap_err();
        assert!(matches!(error, BuildAndLaunchError::Internal(_)), "{error}");
        assert!(error.retryable_launch_interruption(), "{error}");
        admit_launch_node_requirements(
            &ryeos_app::extension_state::ExtensionState::new(),
            "T-launch-requirements",
            "directive:fixture/plain",
            None,
        )
        .unwrap();
    }

    /// Retry follows the type: every node requirement refusal is final, and
    /// only an unreadable report is retryable.
    #[test]
    fn only_an_unreadable_report_is_a_retryable_launch_interruption() {
        use ryeos_app::node_requirement_admission::{
            NodeReportUnreadable, NodeRequirementRefused, NodeRequirementRefusedCode as Code,
        };
        for code in [
            Code::Unmet,
            Code::ReportAbsent,
            Code::ReportInvalid,
            Code::ReportUnreadablePersistent,
            Code::CredentialKindRefused,
            Code::DeclarationInvalid,
        ] {
            let error = BuildAndLaunchError::NodeRequirementRefused(NodeRequirementRefused::new(
                code,
                "launch refused",
            ));
            assert!(!error.retryable_launch_interruption(), "{}", code.as_str());
            assert!(!error.node_report_unreadable(), "{}", code.as_str());
        }
        let unreadable = BuildAndLaunchError::Internal(anyhow::Error::new(NodeReportUnreadable(
            "state directory busy".to_owned(),
        )));
        assert!(unreadable.retryable_launch_interruption());
        assert!(unreadable.node_report_unreadable());
    }

    #[test]
    fn a_report_that_does_not_stand_refuses_the_launch_permanently() {
        use ryeos_app::node_requirement_admission::NodeCapabilityReportReader;
        let requires = json!({
            "node": [{"name": "persistence:durable_state", "accept": ["measured", "trusted"]}],
        });
        // A stale or unverifiable report cannot clear while the daemon
        // runs, so a recovered launch is refused rather than re-driven.
        let stale = ryeos_app::extension_state::ExtensionState::new();
        stale.insert(std::sync::Arc::new(NodeCapabilityReportReader::new(|| {
            anyhow::bail!("node capability report signature is invalid")
        })));
        let error = admit_launch_node_requirements(
            &stale,
            "T-launch-stale-report",
            "worker_execution:fixture/login",
            Some(&requires),
        )
        .unwrap_err();
        let BuildAndLaunchError::NodeRequirementRefused(refused) = &error else {
            panic!("not a node requirement refusal: {error}");
        };
        assert_eq!(refused.code.as_str(), "node_capability_report_invalid");
        assert!(
            refused.message.contains("signature is invalid"),
            "{}",
            refused.message
        );
        assert!(!error.retryable_launch_interruption());
    }

    /// A launch requiring a job-scope guarantee the node's report refuses
    /// leaves the admission as a typed refusal whose code and unmet entries
    /// are data on the launch failure, the dispatch error, its wire body and
    /// the stored failure record, never a prefix of the message.
    #[test]
    fn a_launch_requiring_an_unenforceable_job_guarantee_carries_its_code_and_unmet_entries() {
        use ryeos_app::node_requirement_admission::NodeCapabilityReportReader;
        for (name, reason) in [
            (
                "limits:job_memory",
                "no delegated cgroup subtree holds a memory ceiling",
            ),
            (
                "isolation:job_controls",
                "this host cannot hide the cgroup filesystem from a job",
            ),
        ] {
            let requires = json!({"node": [{"name": name, "accept": ["measured", "trusted"]}]});
            let extensions = ryeos_app::extension_state::ExtensionState::new();
            extensions.insert(std::sync::Arc::new(NodeCapabilityReportReader::new(
                move || {
                    let mut view = lillux::process_control::HostCapabilities::default();
                    view.refuse(name, reason);
                    Ok(view)
                },
            )));
            let error = admit_launch_node_requirements(
                &extensions,
                "T-unenforceable",
                "tool:fixture/job",
                Some(&requires),
            )
            .unwrap_err();
            let BuildAndLaunchError::NodeRequirementRefused(refused) = &error else {
                panic!("not a node requirement refusal: {error}");
            };
            assert_eq!(refused.code.as_str(), "node_requirement_unmet");
            let [unmet] = refused.unmet.as_slice() else {
                panic!("expected one unmet entry: {:?}", refused.unmet);
            };
            assert_eq!(unmet.list, "requires.node");
            assert_eq!(unmet.label, name);
            assert_eq!(unmet.names, [name]);
            assert_eq!(unmet.reason, reason);
            // The failure the launch leaves on its thread.
            let retained = retained_launch_failure(&error);
            assert_eq!(retained["code"], "node_requirement_unmet");
            assert_eq!(
                retained["details"]["unmet"][0],
                json!({
                    "list": "requires.node",
                    "label": name,
                    "names": [name],
                    "reason": reason,
                })
            );
            // The dispatch error and its wire body.
            let dispatch = error.into_dispatch_error("tool:fixture/job");
            assert_eq!(dispatch.code(), "node_requirement_unmet");
            let body = crate::structured_error::dispatch_error_value(&dispatch);
            assert_eq!(body["code"], "node_requirement_unmet");
            assert_eq!(body["details"]["unmet"][0]["label"], name);
            assert_eq!(body["details"]["unmet"][0]["names"], json!([name]));
            assert_eq!(body["details"]["unmet"][0]["reason"], reason);
            assert!(
                !body["error"]
                    .as_str()
                    .unwrap()
                    .starts_with("node_requirement_unmet"),
                "the code is a field, never a message prefix"
            );
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_claimed_launch_interrupted_transiently_leaves_its_row_created() {
        let (_temp, _store_owner, state) =
            crate::augmentations::compose_context_positions::tests::lifecycle_test_state();
        let created = |thread_id: &str| {
            state
                .state_store
                .create_thread_for_test(
                    &crate::augmentations::compose_context_positions::tests::augmentation_child_record(
                        thread_id,
                    ),
                )
                .unwrap();
            let ThreadLaunchClaimOutcome::Claimed(claim) =
                ThreadLaunchClaim::acquire(&state, thread_id).unwrap()
            else {
                panic!("fixture row was already claimed");
            };
            claim
        };
        let status = |thread_id: &str| {
            state
                .state_store
                .get_thread(thread_id)
                .unwrap()
                .unwrap()
                .status
        };

        // A node report that could not be read just now: the follow child
        // stays `created` for the follow reconciler to re-drive.
        let claim = created("T-follow-interrupted");
        let owner = claim.canonical_owner().unwrap();
        let interrupted = BuildAndLaunchError::Internal(anyhow::Error::new(
            ryeos_app::node_requirement_admission::NodeReportUnreadable(
                "the report could not be read".to_owned(),
            ),
        ));
        let returned = settle_claimed_launch_failure(
            &state,
            "T-follow-interrupted",
            "T-follow-interrupted",
            &owner,
            interrupted,
            "follow-child launch",
        );
        assert!(returned.node_report_unreadable(), "{returned}");
        assert!(
            !follow_child_error_is_a_refusal(&returned),
            "a held-open follow child is not recorded as refused"
        );
        assert_eq!(status("T-follow-interrupted"), "created");
        drop(claim);

        // Any other transient failure is not held open: an unavailable
        // service finalizes the row failed with its reason.
        let claim = created("T-follow-unavailable");
        let owner = claim.canonical_owner().unwrap();
        let unavailable = BuildAndLaunchError::LaunchPreparation(Box::new(
            crate::dispatch_error::DispatchError::ServiceUnavailable {
                service_ref: "service:fixture/offline".to_owned(),
                mode: "standalone".to_owned(),
                requires: "daemon".to_owned(),
            },
        ));
        assert!(unavailable.retryable_launch_interruption());
        assert!(!unavailable.node_report_unreadable());
        assert!(follow_child_error_is_a_refusal(&unavailable));
        let returned = settle_claimed_launch_failure(
            &state,
            "T-follow-unavailable",
            "T-follow-unavailable",
            &owner,
            unavailable,
            "follow-child launch",
        );
        assert!(matches!(
            returned,
            BuildAndLaunchError::LaunchPreparation(_)
        ));
        assert!(returned.to_string().contains("unavailable"), "{returned}");
        assert_eq!(status("T-follow-unavailable"), "failed");
        drop(claim);

        // A refusal is final: the row is finalized failed.
        let claim = created("T-follow-refused");
        let owner = claim.canonical_owner().unwrap();
        let refused = BuildAndLaunchError::CapabilityRejected {
            reason: "launch refused: this node cannot prove what it requires".to_owned(),
        };
        let returned = settle_claimed_launch_failure(
            &state,
            "T-follow-refused",
            "T-follow-refused",
            &owner,
            refused,
            "follow-child launch",
        );
        assert!(matches!(
            returned,
            BuildAndLaunchError::CapabilityRejected { .. }
        ));
        assert_eq!(status("T-follow-refused"), "failed");
        drop(claim);
    }

    #[test]
    fn managed_recovery_requires_admitted_executor_signer_to_remain_trusted() {
        let key = lillux::crypto::Ed25519SigningKey::from_seed(&[76u8; 32]);
        let fingerprint = lillux::signature::compute_fingerprint(&key.public_key());
        let empty = ryeos_engine::trust::TrustStore::from_signers(Vec::new());
        let error = ensure_admitted_executor_signer_trusted(
            &empty,
            "native:revoked-executor",
            &fingerprint,
        )
        .unwrap_err();
        assert!(matches!(
            error,
            MaterializationError::ExecutorUntrusted { .. }
        ));

        let trusted = ryeos_engine::trust::TrustStore::from_signers(vec![
            ryeos_engine::trust::TrustedSigner {
                fingerprint: fingerprint.clone(),
                verifying_key: key.public_key(),
                label: None,
            },
        ]);
        ensure_admitted_executor_signer_trusted(&trusted, "native:trusted-executor", &fingerprint)
            .unwrap();
    }

    #[test]
    fn managed_recovery_verifies_the_exact_signed_descriptor_document() {
        let key = lillux::crypto::Ed25519SigningKey::from_seed(&[77u8; 32]);
        let fingerprint = lillux::signature::compute_fingerprint(&key.public_key());
        let trust = ryeos_engine::trust::TrustStore::from_signers(vec![
            ryeos_engine::trust::TrustedSigner {
                fingerprint: fingerprint.clone(),
                verifying_key: key.public_key(),
                label: None,
            },
        ]);
        let body = "kind: runtime\nserves: directive\n";
        let document = lillux::signature::sign_content(body, &key, "#", None);
        let content_hash = lillux::signature::content_hash(body);

        assert_eq!(
            verify_admitted_signed_descriptor_document(
                &document,
                &content_hash,
                &fingerprint,
                &trust,
            )
            .unwrap(),
            body
        );

        let tampered = document.replace("directive", "graph");
        assert!(
            verify_admitted_signed_descriptor_document(
                &tampered,
                &content_hash,
                &fingerprint,
                &trust,
            )
            .is_err()
        );
        let revoked = ryeos_engine::trust::TrustStore::from_signers(Vec::new());
        assert!(
            verify_admitted_signed_descriptor_document(
                &document,
                &content_hash,
                &fingerprint,
                &revoked,
            )
            .is_err()
        );
    }

    #[test]
    fn materializer_keeps_distinct_names_with_identical_executor_bytes() {
        let _guard = materializer_test_guard();
        let tmp = tempfile::tempdir().unwrap();
        let first_bundle = tmp.path().join("first-bundle");
        let second_bundle = tmp.path().join("second-bundle");
        let cache_root = tmp.path().join("state");
        let key = lillux::crypto::Ed25519SigningKey::from_seed(&[75u8; 32]);
        let first_fixture =
            write_executable_materializer_fixture(&first_bundle, "first-executor", &key);
        let second_fixture =
            write_executable_materializer_fixture(&second_bundle, "second-executor", &key);
        assert_eq!(first_fixture.blob_hash, second_fixture.blob_hash);
        let trust_store = materializer_trust_store(&first_fixture, &key);
        let roots = vec![first_bundle, second_bundle];

        let first =
            materialize_test_executor(&roots, "native:first-executor", &cache_root, &trust_store)
                .unwrap();
        let second =
            materialize_test_executor(&roots, "native:second-executor", &cache_root, &trust_store)
                .unwrap();

        assert_ne!(first.path, second.path);
        assert_eq!(std::fs::read(&first.path).unwrap(), first_fixture.bytes);
        assert_eq!(std::fs::read(&second.path).unwrap(), second_fixture.bytes);
    }

    #[test]
    fn materializer_rejects_duplicate_native_executor_instead_of_first_root_wins() {
        let _guard = materializer_test_guard();
        let tmp = tempfile::tempdir().unwrap();
        let first = tmp.path().join("first");
        let second = tmp.path().join("second");
        let key = lillux::crypto::Ed25519SigningKey::from_seed(&[71u8; 32]);
        let fingerprint = write_materializer_fixture(&first, "shared-executor", &key);
        write_materializer_fixture_with_bytes(
            &second,
            "shared-executor",
            &key,
            b"different executor bytes",
        );
        let trust_store = ryeos_engine::trust::TrustStore::from_signers(vec![
            ryeos_engine::trust::TrustedSigner {
                fingerprint,
                verifying_key: key.public_key(),
                label: None,
            },
        ]);

        let error = materialize_test_executor(
            &[first.clone(), second.clone()],
            "native:shared-executor",
            tmp.path(),
            &trust_store,
        )
        .expect_err("root order must not select between duplicate executor identities");
        let message = error.to_string();
        assert!(message.contains("published by both"));
        assert!(message.contains("differing signed item sources"));
        assert!(message.contains(&first.display().to_string()));
        assert!(message.contains(&second.display().to_string()));
    }

    #[test]
    fn materializer_accepts_byte_identical_duplicate_from_first_root() {
        let _guard = materializer_test_guard();
        let tmp = tempfile::tempdir().unwrap();
        let first = tmp.path().join("first");
        let second = tmp.path().join("second");
        let cache_root = tmp.path().join("state");
        let key = lillux::crypto::Ed25519SigningKey::from_seed(&[76u8; 32]);
        let first_fixture = write_executable_materializer_fixture(&first, "shared-executor", &key);
        let second_fixture =
            write_executable_materializer_fixture(&second, "shared-executor", &key);
        assert_eq!(first_fixture.blob_hash, second_fixture.blob_hash);
        let trust_store = materializer_trust_store(&first_fixture, &key);

        let materialized = materialize_test_executor(
            &[first, second],
            "native:shared-executor",
            &cache_root,
            &trust_store,
        )
        .expect("identical signed copies leave nothing to select between");

        assert_eq!(
            std::fs::read(&materialized.path).unwrap(),
            first_fixture.bytes
        );
    }

    #[test]
    fn materializer_repairs_corrupt_target_from_a_fully_verified_chain() {
        let _guard = materializer_test_guard();
        let tmp = tempfile::tempdir().unwrap();
        let bundle = tmp.path().join("bundle");
        let cache_root = tmp.path().join("state");
        let key = lillux::crypto::Ed25519SigningKey::from_seed(&[72u8; 32]);
        let fixture = write_executable_materializer_fixture(&bundle, "repair-executor", &key);
        let trust_store = materializer_trust_store(&fixture, &key);
        let materialized = materialize_test_executor(
            std::slice::from_ref(&bundle),
            "native:repair-executor",
            &cache_root,
            &trust_store,
        )
        .unwrap();
        std::fs::write(&materialized.path, b"corrupt materialized target").unwrap();

        let repaired = materialize_test_executor(
            std::slice::from_ref(&bundle),
            "native:repair-executor",
            &cache_root,
            &trust_store,
        )
        .unwrap();

        assert_eq!(repaired.content_hash, fixture.blob_hash);
        assert_eq!(std::fs::read(&repaired.path).unwrap(), fixture.bytes);
        let executor_cache = cache_root.join("cache").join("executors");
        assert!(!std::fs::read_dir(executor_cache).unwrap().any(|entry| {
            entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".quarantine.")
        }));
    }

    #[test]
    fn verified_chain_cache_hit_skips_redundant_cas_blob_read_and_reuses_pinned_target() {
        let _guard = materializer_test_guard();
        let tmp = tempfile::tempdir().unwrap();
        let bundle = tmp.path().join("bundle");
        let cache_root = tmp.path().join("state");
        let key = lillux::crypto::Ed25519SigningKey::from_seed(&[74u8; 32]);
        let fixture = write_executable_materializer_fixture(&bundle, "cached-executor", &key);
        let trust_store = materializer_trust_store(&fixture, &key);
        let first = materialize_test_executor(
            std::slice::from_ref(&bundle),
            "native:cached-executor",
            &cache_root,
            &trust_store,
        )
        .unwrap();
        std::fs::remove_file(&fixture.blob_path).unwrap();

        let second = materialize_test_executor(
            std::slice::from_ref(&bundle),
            "native:cached-executor",
            &cache_root,
            &trust_store,
        )
        .expect("exact generation/trust/manifest identity may reuse the verified chain");

        assert_eq!(first.path, second.path);
        assert_eq!(std::fs::read(&second.path).unwrap(), fixture.bytes);
    }

    #[cfg(unix)]
    #[test]
    fn weak_cache_directory_permissions_force_repair() {
        let _guard = materializer_test_guard();
        use std::os::unix::fs::PermissionsExt as _;

        let tmp = tempfile::tempdir().unwrap();
        let bundle = tmp.path().join("bundle");
        let cache_root = tmp.path().join("state");
        let key = lillux::crypto::Ed25519SigningKey::from_seed(&[77u8; 32]);
        let fixture = write_executable_materializer_fixture(&bundle, "weak-cache-executor", &key);
        let trust_store = materializer_trust_store(&fixture, &key);
        let materialized = materialize_test_executor(
            std::slice::from_ref(&bundle),
            "native:weak-cache-executor",
            &cache_root,
            &trust_store,
        )
        .unwrap();
        let blob_dir = materialized.path.parent().unwrap();
        std::fs::set_permissions(blob_dir, std::fs::Permissions::from_mode(0o777)).unwrap();

        let repaired = materialize_test_executor(
            std::slice::from_ref(&bundle),
            "native:weak-cache-executor",
            &cache_root,
            &trust_store,
        )
        .unwrap();
        assert_eq!(std::fs::read(&repaired.path).unwrap(), fixture.bytes);
    }

    #[cfg(unix)]
    #[test]
    fn full_hash_detects_same_size_rewrite_with_restored_mtime() {
        let _guard = materializer_test_guard();
        use std::os::unix::fs::MetadataExt as _;

        let tmp = tempfile::tempdir().unwrap();
        let bundle = tmp.path().join("bundle");
        let cache_root = tmp.path().join("state");
        let key = lillux::crypto::Ed25519SigningKey::from_seed(&[75u8; 32]);
        let fixture = write_executable_materializer_fixture(&bundle, "ctime-executor", &key);
        let trust_store = materializer_trust_store(&fixture, &key);
        let first = materialize_test_executor(
            std::slice::from_ref(&bundle),
            "native:ctime-executor",
            &cache_root,
            &trust_store,
        )
        .unwrap();
        std::thread::sleep(std::time::Duration::from_secs(1));
        let pinned = materialize_test_executor(
            std::slice::from_ref(&bundle),
            "native:ctime-executor",
            &cache_root,
            &trust_store,
        )
        .unwrap();
        let before = std::fs::metadata(&pinned.path).unwrap();
        let mut corrupt = fixture.bytes.clone();
        corrupt[0] ^= 0xff;
        std::fs::write(&pinned.path, &corrupt).unwrap();
        lillux::tree_entry::test_support::set_modification_time(
            &pinned.path,
            before.mtime(),
            before.mtime_nsec(),
        )
        .unwrap();
        let tampered = std::fs::metadata(&pinned.path).unwrap();
        assert_eq!(tampered.len(), before.len());
        assert_eq!(tampered.mtime(), before.mtime());
        assert_eq!(tampered.mtime_nsec(), before.mtime_nsec());
        assert_ne!(
            (tampered.ctime(), tampered.ctime_nsec()),
            (before.ctime(), before.ctime_nsec())
        );

        let repaired = materialize_test_executor(
            std::slice::from_ref(&bundle),
            "native:ctime-executor",
            &cache_root,
            &trust_store,
        )
        .unwrap();
        assert_eq!(std::fs::read(&repaired.path).unwrap(), fixture.bytes);
        assert_eq!(
            first.verified_command.identity().content_hash,
            repaired.verified_command.identity().content_hash
        );
    }

    #[cfg(unix)]
    #[test]
    fn materialized_descriptor_survives_path_substitution_without_inode_rebinding() {
        let _guard = materializer_test_guard();
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

        let tmp = tempfile::tempdir().unwrap();
        let bundle = tmp.path().join("bundle");
        let cache_root = tmp.path().join("state");
        let key = lillux::crypto::Ed25519SigningKey::from_seed(&[76u8; 32]);
        let fixture = write_executable_materializer_fixture(&bundle, "descriptor-executor", &key);
        let trust_store = materializer_trust_store(&fixture, &key);
        let materialized = materialize_test_executor(
            std::slice::from_ref(&bundle),
            "native:descriptor-executor",
            &cache_root,
            &trust_store,
        )
        .unwrap();
        let held_inode = materialized
            .verified_command
            .executable()
            .file_identity()
            .unwrap()
            .inode();
        let displaced = materialized.path.with_extension("displaced");
        std::fs::rename(&materialized.path, &displaced).unwrap();
        std::fs::write(&materialized.path, vec![0u8; fixture.bytes.len()]).unwrap();
        std::fs::set_permissions(&materialized.path, std::fs::Permissions::from_mode(0o755))
            .unwrap();
        assert_ne!(
            std::fs::metadata(&materialized.path).unwrap().ino(),
            held_inode
        );

        let exact = materialized.verified_command.executable();
        let (bytes, _) = exact
            .read_regular_file_stable_bounded(fixture.bytes.len() as u64)
            .unwrap();
        assert_eq!(bytes, fixture.bytes);
        assert_eq!(exact.file_identity().unwrap().inode(), held_inode);
    }

    #[test]
    fn materializer_quarantines_bad_target_when_full_chain_repair_fails() {
        let _guard = materializer_test_guard();
        let tmp = tempfile::tempdir().unwrap();
        let bundle = tmp.path().join("bundle");
        let cache_root = tmp.path().join("state");
        let key = lillux::crypto::Ed25519SigningKey::from_seed(&[73u8; 32]);
        let fixture =
            write_executable_materializer_fixture(&bundle, "failed-repair-executor", &key);
        let trust_store = materializer_trust_store(&fixture, &key);
        let materialized = materialize_test_executor(
            std::slice::from_ref(&bundle),
            "native:failed-repair-executor",
            &cache_root,
            &trust_store,
        )
        .unwrap();
        std::fs::write(&materialized.path, b"corrupt materialized target").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&fixture.blob_path, std::fs::Permissions::from_mode(0o600))
                .unwrap();
        }
        std::fs::write(&fixture.blob_path, b"corrupt CAS blob").unwrap();

        materialize_test_executor(
            std::slice::from_ref(&bundle),
            "native:failed-repair-executor",
            &cache_root,
            &trust_store,
        )
        .expect_err("corrupt CAS bytes must prevent repair");

        let executor_cache = cache_root.join("cache").join("executors");
        let remaining_entries = std::fs::read_dir(&executor_cache)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect::<Vec<_>>();
        assert!(
            !materialized.path.exists(),
            "failed repair left the original target; cache entries: {remaining_entries:?}"
        );
        assert!(std::fs::read_dir(executor_cache).unwrap().any(|entry| {
            entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .starts_with(".quarantine.")
        }));
    }

    #[test]
    fn follow_hybrid_preserves_child_manifest_runtime_caps() {
        // A manifest-minted runtime cap the parent does NOT hold is preserved —
        // it's the child's own signed authority, not delegated from the parent.
        let parent = caps(&["ryeos.execute.tool.*"]);
        let out = apply_policy(
            &["ryeos.execute.tool.echo"],
            &["ryeos.get.vault.child-bundle/oauth"],
            hybrid(&parent),
        )
        .unwrap();
        assert_eq!(
            out,
            caps(&[
                "ryeos.execute.tool.echo",
                "ryeos.get.vault.child-bundle/oauth"
            ])
        );
    }

    #[test]
    fn host_triple_matches_rustc_host() {
        // The bundle build pipeline writes binaries under
        // `bin/<triple>/<name>` where `<triple>` is `rustc -vV | grep ^host:`
        // (see `crates/tools/core-tools/tests/bundles/build_bundle_smoke.rs::host_triple`). The
        // daemon's `host_triple()` MUST produce the same string or
        // materialization will silently fail to find the binary.
        let output = std::process::Command::new("rustc")
            .args(["-vV"])
            .output()
            .expect("rustc -vV");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let rustc_host = stdout
            .lines()
            .find_map(|l| l.strip_prefix("host:"))
            .expect("rustc -vV must report host:")
            .trim()
            .to_string();

        assert_eq!(
            host_triple(),
            rustc_host,
            "daemon host_triple() must match `rustc -vV | grep ^host:` so that \
             bundle binaries written at `bin/<triple>/<name>` resolve. If this \
             fails, check crates/bin/daemon/build.rs forwards Cargo's TARGET env var.",
        );

        // Format sanity: rustc host triples have either 3 segments (e.g.
        // x86_64-apple-darwin) or 4 (e.g. x86_64-unknown-linux-gnu). The
        // V5.1 bug produced 3-segment Linux triples missing the ABI.
        let segs = host_triple().split('-').count();
        assert!(
            (3..=4).contains(&segs),
            "host_triple() {:?} should have 3 or 4 dash-separated segments, got {}",
            host_triple(),
            segs,
        );
        if cfg!(target_os = "linux") {
            assert_eq!(
                segs,
                4,
                "linux rustc triples include an ABI segment (gnu/musl); got {:?}",
                host_triple(),
            );
        }
    }

    use ryeos_engine::resolution::{KindComposedView, TrustClass};
    use std::collections::HashMap;

    #[test]
    fn enforce_trust_blocks_unsigned() {
        let err = refuse_unsigned_effective_trust(
            TrustClass::Unsigned,
            "directive:my/agent",
            "directive",
        )
        .unwrap_err();
        assert_eq!(err.code(), "effective_trust_unsigned");
        assert_eq!(err.http_status(), axum::http::StatusCode::FORBIDDEN);
        assert!(matches!(
            &err,
            DispatchError::LaunchPolicyForbidden { binding: None, .. }
        ));
        let msg = format!("{err}");
        assert!(msg.contains("refusing to launch"));
        assert!(msg.contains("unsigned"));
        assert!(msg.contains("directive:my/agent"));
    }

    #[test]
    fn enforce_trust_allows_trusted_classes() {
        for cls in [
            TrustClass::TrustedBundle,
            TrustClass::TrustedProject,
            TrustClass::UntrustedProject,
        ] {
            refuse_unsigned_effective_trust(cls, "directive:x", "directive")
                .unwrap_or_else(|e| panic!("{cls:?} should pass, got: {e}"));
        }
    }

    fn view_with_caps(caps: Vec<&str>) -> KindComposedView {
        let mut policy_facts = HashMap::new();
        policy_facts.insert(
            POLICY_FACT_EFFECTIVE_CAPS.to_string(),
            serde_json::Value::Array(
                caps.into_iter()
                    .map(|c| serde_json::Value::String(c.to_string()))
                    .collect(),
            ),
        );
        KindComposedView {
            composed: serde_json::json!({}),
            derived: HashMap::new(),
            policy_facts,
        }
    }

    #[test]
    fn caps_passed_through_from_policy_fact() {
        let view = view_with_caps(vec!["ryeos.execute.tool.bash", "ryeos.execute.tool.read"]);
        let caps = derive_effective_caps(&view);
        assert_eq!(
            caps,
            vec!["ryeos.execute.tool.bash", "ryeos.execute.tool.read"]
        );
    }

    #[test]
    fn missing_policy_fact_yields_empty_caps() {
        let view = KindComposedView::identity(serde_json::json!({}));
        let caps = derive_effective_caps(&view);
        assert!(caps.is_empty(), "expected deny-all, got: {caps:?}");
    }

    #[test]
    fn materialization_error_messages_are_descriptive() {
        let cases: Vec<(MaterializationError, &str)> = vec![
            (
                MaterializationError::ExecutorUnavailable {
                    executor_ref: "tool:my/bash".into(),
                    detail: "not in manifest".into(),
                },
                "tool:my/bash",
            ),
            (
                MaterializationError::ManifestError("bad json".into()),
                "bad json",
            ),
            (
                MaterializationError::ResolutionFailed {
                    executor_ref: "tool:x/y".into(),
                    detail: "no such ref".into(),
                },
                "tool:x/y",
            ),
            (
                MaterializationError::BlobNotFound {
                    hash: "sha256:abc123".into(),
                },
                "sha256:abc123",
            ),
            (
                MaterializationError::ArchCheckFailed {
                    executor_ref: "tool:x/y".into(),
                    detail: "x86_64 vs aarch64".into(),
                },
                "x86_64",
            ),
            (
                MaterializationError::MaterializationFailed {
                    executor_ref: "tool:x/y".into(),
                    detail: "disk full".into(),
                },
                "disk full",
            ),
            (
                MaterializationError::ResourceLimit {
                    resource: "verification_in_flight",
                    requested: 129,
                    available: 0,
                    limit: 128,
                },
                "verification_in_flight",
            ),
        ];
        for (err, expected_substr) in cases {
            let msg = format!("{err}");
            assert!(
                msg.contains(expected_substr),
                "expected {:?} to contain {:?}",
                msg,
                expected_substr,
            );
        }
    }

    #[test]
    fn a_handoff_successor_records_the_target_policy_and_a_continuation_keeps_its_own() {
        use ryeos_engine::contracts::CancellationMode;
        // The target node's own signed execution config.
        let target_policy =
            ryeos_engine::execution_policy::ExecutionPolicyResolver::resolve_from_value_for_item(
                &serde_json::json!({
                    "defaults": { "cancellation_mode": "graceful", "cancellation_grace_secs": 2 }
                }),
                &ryeos_engine::canonical_ref::CanonicalRef::parse("directive:x").unwrap(),
                None,
                None,
            )
            .unwrap();
        // A remote handoff successor's seed carries no node-local policy, so
        // it records the target's, never the source's.
        assert_eq!(
            attach_stop_policy(None, &target_policy),
            CancellationMode::Graceful { grace_secs: 2 }
        );
        // A same-node continuation seeds its source's policy, which is kept.
        assert_eq!(
            attach_stop_policy(Some(CancellationMode::Hard), &target_policy),
            CancellationMode::Hard
        );
    }

    #[test]
    fn planning_check_only_maps_the_typed_inactive_marker_to_cancellation() {
        let cancelled = map_launch_planning_check_error(
            ryeos_app::state_store::LaunchPlanningInactive.into(),
            "T-internal",
            "authoritative thread publication",
        );
        assert!(matches!(cancelled, BuildAndLaunchError::LaunchCancelled {
            thread_id,
            stage: "authoritative thread publication",
            ..
        } if thread_id == "T-internal"));

        let internal = map_launch_planning_check_error(
            anyhow::anyhow!("runtime database unavailable"),
            "T-internal",
            "authoritative thread publication",
        );
        assert!(matches!(internal, BuildAndLaunchError::Internal(_)));
    }

    #[test]
    fn build_and_launch_error_from_serde_json() {
        let json_err = serde_json::from_str::<Value>("{bad").unwrap_err();
        let err = BuildAndLaunchError::from(json_err);
        let msg = format!("{err}");
        assert!(!msg.is_empty());
    }

    #[test]
    fn build_and_launch_error_from_io() {
        let io_err = std::io::Error::new(std::io::ErrorKind::NotFound, "file gone");
        let err = BuildAndLaunchError::from(io_err);
        let msg = format!("{err}");
        assert!(msg.contains("file gone"));
    }

    #[test]
    fn parent_context_clamps_child_limits_and_increments_spawn_depth() {
        let parent_hard_limits = HardLimits {
            turns: 6,
            tokens: 1_000,
            spend_usd: ryeos_accounting::UsdNanos::parse_canonical("0.25").unwrap(),
            spawns: 2,
            depth: 3,
            duration_seconds: 45,
            aggregate: Default::default(),
            deadline: Default::default(),
            runtime: BTreeMap::from([
                ("actions".to_string(), 4),
                ("payload_bytes".to_string(), 8_192),
            ]),
            runtime_contract: Some("example-runtime/v1".to_string()),
        };
        let ctx = crate::dispatch::ParentExecutionContext {
            parent_thread_id: "T-parent".to_string(),
            hard_limits: serde_json::to_value(&parent_hard_limits).unwrap(),
            depth: 4,
            accounting_scope: None,
            thread_ceiling: ryeos_state::objects::ThreadWorkloadCeiling::node_root(),
            evaluator_origin_chain: None,
            hook_owned: false,
        };

        let parent_limits = parent_limits_from_context(Some(&ctx))
            .expect("parent hard limits parse")
            .expect("parent hard limits present");
        let requested = LimitValues {
            turns: 20,
            tokens: 20_000,
            spend_usd: ryeos_accounting::UsdNanos::parse_canonical("2").unwrap(),
            spawns: 10,
            depth: 8,
            duration_seconds: 300,
            aggregate: Default::default(),
            deadline: Default::default(),
            runtime: BTreeMap::from([
                ("actions".to_string(), 12),
                ("payload_bytes".to_string(), 65_536),
            ]),
        };
        let hard = compute_effective_limits(
            Some(&requested),
            &LimitValues::default(),
            &LimitCaps::default(),
            Some(&parent_limits),
            &ryeos_engine::runtime_registry::RuntimeLimitsDecl {
                config_identity: Some("example-runtime/limits".to_string()),
                contract: Some("example-runtime/v1".to_string()),
                dimensions: BTreeMap::from([
                    ("actions".to_string(), u32::MAX.into()),
                    ("payload_bytes".to_string(), 1_073_741_824),
                ]),
            },
        );

        assert_eq!(hard.turns, 6);
        assert_eq!(hard.runtime_limit("actions"), 4);
        assert_eq!(hard.tokens, 1_000);
        assert_eq!(hard.runtime_limit("payload_bytes"), 8_192);
        assert_eq!(
            hard.spend_usd,
            ryeos_accounting::UsdNanos::parse_canonical("0.25").unwrap()
        );
        assert_eq!(hard.spawns, 2);
        assert_eq!(hard.depth, 3);
        assert_eq!(hard.duration_seconds, 45);
        assert_eq!(launch_depth_from_context(Some(&ctx)), 5);
    }

    #[test]
    fn launch_ceiling_carries_the_parents_and_only_a_rootless_launch_is_unbounded() {
        use ryeos_state::objects::{
            ThreadEffectCeiling, ThreadWorkloadCeiling, ThreadWorkspaceCeiling,
        };
        let bounded = |max_effect_class| ThreadWorkloadCeiling::Bounded {
            max_effect_class,
            workspace_access: ThreadWorkspaceCeiling::ImmutableCurrentGeneration,
        };
        let recorded = bounded(ThreadEffectCeiling::Recorded);
        let sealed = bounded(ThreadEffectCeiling::Sealed);
        assert_eq!(combine_launch_ceilings(None, Some(recorded)), recorded);
        assert_eq!(combine_launch_ceilings(Some(sealed), None), sealed);
        assert_eq!(
            combine_launch_ceilings(Some(sealed), Some(recorded)),
            recorded,
            "a resumed launch never widens past its parent"
        );
        assert_eq!(
            combine_launch_ceilings(None, None),
            ThreadWorkloadCeiling::node_root()
        );
    }

    fn recorded_bounded_ceiling() -> ryeos_state::objects::ThreadWorkloadCeiling {
        ryeos_state::objects::ThreadWorkloadCeiling::Bounded {
            max_effect_class: ryeos_state::objects::ThreadEffectCeiling::Recorded,
            workspace_access:
                ryeos_state::objects::ThreadWorkspaceCeiling::ImmutableCurrentGeneration,
        }
    }

    fn ceiling_parent_context(
        thread_ceiling: ryeos_state::objects::ThreadWorkloadCeiling,
    ) -> crate::dispatch::ParentExecutionContext {
        crate::dispatch::ParentExecutionContext {
            parent_thread_id: "T-parent".to_string(),
            hard_limits: json!({}),
            depth: 0,
            accounting_scope: None,
            thread_ceiling,
            evaluator_origin_chain: None,
            hook_owned: false,
        }
    }

    fn ceiling_launch_metadata(
        thread_ceiling: ryeos_state::objects::ThreadWorkloadCeiling,
    ) -> ryeos_app::launch_metadata::RuntimeLaunchMetadata {
        use ryeos_engine::contracts::{EffectivePrincipal, ExecutionHints, Principal};
        ryeos_app::launch_metadata::RuntimeLaunchMetadata::default().with_resume_context(
            ryeos_app::launch_metadata::ResumeContext {
                kind: "directive".into(),
                item_ref: "directive:test/item".into(),
                ref_bindings: BTreeMap::new(),
                product_selections: Vec::new(),
                launch_mode: "detached".into(),
                parameters: json!({}),
                project_context: ryeos_engine::contracts::ProjectContext::None,
                project_authority: ryeos_state::objects::ExecutionProjectAuthority::PROJECTLESS,
                lifecycle_authority:
                    ryeos_state::objects::ExecutionLifecycleAuthority::DAEMON_RESTARTABLE,
                stable_project_identity: None,
                local_overlay_root: None,
                original_snapshot_hash: None,
                original_pushed_head_ref: None,
                state_root: None,
                current_site_id: "site:test".into(),
                origin_site_id: "site:test".into(),
                requested_by: EffectivePrincipal::Local(Principal {
                    fingerprint: "fp:test".into(),
                    scopes: vec!["execute".into()],
                }),
                execution_hints: ExecutionHints::default(),
                scheduled_fire: None,
                effective_caps: Vec::new(),
                parent_delegation_caps: None,
                thread_ceiling,
                workspace_input: None,
                evaluator_origin_chain: None,
                executor_ref: None,
                runtime_ref: None,
                live_root_identity: None,
                confined_workspace: None,
            },
        )
    }

    fn sealed_effect_authority(
        class: Option<ryeos_effect_contract::EffectClass>,
    ) -> ryeos_effect_contract::AdmittedExternalEffectAuthority {
        ryeos_effect_contract::AdmittedExternalEffectAuthority {
            authority_family: "provider".to_owned(),
            admitted_effect_class: class,
            unknown_outcome_retry_ceiling: 0,
        }
    }

    fn refusal_code_of(result: Result<(), BuildAndLaunchError>) -> String {
        match result.expect_err("the ceiling must refuse this launch") {
            BuildAndLaunchError::LaunchPreparation(error) => error.code().to_owned(),
            other => panic!("expected a typed launch refusal, got {other}"),
        }
    }

    #[test]
    fn a_sealed_effect_authority_above_the_ceiling_is_refused_at_fresh_resume_and_recovery_launches()
     {
        use ryeos_effect_contract::EffectClass;
        let recorded = recorded_bounded_ceiling();
        let sealed_authority = sealed_effect_authority(Some(EffectClass::Sealed));
        let recorded_authority = sealed_effect_authority(Some(EffectClass::Recorded));
        let code = ryeos_app::callback_token::THREAD_CEILING_LAUNCH_EFFECT_EXCEEDED;

        // Fresh: the ceiling comes from the parent context alone.
        let parent = ceiling_parent_context(recorded);
        assert_eq!(
            refusal_code_of(judge_launch_effect_under_ceiling(
                Some(&parent),
                None,
                Some(&sealed_authority)
            )),
            code
        );
        judge_launch_effect_under_ceiling(Some(&parent), None, Some(&recorded_authority)).unwrap();

        // Recovery: the ceiling is the one sealed with the original launch,
        // and no parent context is present.
        let sealed_metadata = ceiling_launch_metadata(recorded);
        assert_eq!(
            refusal_code_of(judge_launch_effect_under_ceiling(
                None,
                Some(&sealed_metadata),
                Some(&sealed_authority)
            )),
            code
        );
        judge_launch_effect_under_ceiling(None, Some(&sealed_metadata), Some(&recorded_authority))
            .unwrap();

        // Resume: the sealed ceiling is met with the parent's, so a wider
        // parent never lifts it.
        let wide_parent =
            ceiling_parent_context(ryeos_state::objects::ThreadWorkloadCeiling::node_root());
        assert_eq!(
            refusal_code_of(judge_launch_effect_under_ceiling(
                Some(&wide_parent),
                Some(&sealed_metadata),
                Some(&sealed_authority)
            )),
            code
        );

        // A root launch with neither is unbounded and admits any authority.
        judge_launch_effect_under_ceiling(None, None, Some(&sealed_authority)).unwrap();
    }

    #[test]
    fn a_none_declaration_does_not_cover_the_launchs_own_sealed_effect_authority() {
        use ryeos_effect_contract::EffectClass;
        use ryeos_engine::kind_registry::{
            ProjectedEffectClass as Effect, ProjectedWorkspaceAccess as Workspace,
        };
        let recorded = recorded_bounded_ceiling();
        // A directive that declares no direct effect and no direct workspace
        // use passes the ceiling's projection gates...
        ryeos_app::callback_token::authorize_thread_ceiling(
            &recorded,
            Effect::NoDirectEffect,
            Workspace::NoDirect,
        )
        .unwrap();
        // ...but its model calls are judged at launch by the sealed
        // external-effect authority, which `none` does not cover.
        let parent = ceiling_parent_context(recorded);
        assert_eq!(
            refusal_code_of(judge_launch_effect_under_ceiling(
                Some(&parent),
                None,
                Some(&sealed_effect_authority(Some(EffectClass::Sealed)))
            )),
            ryeos_app::callback_token::THREAD_CEILING_LAUNCH_EFFECT_EXCEEDED
        );
        judge_launch_effect_under_ceiling(
            Some(&parent),
            None,
            Some(&sealed_effect_authority(Some(EffectClass::Recorded))),
        )
        .unwrap();
    }

    #[test]
    fn a_continued_successor_keeps_the_ceiling_and_is_judged_again_at_its_launch() {
        use ryeos_effect_contract::EffectClass;
        let recorded = recorded_bounded_ceiling();
        let source = ceiling_launch_metadata(recorded);
        let successor_seed =
            source.for_continuation_successor("T-source", std::path::PathBuf::from("/checkpoints"));
        assert_eq!(
            successor_seed
                .resume_context
                .as_ref()
                .map(|resume| resume.thread_ceiling),
            Some(recorded),
            "the successor seed carries the predecessor's ceiling, never an unbounded one"
        );
        assert_eq!(
            resolve_launch_ceiling(None, Some(&successor_seed)),
            recorded
        );
        assert_eq!(
            refusal_code_of(judge_launch_effect_under_ceiling(
                None,
                Some(&successor_seed),
                Some(&sealed_effect_authority(Some(EffectClass::Sealed)))
            )),
            ryeos_app::callback_token::THREAD_CEILING_LAUNCH_EFFECT_EXCEEDED
        );
        judge_launch_effect_under_ceiling(
            None,
            Some(&successor_seed),
            Some(&sealed_effect_authority(Some(EffectClass::Recorded))),
        )
        .unwrap();
    }

    #[test]
    fn absent_parent_context_is_root_or_same_braid_launch() {
        assert!(parent_limits_from_context(None).unwrap().is_none());
        assert_eq!(launch_depth_from_context(None), 0);
    }

    #[test]
    fn empty_parent_limits_do_not_zero_erase_child_limits() {
        let ctx = crate::dispatch::ParentExecutionContext {
            parent_thread_id: "T-parent".to_string(),
            hard_limits: json!({}),
            depth: 2,
            accounting_scope: None,
            thread_ceiling: ryeos_state::objects::ThreadWorkloadCeiling::node_root(),
            evaluator_origin_chain: None,
            hook_owned: false,
        };

        assert!(parent_limits_from_context(Some(&ctx)).unwrap().is_none());
        assert_eq!(launch_depth_from_context(Some(&ctx)), 3);
    }

    #[test]
    fn malformed_parent_limits_fail_loudly() {
        let ctx = crate::dispatch::ParentExecutionContext {
            parent_thread_id: "T-parent".to_string(),
            hard_limits: json!({"turns": "not-a-number"}),
            depth: 0,
            accounting_scope: None,
            thread_ceiling: ryeos_state::objects::ThreadWorkloadCeiling::node_root(),
            evaluator_origin_chain: None,
            hook_owned: false,
        };

        let err = parent_limits_from_context(Some(&ctx)).unwrap_err();
        assert!(
            err.to_string().contains("failed to parse parent_limits"),
            "got: {err}"
        );
    }

    #[test]
    fn forged_parent_control_params_are_not_launch_context_or_prompt_input() {
        let params = json!({
            "task": "keep this",
            "parent_limits": {"turns": 1},
            "parent_thread_id": "T-forged",
            "depth": 99,
            "continuation": {"seed": "forged"}
        });

        assert!(
            parent_limits_from_context(None).unwrap().is_none(),
            "parent clamp must come only from trusted ParentExecutionContext"
        );
        assert_eq!(
            launch_depth_from_context(None),
            0,
            "forged params must not affect launch depth"
        );
        assert_eq!(
            prompt_inputs_from_parameters(&params),
            json!({"task": "keep this"})
        );
    }
}

#[cfg(test)]
mod spawn_error_classification_tests {
    use super::*;

    fn refusal(code: &str) -> DispatchError {
        DispatchError::LaunchPreparationFailed {
            code: code.to_owned(),
            message: "m".to_owned(),
            classification: "policy".to_owned(),
            binding: None,
            details: Box::new(BTreeMap::new()),
        }
    }

    fn stage_code(error: anyhow::Error) -> (ryeos_app::admission_events::AdmissionStage, String) {
        admission_stage_for(&spawn_error_into_launch_error(error))
    }

    #[test]
    fn a_deadline_elapsed_refusal_classifies_as_preparation() {
        use ryeos_app::admission_events::AdmissionStage as Stage;
        let plain = anyhow::Error::new(refusal("deadline_elapsed"));
        assert_eq!(
            stage_code(plain),
            (Stage::Preparation, "deadline_elapsed".to_owned())
        );
        let contexted = anyhow::Error::new(refusal("deadline_elapsed"))
            .context("managed runtime failure settlement retained authority: x");
        assert_eq!(
            stage_code(contexted),
            (Stage::Preparation, "deadline_elapsed".to_owned())
        );
    }

    #[test]
    fn other_spawn_failures_stay_internal() {
        use ryeos_app::admission_events::AdmissionStage as Stage;
        let budget = anyhow::Error::new(refusal("budget_exhausted"));
        assert_eq!(stage_code(budget), (Stage::Internal, "internal".to_owned()));
        assert_eq!(
            stage_code(anyhow::anyhow!("boom")),
            (Stage::Internal, "internal".to_owned())
        );
    }
}

#[cfg(test)]
mod reserve_binding_tests {
    use super::{ReserveBinding, reserve_binding};

    #[test]
    fn a_resume_after_the_limits_changed_uses_the_sealed_reserve() {
        // The limits now say 5 s; the thread sealed 20 s at its first launch.
        assert_eq!(
            reserve_binding(Some(20_000), 5_000),
            ReserveBinding::Sealed(20_000)
        );
    }

    #[test]
    fn a_first_launch_seals_the_reserve_it_computed() {
        assert_eq!(reserve_binding(None, 5_000), ReserveBinding::SealNow(5_000));
    }
}

#[cfg(test)]
mod launch_gate_tests {
    use super::*;

    #[test]
    fn a_launch_gate_refusal_is_a_typed_launch_policy_refusal() {
        let root = tempfile::tempdir().unwrap();
        let (_store, state) = ryeos_app::state::test_support::build(root.path()).unwrap();
        let key = ryeos_app::test_support_grants::register_granted_key(
            &state,
            71,
            &["ryeos.fetch.item.*".to_owned()],
        );
        let launched = ryeos_engine::canonical_ref::CanonicalRef::parse("tool:test/job").unwrap();
        let refused = admit_launch_gate(
            &state,
            &ryeos_app::launch_authority::LaunchInputs::for_launch(
                &state,
                &key,
                None,
                Some(&launched),
                &[],
                &[],
            ),
            "tool:test/job",
        );
        match refused {
            Err(BuildAndLaunchError::LaunchPreparation(dispatch)) => match *dispatch {
                DispatchError::LaunchPolicyForbidden { code, .. } => {
                    assert_eq!(code, "capability_missing")
                }
                other => panic!("not a launch-policy refusal: {other}"),
            },
            Err(other) => panic!("not a launch-preparation refusal: {other}"),
            Ok(()) => panic!("a launch of an item the grant does not hold was admitted"),
        }
    }
}

#[cfg(test)]
mod config_untrusted_tests {
    use super::*;

    #[test]
    fn an_untrusted_config_layer_is_a_coded_configuration_refusal_naming_the_file() {
        let error = BuildAndLaunchError::from(ryeos_engine::error::EngineError::ConfigUntrusted {
            path: "/node/.ryeos/config/web/fetch.yaml".to_owned(),
            reason: "signature missing".to_owned(),
        })
        .into_dispatch_error("tool:rye/web/fetch");
        assert_eq!(error.code(), "config_untrusted");
        assert!(
            error
                .to_string()
                .contains("/node/.ryeos/config/web/fetch.yaml"),
            "{error}"
        );
    }
}
