//! Admission, recovery, and execution of kind-neutral persistent sessions.
//!
//! A kind owns the executable definition and declares the mechanical session
//! contract.  This module does not interpret request or response bodies.  It
//! captures that already-resolved definition into an immutable capsule before
//! the outer runtime capsule is minted, then reopens only retained content.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use ryeos_app::persistent_session::StartedPersistentSession;
use ryeos_app::runtime_db::{WorkerProcessRecord, WorkerProcessState, daemon_generation_id};
use ryeos_app::state::AppState;
use ryeos_app::thread_lifecycle::{ResolvedExecutionRequest, prepare_captured_item_plan};
use ryeos_engine::contracts::{
    EffectivePrincipal, ExecutionHints, LogicalProject, LogicalProjectAbsence, PlanContext,
    Principal, ProjectContext, SubjectResolutionAuthority,
};
use ryeos_engine::kind_registry::{PersistentSessionDecl, TerminatorDecl};
use ryeos_engine::protocols::descriptor::{
    PersistentSessionCleanupAuthority, PersistentSessionProcessMode,
};
use ryeos_engine::protocols::{VerifiedProtocol, validate_persistent_session_protocol};
use ryeos_state::objects::{
    AdmittedPersistentSessionCapsule, ExecutableSearchPathEntry, PERSISTENT_SESSION_CAPSULE_KIND,
    PERSISTENT_SESSION_CAPSULE_SCHEMA_VERSION, PersistentSessionAuthority,
    PersistentSessionLifecycleContract, PersistentSessionWireContract,
};

mod custody;
#[cfg(test)]
mod guest_relay_loopback_tests;
#[cfg(test)]
mod member_digest_tests;
mod program_check;
#[cfg(test)]
mod program_check_tests;
mod program_refusal;
mod session_exec_pin;
#[cfg(test)]
mod session_exec_pin_tests;

use super::external_structured_session_relay::{
    ExternalStructuredSessionRelayCursor, ExternalStructuredSessionRelayPump,
};
use super::launch_preparation::{
    PreparedContentDependency, PreparedEvidenceAttachment, PreparedExecutionDependency,
    PreparedRuntimeLaunch, RefBindingLaunchRecord,
};

/// Closed, secret-free recovery diagnostic vocabulary for persistent-session
/// capsule verification. The wrapped error remains available to local tracing,
/// but durable terminal testimony may retain only these reviewed labels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum SessionCapsuleVerificationStage {
    #[error("session-capsule/load")]
    Load,
    #[error("session-capsule/retained-protocol")]
    RetainedProtocol,
    #[error("session-capsule/process-control")]
    ProcessControl,
    #[error("session-capsule/nested-authority")]
    NestedAuthority,
    #[error("session-capsule/exact-program")]
    ExactProgram,
    #[error("session-capsule/captured-dependency")]
    CapturedDependency,
    #[error("session-capsule/executable-search")]
    ExecutableSearch,
    #[error("session-capsule/process-environment")]
    ProcessEnvironment,
    #[error("session-capsule/evidence-attachments")]
    EvidenceAttachments,
    #[error("session-capsule/evidence-validation")]
    EvidenceValidation,
    #[error("session-capsule/effective-definition")]
    EffectiveDefinition,
    #[error("session-capsule/effective-definition-digest")]
    EffectiveDefinitionDigest,
    #[error("session-capsule/current-trust")]
    CurrentTrust,
    #[error("session-capsule/protocol-identity")]
    ProtocolIdentity,
    #[error("session-capsule/source-closure")]
    SourceClosure,
    #[error("session-capsule/external-realizations")]
    ExternalRealizations,
    #[error("session-capsule/target-content")]
    TargetContent,
    #[error("session-capsule/persistent-session-realization")]
    PersistentSessionRealization,
}

impl SessionCapsuleVerificationStage {
    #[cfg(test)]
    pub(crate) const ALL: [Self; 18] = [
        Self::Load,
        Self::RetainedProtocol,
        Self::ProcessControl,
        Self::NestedAuthority,
        Self::ExactProgram,
        Self::CapturedDependency,
        Self::ExecutableSearch,
        Self::ProcessEnvironment,
        Self::EvidenceAttachments,
        Self::EvidenceValidation,
        Self::EffectiveDefinition,
        Self::EffectiveDefinitionDigest,
        Self::CurrentTrust,
        Self::ProtocolIdentity,
        Self::SourceClosure,
        Self::ExternalRealizations,
        Self::TargetContent,
        Self::PersistentSessionRealization,
    ];

    pub(crate) fn stable_label(self) -> &'static str {
        match self {
            Self::Load => "session-capsule/load",
            Self::RetainedProtocol => "session-capsule/retained-protocol",
            Self::ProcessControl => "session-capsule/process-control",
            Self::NestedAuthority => "session-capsule/nested-authority",
            Self::ExactProgram => "session-capsule/exact-program",
            Self::CapturedDependency => "session-capsule/captured-dependency",
            Self::ExecutableSearch => "session-capsule/executable-search",
            Self::ProcessEnvironment => "session-capsule/process-environment",
            Self::EvidenceAttachments => "session-capsule/evidence-attachments",
            Self::EvidenceValidation => "session-capsule/evidence-validation",
            Self::EffectiveDefinition => "session-capsule/effective-definition",
            Self::EffectiveDefinitionDigest => "session-capsule/effective-definition-digest",
            Self::CurrentTrust => "session-capsule/current-trust",
            Self::ProtocolIdentity => "session-capsule/protocol-identity",
            Self::SourceClosure => "session-capsule/source-closure",
            Self::ExternalRealizations => "session-capsule/external-realizations",
            Self::TargetContent => "session-capsule/target-content",
            Self::PersistentSessionRealization => "session-capsule/persistent-session-realization",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct PersistentSessionEligibilityPreview {
    pub(crate) ready_for_admission: bool,
    pub(crate) status: String,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct ExecutionDependencyValidationPreview {
    pub(crate) canonical_ref: String,
    pub(crate) resolution: ryeos_engine::resolution::AsLaunchedResolutionDigest,
    pub(crate) source: Option<ryeos_app::source_closure_admission::SourceClosureValidationPreview>,
    pub(crate) external_content:
        Option<ryeos_app::external_content_admission::ExternalContentValidationPreview>,
    pub(crate) session: Option<PersistentSessionEligibilityPreview>,
    pub(crate) admission_ready: bool,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct ContentDependencyValidationPreview {
    pub(crate) binding: String,
    pub(crate) canonical_ref: String,
    pub(crate) resolution: ryeos_engine::resolution::AsLaunchedResolutionDigest,
    pub(crate) targets: Vec<String>,
    pub(crate) executable_search: Vec<ryeos_handler_protocol::ExecutableSearchPathEntryWire>,
    pub(crate) external_content_policy: ryeos_engine::runtime_registry::LaunchContentExternalPolicy,
    pub(crate) external_content:
        ryeos_app::external_content_admission::ExternalContentValidationPreview,
    pub(crate) admission_ready: bool,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct EnvironmentContributionValidationPreview {
    pub(crate) targets: Vec<String>,
    pub(crate) variables: BTreeMap<String, ryeos_handler_protocol::LaunchEnvironmentValueWire>,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct PreparedDependencyValidationPreview {
    pub(crate) binding_records: BTreeMap<String, RefBindingLaunchRecord>,
    pub(crate) execution_dependencies: BTreeMap<String, ExecutionDependencyValidationPreview>,
    pub(crate) content_dependencies: BTreeMap<String, ContentDependencyValidationPreview>,
    pub(crate) environment_contributions:
        BTreeMap<String, EnvironmentContributionValidationPreview>,
    pub(crate) admission_ready: bool,
}

pub(crate) use ryeos_app::persistent_session_admission::PersistentSessionExactProgram;

fn validate_exact_evidence_attachments(exact: &PersistentSessionExactProgram) -> Result<()> {
    ryeos_app::persistent_session_admission::validate_exact_evidence_attachments(exact)
}

fn evidence_realizations(
    bindings: &[PreparedEvidenceAttachment],
) -> Result<ryeos_engine::external_realization::RealizedExternalContentSet> {
    let entries = bindings
        .iter()
        .map(|binding| {
            binding.validate()?;
            Ok(
                ryeos_engine::external_realization::RealizedExternalContent {
                    id: format!("ev-{}", binding.binding_id),
                    kind: ryeos_state::objects::ExternalContentKind::File,
                    mode: ryeos_state::objects::ExternalContentMode::Pinned,
                    manifest_hash: binding.manifest_hash.clone(),
                    entry_count: 1,
                    total_bytes: binding.size_bytes,
                    mount_root: ryeos_state::objects::ExternalContentMountRoot::Project,
                    mount: binding.destination_path.clone(),
                },
            )
        })
        .collect::<Result<Vec<_>>>()?;
    ryeos_engine::external_realization::RealizedExternalContentSet::new(entries)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdmittedPersistentSessionIdentity {
    pub canonical_ref: String,
    pub effective_definition_digest: String,
    pub capsule_hash: String,
    pub execution_realization_hash: String,
}

#[derive(Debug, Clone)]
pub struct ExclusivePersistentSessionIdentity {
    pub placement_thread_id: String,
    pub worker_instance_id: String,
    pub boot_identity_hash: String,
    pub boot_epoch: u64,
    pub lifecycle_generation: u64,
    pub control_channel_identity: String,
    pub accounting_scope: Option<ryeos_state::objects::AdmittedAccountingScope>,
}

/// Typed evidence for the caller that a start failure crossed process
/// creation and ryeos could not prove cleanup. The caller must preserve the
/// durable worker/profile fence instead of terminalizing the session.
#[derive(Debug)]
pub struct ExclusiveWorkerCleanupUnproved;

impl std::fmt::Display for ExclusiveWorkerCleanupUnproved {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("exclusive worker cleanup is unproved")
    }
}

impl std::error::Error for ExclusiveWorkerCleanupUnproved {}

struct HeldPersistentSession {
    process: ryeos_app::thread_lifecycle::SpawnedPersistentSessionAwaitingAttachment,
    socket: lillux::InheritedDuplexChannel,
    lifelines: Vec<Box<dyn Send + Sync>>,
    relay_health: Option<ryeos_app::persistent_session::PersistentSessionRelayHealthCell>,
    relay_owner:
        Option<std::sync::Arc<dyn ryeos_app::persistent_session::PersistentSessionRelayOwner>>,
    retirement_observer: Option<ryeos_app::persistent_session::PersistentSessionCleanupObserver>,
}

fn settle_launch_retirement(
    process_cleanup: Result<()>,
    observer: Option<&ryeos_app::persistent_session::PersistentSessionCleanupObserver>,
) -> Result<()> {
    // Never remove launch reservations while process cleanup is unproved.
    process_cleanup?;
    if let Some(observer) = observer {
        observer().context(ryeos_app::persistent_session::PersistentSessionCleanupUnproved)?;
    }
    Ok(())
}

#[derive(Clone)]
enum PersistentResourceOwner {
    Pooled(String),
    Dedicated(String),
}

fn resource_cleanup_observer(
    state: &AppState,
    identity: &ryeos_app::process::ExecutionProcessIdentity,
    owner: PersistentResourceOwner,
) -> Option<ryeos_app::persistent_session::PersistentSessionCleanupObserver> {
    if identity.resource_operations.is_empty() {
        return None;
    }
    let accounting = state.accounting.clone();
    let state_store = state.state_store.clone();
    let identity = identity.clone();
    Some(Arc::new(move || {
        let proposed = ryeos_app::runtime_db::ProcessResourceCleanupEvidence::capture(&identity)?;
        let evidence = match &owner {
            PersistentResourceOwner::Pooled(owner_coordinate) => state_store
                .prove_pooled_resource_owner_cleanup(owner_coordinate, &identity, &proposed)?,
            PersistentResourceOwner::Dedicated(owner_coordinate) => state_store
                .prove_dedicated_resource_owner_cleanup(owner_coordinate, &identity, &proposed)?,
        };
        let settlement =
            ryeos_app::execution_resources::settle_process_resource_operations_with_accounting(
                accounting.as_deref(),
                &identity,
                &evidence,
            );
        let owner_clear = match &owner {
            PersistentResourceOwner::Pooled(owner_coordinate) if settlement.is_ok() => {
                state_store.clear_pooled_resource_owner(owner_coordinate, &identity)
            }
            PersistentResourceOwner::Pooled(_) | PersistentResourceOwner::Dedicated(_) => Ok(()),
        };
        match (settlement, owner_clear) {
            (Ok(()), Ok(())) => Ok(()),
            (Err(settlement), Ok(())) => Err(settlement),
            (Ok(()), Err(clear)) => Err(clear),
            (Err(settlement), Err(clear)) => {
                Err(settlement.context(format!("resource owner clear also failed: {clear:#}")))
            }
        }
    }))
}

fn resource_attribution_sink(
    state: &AppState,
    identity: &ryeos_app::process::ExecutionProcessIdentity,
) -> Option<ryeos_app::persistent_session::PersistentSessionResourceAttributionSink> {
    if identity.resource_operations.is_empty() {
        return None;
    }
    let accounting = state.accounting.clone();
    let operations = identity.resource_operations.clone();
    Some(Arc::new(move |request, start, end| {
        end.elapsed_nanoseconds_since(start)
            .map_err(anyhow::Error::msg)
            .context("validate persistent-session request occupancy interval")?;
        let attributions = operations
            .iter()
            .map(|operation| {
                ryeos_accounting::ResourceRequestAttribution {
                    version: ryeos_accounting::RESOURCE_REQUEST_ATTRIBUTION_VERSION,
                    attribution_id: ryeos_accounting::HexDigest::new("0".repeat(64))
                        .expect("placeholder attribution digest is canonical"),
                    operation_id: operation.operation_id.clone(),
                    thread_id: request.thread_id.clone(),
                    request_digest: request.request_digest.clone(),
                    interval: ryeos_accounting::ResourceUsageInterval {
                        start_tick_ns: start.tick_ns,
                        end_tick_ns: end.tick_ns,
                    },
                }
                .sealed()
                .map_err(anyhow::Error::msg)
            })
            .collect::<Result<Vec<_>>>()?;
        accounting
            .as_ref()
            .context("resource request attribution requires the shared accounting ledger")?
            .record_resource_request_attributions(&attributions, lillux::time::timestamp_millis())
    }))
}

fn resource_eligibility(
    state: &AppState,
    identity: &ryeos_app::process::ExecutionProcessIdentity,
) -> Option<ryeos_app::persistent_session::PersistentSessionResourceEligibility> {
    let first = identity.resource_operations.first()?;
    let gate_id = first.owner_gate_id.clone();
    let owner = first.owner_incarnation.clone();
    if identity
        .resource_operations
        .iter()
        .any(|binding| binding.owner_gate_id != gate_id || binding.owner_incarnation != owner)
    {
        return Some(Arc::new(|| {
            bail!("resident resource operations do not share one owner accounting gate")
        }));
    }
    let accounting = state.accounting.clone();
    Some(Arc::new(move || {
        let accounting = accounting
            .as_ref()
            .context("resident resource eligibility requires the accounting ledger")?;
        accounting.begin_resource_owner_request(
            gate_id.as_str(),
            owner.as_str(),
            lillux::time::timestamp_millis(),
        )?;
        let accounting = Arc::clone(accounting);
        let gate_id = gate_id.clone();
        let owner = owner.clone();
        Ok(
            ryeos_app::persistent_session::PersistentSessionResourceRequestLease::new(move || {
                accounting.finish_resource_owner_request(
                    gate_id.as_str(),
                    owner.as_str(),
                    lillux::time::timestamp_millis(),
                )
            }),
        )
    }))
}

pub(crate) struct AdmittedSessionPublications {
    publications: Vec<ryeos_state::PendingCasPublication>,
}

impl AdmittedSessionPublications {
    pub(crate) fn include_evidence_publication(
        &mut self,
        publication: Option<ryeos_state::PendingCasPublication>,
    ) {
        self.publications.extend(publication);
    }
}

/// Who a launch acts for, as its one check judges it: the acting key, the
/// live request's context when one reaches the launch, and the launch's
/// threads (the launched thread, then its parent) whose stamp names the owner.
pub(crate) struct LaunchAuthority<'a> {
    pub acting_principal: &'a str,
    pub handler_context: Option<&'a ryeos_app::handler_context::HandlerContext>,
    pub threads: &'a [&'a str],
    /// The capability list the launch's principal carries, which a route
    /// invoker's extra capabilities are judged against.
    pub route_capabilities: &'a [String],
}

/// Resolve invocation-supplied bundle-event attachments into exact retained
/// launch bindings. Authorization and identity verification happen here,
/// before any persistent worker can be admitted or spawned. The returned CAS
/// publication keeps newly synthesized file manifests and their already-local
/// event/blob inputs rooted until the outer launch capsule is committed.
pub(crate) fn prepare_or_verify_evidence_attachments(
    state: &AppState,
    policy: &ryeos_engine::runtime_registry::LaunchEvidenceAttachmentPolicy,
    launch: &LaunchAuthority<'_>,
    parameters: &Value,
    prepared: &mut PreparedRuntimeLaunch,
    recovered: bool,
) -> Result<Option<ryeos_state::PendingCasPublication>> {
    let requests = parameters
        .as_object()
        .and_then(|object| object.get("evidence_attachments"))
        .map(|value| {
            serde_json::from_value::<Vec<ryeos_handler_protocol::EvidenceAttachmentRequestWire>>(
                value.clone(),
            )
            .context("decode evidence_attachments")
        })
        .transpose()?
        .unwrap_or_default();
    validate_evidence_request_shape(policy, &requests, prepared)?;

    let authority = state.state_store.pinned_state_authority()?;
    let guard = authority.acquire_shared_guard()?;
    authority.ensure_guard(&guard)?;

    let mut observed = Vec::with_capacity(requests.len());
    let mut total_bytes = 0u64;
    for request in &requests {
        let required = ryeos_bundle::runtime_authority::bundle_event_cap(
            &ryeos_bundle::manifest::BundleEventOperation::Scan,
            &request.bundle_id,
            &request.event_kind,
        );
        ryeos_app::launch_authority::admit_launch_capabilities(
            state,
            launch.acting_principal,
            launch.handler_context,
            launch.threads,
            std::slice::from_ref(&required),
            launch.route_capabilities,
        )
        .with_context(|| {
                format!(
                    "evidence attachment `{}` is not authorized for exact bundle-event scan `{required}`",
                    request.binding_id
                )
            })?;
        let (record, attachment, bytes) = state.state_store.read_bundle_event_attachment(
            &request.event_hash,
            &request.bundle_id,
            &request.event_kind,
            &request.attachment_name,
        )?;
        record.event.validate()?;
        if record.event_hash != request.event_hash
            || ryeos_state::objects::hash_bundle_event(&record.event)? != request.event_hash
            || record.event.chain_id != request.chain_id
            || attachment.blob_hash != request.blob_hash
            || lillux::sha256_hex(&bytes) != request.blob_hash
        {
            bail!(
                "evidence attachment `{}` differs from its exact event, chain, or blob coordinate",
                request.binding_id
            );
        }
        total_bytes = total_bytes
            .checked_add(attachment.size_bytes)
            .ok_or_else(|| anyhow!("evidence attachment byte total overflow"))?;
        if total_bytes > policy.max_total_bytes {
            bail!("evidence attachments exceed the signed aggregate byte ceiling");
        }
        let manifest = evidence_file_manifest(&attachment);
        manifest.validate()?;
        let manifest_value = serde_json::to_value(&manifest)?;
        let manifest_hash = lillux::sha256_hex(lillux::canonical_json(&manifest_value)?.as_bytes());
        observed.push((request, attachment, manifest, manifest_hash));
    }

    if recovered {
        let mut expected = observed
            .into_iter()
            .map(|(request, attachment, _, manifest_hash)| {
                prepared_evidence_attachment(policy, request, &attachment, manifest_hash)
            })
            .collect::<Result<Vec<_>>>()?;
        expected.sort_by(|left, right| left.binding_id.cmp(&right.binding_id));
        if expected != prepared.evidence_attachments {
            bail!("recovered evidence attachments contradict the admitted launch binding");
        }
        let cas = authority.cas_store()?;
        for binding in &prepared.evidence_attachments {
            binding.validate()?;
            let value = cas
                .get_object(&binding.manifest_hash)?
                .ok_or_else(|| anyhow!("admitted evidence attachment manifest is missing"))?;
            let manifest = ryeos_state::objects::ExternalContentManifestObject::from_value(&value)?;
            if manifest != evidence_file_manifest_from_binding(binding) {
                bail!("admitted evidence attachment manifest changed");
            }
        }
        return Ok(None);
    }
    if !prepared.evidence_attachments.is_empty() {
        bail!("fresh launch already carries prepared evidence attachments");
    }
    if observed.is_empty() {
        return Ok(None);
    }

    let staged = authority
        .require_recovery()?
        .begin_staged_cas_roots_admitted(&guard, "evidence-attachments")?;
    let mut publication = ryeos_state::PendingCasPublication::new(authority, staged);
    let authority = publication.authority().try_clone()?;
    let guard = authority.acquire_shared_guard()?;
    authority.ensure_guard(&guard)?;
    let _permit = state
        .write_barrier
        .acquire_with_timeout(ryeos_app::write_barrier::ONLINE_WRITE_PERMIT_TIMEOUT)
        .map_err(|error| anyhow!("cannot acquire evidence-attachment CAS write permit: {error}"))?;
    let cas = authority.cas_store()?;
    let mut bindings = Vec::with_capacity(observed.len());
    for (request, attachment, manifest, expected_manifest_hash) in observed {
        let stored = publication.staged_roots_mut().store_object_admitted(
            &guard,
            &cas,
            &serde_json::to_value(&manifest)?,
        )?;
        if stored != expected_manifest_hash {
            bail!("evidence attachment manifest hash changed during admission");
        }
        publication
            .staged_roots_mut()
            .protect_object_hash_admitted(&guard, &request.event_hash)?;
        publication
            .staged_roots_mut()
            .protect_blob_hash_admitted(&guard, &request.blob_hash)?;
        bindings.push(prepared_evidence_attachment(
            policy,
            request,
            &attachment,
            stored,
        )?);
    }
    bindings.sort_by(|left, right| left.binding_id.cmp(&right.binding_id));
    prepared.evidence_attachments = bindings;
    Ok(Some(publication))
}

fn validate_evidence_request_shape(
    policy: &ryeos_engine::runtime_registry::LaunchEvidenceAttachmentPolicy,
    requests: &[ryeos_handler_protocol::EvidenceAttachmentRequestWire],
    prepared: &PreparedRuntimeLaunch,
) -> Result<()> {
    if requests.len() > usize::from(policy.max_attachments) {
        bail!("evidence attachments exceed the signed count ceiling");
    }
    if requests.is_empty() {
        return Ok(());
    }
    let target = policy
        .target
        .as_deref()
        .ok_or_else(|| anyhow!("runtime does not admit evidence attachments"))?;
    if !prepared.execution_dependencies.contains_key(target) {
        bail!("evidence attachment target is not a prepared execution dependency");
    }
    let prefix = policy
        .destination_prefix
        .as_deref()
        .ok_or_else(|| anyhow!("runtime has no evidence destination authority"))?;
    if policy.allowed_access.as_slice()
        != [ryeos_handler_protocol::EvidenceAttachmentAccessWire::ReadOnly]
    {
        bail!("runtime does not admit read-only evidence attachments");
    }
    let mut ids = BTreeSet::new();
    let mut destinations = BTreeSet::new();
    for request in requests {
        if request.binding_id.is_empty()
            || request.binding_id.len() > 61
            || !request.binding_id.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-')
            })
            || !ids.insert(request.binding_id.as_str())
        {
            bail!("evidence attachment binding_id is invalid or duplicated");
        }
        for (label, value) in [
            ("bundle_id", request.bundle_id.as_str()),
            ("event_kind", request.event_kind.as_str()),
            ("chain_id", request.chain_id.as_str()),
            ("attachment_name", request.attachment_name.as_str()),
        ] {
            ryeos_state::objects::validate_bundle_identifier(label, value)?;
        }
        if !lillux::valid_hash(&request.event_hash) || !lillux::valid_hash(&request.blob_hash) {
            bail!("evidence attachment carries a non-canonical hash");
        }
        validate_evidence_destination(prefix, &request.destination_path)?;
        if !destinations.insert(request.destination_path.as_str()) {
            bail!("evidence attachment destination is duplicated");
        }
        if request.access != ryeos_handler_protocol::EvidenceAttachmentAccessWire::ReadOnly {
            bail!("evidence attachments currently require read_only access");
        }
    }
    Ok(())
}

fn validate_evidence_destination(prefix: &str, destination: &str) -> Result<()> {
    ryeos_state::objects::validate_canonical_project_relative_path(destination)?;
    if !destination.starts_with(&format!("{prefix}/")) {
        bail!("evidence attachment destination must be contained by `{prefix}`");
    }
    Ok(())
}

fn evidence_file_manifest(
    attachment: &ryeos_state::objects::BundleEventAttachment,
) -> ryeos_state::objects::ExternalContentManifestObject {
    ryeos_state::objects::ExternalContentManifestObject {
        schema: ryeos_state::objects::EXTERNAL_CONTENT_TREE_SCHEMA.to_owned(),
        kind: ryeos_state::objects::EXTERNAL_CONTENT_MANIFEST_KIND.to_owned(),
        entries: vec![ryeos_state::objects::ExternalContentManifestEntry {
            path: ryeos_state::objects::FILE_REALIZATION_ENTRY_PATH.to_owned(),
            kind: ryeos_state::objects::ExternalContentManifestEntryKind::File,
            mode: Some(0o644),
            blob_hash: Some(attachment.blob_hash.clone()),
            size: Some(attachment.size_bytes),
            target: None,
        }],
        entry_count: 1,
        total_bytes: attachment.size_bytes,
    }
}

fn evidence_file_manifest_from_binding(
    binding: &PreparedEvidenceAttachment,
) -> ryeos_state::objects::ExternalContentManifestObject {
    evidence_file_manifest(&ryeos_state::objects::BundleEventAttachment {
        name: binding.attachment_name.clone(),
        blob_hash: binding.blob_hash.clone(),
        size_bytes: binding.size_bytes,
        media_type: binding.media_type.clone(),
    })
}

fn prepared_evidence_attachment(
    policy: &ryeos_engine::runtime_registry::LaunchEvidenceAttachmentPolicy,
    request: &ryeos_handler_protocol::EvidenceAttachmentRequestWire,
    attachment: &ryeos_state::objects::BundleEventAttachment,
    manifest_hash: String,
) -> Result<PreparedEvidenceAttachment> {
    let mut binding = PreparedEvidenceAttachment {
        binding_id: request.binding_id.clone(),
        bundle_id: request.bundle_id.clone(),
        event_kind: request.event_kind.clone(),
        chain_id: request.chain_id.clone(),
        event_hash: request.event_hash.clone(),
        attachment_name: request.attachment_name.clone(),
        blob_hash: request.blob_hash.clone(),
        size_bytes: attachment.size_bytes,
        media_type: attachment.media_type.clone(),
        target: policy.target.clone().expect("validated evidence target"),
        destination_path: request.destination_path.clone(),
        access: request.access,
        manifest_hash,
        binding_digest: String::new(),
    };
    binding.binding_digest = binding.reproduce_binding_digest()?;
    binding.validate()?;
    Ok(binding)
}

impl AdmittedSessionPublications {
    pub(crate) fn publish(self) -> Result<()> {
        for publication in self.publications {
            publication.publish()?;
        }
        Ok(())
    }
}

/// Remove only node-local admission output before independently admitting a
/// transferred portable program on another node. Authored/composed values and
/// the captured dependency remain exact; source closure, external realization,
/// and session capsule coordinates are recomputed from target-local authority.
pub(crate) fn reset_for_cross_site_admission(
    engine: &ryeos_engine::engine::Engine,
    principal: &EffectivePrincipal,
    prepared: &mut PreparedRuntimeLaunch,
    roots: &ryeos_engine::item_resolution::ResolutionRoots,
    subject_resolution_authority: &SubjectResolutionAuthority,
) -> Result<()> {
    if prepared
        .content_dependencies
        .values()
        .any(|dependency| !dependency.product_selections.is_empty())
    {
        bail!("product selections require target-local composition before cross-site admission");
    }
    // This is a new receiving-node admission, not same-node recovery. Preserve
    // the portable contract exactly, but refuse a node that cannot admit its
    // captured ceilings rather than silently replacing or widening them.
    for dependency in prepared.content_dependencies.values() {
        dependency.validate()?;
        let source = ryeos_engine::canonical_ref::CanonicalRef::parse(&dependency.canonical_ref)?;
        let receiving = engine
            .kinds
            .get(&source.kind)
            .and_then(|kind| kind.external_content_contract());
        require_receiving_content_contract(
            &dependency.external_content_policy.declaration_contract(),
            receiving,
        )?;
        for (target, retained) in &dependency.target_content_contracts {
            let target = prepared
                .execution_dependencies
                .get(target)
                .ok_or_else(|| anyhow!("transferred content target is absent"))?
                .captured_verified_subject()?;
            let receiving = engine
                .kinds
                .get(&target.resolved.kind)
                .and_then(|kind| kind.external_content_contract());
            require_receiving_content_contract(retained, receiving)?;
        }
    }
    prepared.admitted_sessions.clear();
    for dependency in prepared.execution_dependencies.values_mut() {
        dependency.validate()?;
        let mut source_resolution = dependency.resolution.clone();
        clear_node_local_admission_projections(&mut source_resolution);

        let canonical =
            ryeos_engine::canonical_ref::CanonicalRef::parse(&dependency.canonical_ref)?;
        let plan_context = PlanContext {
            logical_project: LogicalProject::Absent(LogicalProjectAbsence::Projectless),
            requested_by: principal.clone(),
            project_context: ProjectContext::None,
            subject_resolution_authority: SubjectResolutionAuthority::Projectless,
            current_site_id: "cross-site-admission".to_owned(),
            origin_site_id: "cross-site-admission".to_owned(),
            execution_hints: ExecutionHints::default(),
            scheduled_fire: None,
            validate_only: true,
        };
        let target_resolved = engine.resolve(&plan_context, &canonical)?;
        let target_verified = engine.verify(&plan_context, target_resolved)?;
        let target_resolution =
            engine.effective_resolution_output(ryeos_engine::engine::EffectiveItemRequest {
                logical_project: LogicalProject::Absent(LogicalProjectAbsence::Projectless),
                item_ref: canonical,
                expected_kind: None,
                project_root: None,
                subject_resolution_authority: SubjectResolutionAuthority::Projectless,
            })?;
        let source_portable =
            ryeos_engine::resolution::RetainedResolutionOutput::capture(&source_resolution);
        let target_portable =
            ryeos_engine::resolution::RetainedResolutionOutput::capture(&target_resolution);
        if serde_json::to_value(&source_portable)? != serde_json::to_value(&target_portable)? {
            bail!(
                "target dependency `{}` differs from the transferred portable program",
                dependency.canonical_ref
            );
        }

        let target_subject = super::launch_preparation::PreparedExecutionDependencySubject {
            source_path: target_verified.resolved.source_path.clone(),
            source_space: target_verified.resolved.source_space,
            source_root: target_verified.resolved.source_root.clone(),
            resolved_from: target_verified.resolved.resolved_from.clone(),
            materialized_project_root: target_verified.resolved.materialized_project_root.clone(),
            subject_resolution_authority: target_verified
                .resolved
                .subject_resolution_authority
                .clone(),
            raw_content_digest: target_verified.resolved.raw_content_digest.clone(),
            content_hash: target_verified.resolved.content_hash.clone(),
            signature_header: target_verified.resolved.signature_header.clone(),
            source_format: target_verified.resolved.source_format.clone(),
            metadata: target_verified.resolved.metadata.clone(),
            signer: target_verified.signer.clone(),
            trust_class: target_verified.trust_class,
        };
        if portable_subject_value(&dependency.subject)? != portable_subject_value(&target_subject)?
        {
            bail!(
                "target dependency `{}` verification authority differs from the transferred program",
                dependency.canonical_ref
            );
        }
        dependency.resolution = target_resolution;
        dependency.subject = target_subject;
        dependency.validate()?;
    }
    for dependency in prepared.content_dependencies.values_mut() {
        dependency.validate()?;
        let mut source_resolution = dependency.resolution.restore();
        clear_node_local_admission_projections(&mut source_resolution);
        let canonical =
            ryeos_engine::canonical_ref::CanonicalRef::parse(&dependency.canonical_ref)?;
        let target_resolution =
            engine.effective_resolution_output(transferred_content_resolution_request(
                canonical,
                source_resolution.root.source_space,
                roots,
                subject_resolution_authority,
            )?)?;
        let source_portable =
            ryeos_engine::resolution::RetainedResolutionOutput::capture(&source_resolution);
        let target_portable =
            ryeos_engine::resolution::RetainedResolutionOutput::capture(&target_resolution);
        if serde_json::to_value(&source_portable)? != serde_json::to_value(&target_portable)? {
            bail!(
                "target content dependency `{}` differs from the transferred portable program",
                dependency.canonical_ref
            );
        }
        dependency.resolution = target_portable;
        dependency.validate()?;
    }
    Ok(())
}

/// Content retains its own source authority on the receiving site. Installed
/// dependencies must not gain a project overlay, while project content must
/// resolve under the outer admission's exact definition generation (not the
/// worker's mutable execution view). The portable comparison still follows.
fn transferred_content_resolution_request(
    item_ref: ryeos_engine::canonical_ref::CanonicalRef,
    source_space: ryeos_engine::contracts::ItemSpace,
    roots: &ryeos_engine::item_resolution::ResolutionRoots,
    subject: &SubjectResolutionAuthority,
) -> Result<ryeos_engine::engine::EffectiveItemRequest> {
    let (project_root, subject_resolution_authority) = match source_space {
        ryeos_engine::contracts::ItemSpace::Bundle => {
            (None, SubjectResolutionAuthority::Projectless)
        }
        ryeos_engine::contracts::ItemSpace::Project => {
            if subject.operational_generation().is_none() {
                bail!("transferred project content requires exact generation authority");
            }
            let root = roots.authoritative_project_root()?;
            subject.validate_for_materialized_root(root)?;
            (root, subject.clone())
        }
        ryeos_engine::contracts::ItemSpace::Node => {
            bail!("node content cannot be a portable content dependency");
        }
    };
    Ok(ryeos_engine::engine::EffectiveItemRequest {
        logical_project: roots.logical_project.clone(),
        item_ref,
        expected_kind: None,
        project_root: project_root.map(std::path::Path::to_path_buf),
        subject_resolution_authority,
    })
}

fn require_receiving_content_contract(
    retained: &ryeos_engine::kind_registry::KindExternalContentDecl,
    receiving: Option<&ryeos_engine::kind_registry::KindExternalContentDecl>,
) -> Result<()> {
    let receiving = receiving.ok_or_else(|| {
        anyhow!("receiving kind has no content contract for the transferred program")
    })?;
    let large_ceiling = |contract: &ryeos_engine::kind_registry::KindExternalContentDecl| {
        contract.large_content.as_ref().map(|grant| {
            grant
                .max_total_bytes
                .unwrap_or(ryeos_state::objects::MAX_LARGE_CONTENT_TOTAL_BYTES)
        })
    };
    if retained.realization_derived != receiving.realization_derived
        || retained.max_declarations > receiving.max_declarations
        || retained
            .allowed_roots
            .iter()
            .any(|root| !receiving.allowed_roots.contains(root))
        || retained
            .allowed_mount_roots
            .iter()
            .any(|root| !receiving.allowed_mount_roots.contains(root))
        || large_ceiling(retained) > large_ceiling(receiving)
    {
        bail!(
            "receiving kind does not admit the transferred content contract; select a compatible target"
        );
    }
    Ok(())
}

fn clear_node_local_admission_projections(
    resolution: &mut ryeos_engine::resolution::ResolutionOutput,
) {
    resolution
        .composed
        .derived
        .remove(ryeos_state::objects::SOURCE_CLOSURE_DERIVED_KEY);
    resolution
        .composed
        .derived
        .remove(ryeos_state::objects::EXTERNAL_REALIZATIONS_DERIVED_KEY);
}

fn portable_subject_value(
    subject: &super::launch_preparation::PreparedExecutionDependencySubject,
) -> Result<Value> {
    let mut value = serde_json::to_value(subject)?;
    let object = value
        .as_object_mut()
        .ok_or_else(|| anyhow!("prepared dependency subject must be an object"))?;
    object.remove("source_path");
    object.remove("materialized_project_root");
    Ok(value)
}

/// Admit fresh session dependencies or verify recovered capsule references.
/// No mutable item/config lookup occurs on recovery.
pub(crate) fn admit_or_verify_prepared_sessions(
    state: &AppState,
    engine: &ryeos_engine::engine::Engine,
    prepared: &mut PreparedRuntimeLaunch,
    subject_resolution_authority: &SubjectResolutionAuthority,
    recovered: bool,
    handler_context: Option<&ryeos_app::handler_context::HandlerContext>,
    roots: &ryeos_engine::item_resolution::ResolutionRoots,
    outer_filesystem_authority_ceiling: ryeos_engine::isolation::IsolationFilesystemAuthorityCeiling,
    outer_network_authority_ceiling: ryeos_engine::isolation::IsolationNetworkAuthorityCeiling,
    outer_resource_authority_ceiling: ryeos_engine::contracts::ExecutionResourceAuthorityCeiling,
) -> Result<AdmittedSessionPublications> {
    prepare_product_selections(
        state,
        engine,
        prepared,
        subject_resolution_authority,
        recovered,
        handler_context,
        roots,
    )?;
    validate_prepared_content_targets(state, engine, prepared)?;
    let mut expected_names = BTreeSet::new();
    let (content_by_target, search_by_target, realizations_by_dependency, mut publications) =
        admit_or_verify_content_dependencies(
            state,
            prepared,
            subject_resolution_authority,
            roots.signer_project(),
            recovered,
        )?;
    let environment_by_target = resolve_target_environments(
        state,
        &prepared.environment_contributions,
        &realizations_by_dependency,
    )?;
    let mut evidence_by_target: BTreeMap<String, Vec<PreparedEvidenceAttachment>> = BTreeMap::new();
    for binding in &prepared.evidence_attachments {
        binding.validate()?;
        evidence_by_target
            .entry(binding.target.clone())
            .or_default()
            .push(binding.clone());
    }
    let (dependencies, admitted_sessions) = (
        &mut prepared.execution_dependencies,
        &mut prepared.admitted_sessions,
    );
    let empty_environment = BTreeMap::new();
    for (name, dependency) in dependencies {
        dependency
            .validate()
            .with_context(|| format!("validate persistent-session dependency `{name}`"))?;
        let target_environment = environment_by_target
            .get(name)
            .unwrap_or(&empty_environment);
        let target_evidence = evidence_by_target
            .get(name)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        // The precheck proved that repeated contracts for this target agree.
        let content_target_contract = prepared
            .content_dependencies
            .values()
            .find_map(|content| content.target_content_contracts.get(name));
        if recovered {
            if (!target_environment.is_empty() || !target_evidence.is_empty())
                && !admitted_sessions.contains_key(name)
            {
                bail!("worker-input target `{name}` has no admitted persistent-session capsule");
            }
            let Some(hash) = admitted_sessions.get(name) else {
                continue;
            };
            expected_names.insert(name.clone());
            verify_session_capsule(
                state,
                engine,
                dependency,
                hash,
                search_by_target.get(name).map(Vec::as_slice).unwrap_or(&[]),
                target_environment,
                target_evidence,
                content_target_contract,
                outer_filesystem_authority_ceiling,
                outer_network_authority_ceiling,
                outer_resource_authority_ceiling,
            )
            .with_context(|| format!("verify recovered session dependency `{name}`"))?;
        } else {
            let session = session_contract(engine, dependency, state.isolation.as_ref())?;
            if (!target_environment.is_empty() || !target_evidence.is_empty()) && session.is_none()
            {
                bail!("worker-input target `{name}` is not a persistent-session dependency");
            }
            let Some((declaration, protocol)) = session else {
                continue;
            };
            expected_names.insert(name.clone());
            if admitted_sessions.contains_key(name) {
                bail!("fresh session dependency `{name}` already carries a capsule hash");
            }
            let (hash, admitted_publications) = admit_session_capsule(
                state,
                engine,
                dependency,
                &declaration,
                &protocol,
                content_by_target.get(name),
                search_by_target.get(name).map(Vec::as_slice).unwrap_or(&[]),
                target_environment,
                target_evidence,
                content_target_contract,
                roots,
                subject_resolution_authority,
                handler_context,
                outer_filesystem_authority_ceiling,
                outer_network_authority_ceiling,
                outer_resource_authority_ceiling,
            )
            .inspect_err(|error| {
                tracing::warn!(
                    dependency = %name,
                    error = %error,
                    "persistent-session dependency admission failed"
                );
            })
            .with_context(|| format!("admit persistent-session dependency `{name}`"))
            .map_err(|error| {
                error.context(program_refusal::AdmittingWorkerItem(
                    dependency
                        .captured_verified_subject()
                        .map(|subject| subject.resolved.canonical_ref.to_string())
                        .unwrap_or_else(|_| name.clone()),
                ))
            })?;
            admitted_sessions.insert(name.clone(), hash);
            publications.extend(admitted_publications);
        }
    }
    let actual_names = admitted_sessions.keys().cloned().collect::<BTreeSet<_>>();
    if actual_names != expected_names {
        bail!(
            "admitted persistent-session names contradict execution dependencies: expected={expected_names:?}, actual={actual_names:?}"
        );
    }
    Ok(AdmittedSessionPublications { publications })
}

/// Preserve the operator-correctable external-content absence (an unbound
/// realization, or a large object scrub quarantined) across the otherwise
/// opaque admission boundary. All other failures retain their
/// existing internal/integrity classification.
pub(crate) fn classify_prepared_session_admission_error(
    error: &anyhow::Error,
) -> Option<crate::dispatch_error::DispatchError> {
    // The shared launch classifier also keeps the content binding refusals
    // typed, so a session admission names the same code a launch does.
    super::external_content::classify_quarantined_large_object(error)
        .or_else(|| classify_executor_identity_refusal(error))
        .or_else(|| program_refusal::classify_missing_program(error))
        .or_else(|| program_refusal::classify_unrunnable_program(error))
        .or_else(|| session_exec_pin::classify_session_exec_target(error))
}

/// The stable code of a launch refused because a worker executable's bytes or
/// its signed item-source sidecar no longer match what the bundle declared.
pub(crate) const EXECUTOR_IDENTITY_CHANGED_CODE: &str = "executor_identity_changed";

/// Keep the executor-identity refusals typed across the opaque admission
/// boundary. The match is on the engine's own typed errors found in the cause
/// chain, never on message text; the engine's error types are unchanged and
/// their text stays as the refusal's detail.
fn classify_executor_identity_refusal(
    error: &anyhow::Error,
) -> Option<crate::dispatch_error::DispatchError> {
    use ryeos_engine::error::EngineError;
    let identity =
        error
            .chain()
            .find_map(|cause| match cause.downcast_ref::<EngineError>()? {
                changed @ (EngineError::BinHashMismatch { .. }
                | EngineError::BinSidecarInvalid { .. }) => Some(changed),
                _ => None,
            })?;
    Some(
        crate::dispatch_error::DispatchError::LaunchPolicyForbidden {
            code: EXECUTOR_IDENTITY_CHANGED_CODE.to_owned(),
            message: identity.to_string(),
            binding: None,
        },
    )
}

/// Project the preparer-selected dependencies through current read-side
/// source, content-binding, target, and node session-policy authority. The
/// projection deliberately excludes prepared runtime data, secrets, host
/// paths, capsules, and leases; live launch repeats authoritative admission.
pub(crate) fn preview_prepared_dependencies(
    state: &AppState,
    engine: &ryeos_engine::engine::Engine,
    prepared: &PreparedRuntimeLaunch,
    subject_resolution_authority: &SubjectResolutionAuthority,
    handler_context: Option<&ryeos_app::handler_context::HandlerContext>,
    resolution_roots: &ryeos_engine::item_resolution::ResolutionRoots,
) -> Result<PreparedDependencyValidationPreview> {
    let mut selected_prepared = prepared.clone();
    prepare_product_selections(
        state,
        engine,
        &mut selected_prepared,
        subject_resolution_authority,
        false,
        handler_context,
        resolution_roots,
    )?;
    let prepared = &selected_prepared;
    validate_prepared_content_targets(state, engine, prepared)?;
    // Execution dependencies are admitted bundle programs. This projectless
    // lookup must not be copied into the content-dependency pass below: a
    // project-bound contributor keeps the outer root's definition generation.
    let roots = engine.resolution_roots(
        None,
        LogicalProject::Absent(LogicalProjectAbsence::Projectless),
    );
    let mut execution_dependencies = BTreeMap::new();
    let mut content_dependencies = BTreeMap::new();
    let mut environment_contributions = BTreeMap::new();
    let mut entries_by_target: BTreeMap<
        String,
        Vec<ryeos_engine::external_realization::RealizedExternalContent>,
    > = BTreeMap::new();
    let mut search_by_target: TargetExecutableSearch = BTreeMap::new();
    let mut realizations_by_dependency = BTreeMap::new();
    let mut admission_ready = true;

    for (name, dependency) in &prepared.execution_dependencies {
        dependency
            .validate()
            .with_context(|| format!("validate prepared execution dependency `{name}`"))?;
        let verified = dependency.captured_verified_subject()?;
        let kind = verified.resolved.kind.as_str();
        let session_definition = session_contract(engine, dependency, state.isolation.as_ref())?;
        let supports_execution_runtime = if state.isolation.is_enforced() {
            true
        } else if let Some((_, protocol)) = session_definition.as_ref() {
            protocol_supports_private_descriptor_realizations(&protocol.descriptor)?
        } else {
            false
        };
        if let Some(declarations) = ryeos_engine::external_content::declarations_from_composed(
            &dependency.resolution.composed.composed,
            engine
                .kinds
                .get(kind)
                .and_then(|kind| kind.external_content_contract()),
            ryeos_engine::external_content::declaring_authority(&dependency.resolution)?,
        )? {
            super::external_content::require_supported_mount_roots(
                declarations.iter().map(|entry| entry.mount_root),
                supports_execution_runtime,
            )?;
        }
        let source = ryeos_app::source_closure_admission::preview_source_closure(
            state,
            engine,
            kind,
            &dependency.resolution,
            &roots,
            None,
            None,
        )?;
        let external_content =
            ryeos_app::external_content_admission::preview_external_content_pins(
                state,
                engine,
                kind,
                &dependency.resolution,
                &roots,
                &ryeos_engine::contracts::SubjectResolutionAuthority::Projectless,
            )?;
        let session = if let Some((declaration, protocol)) = session_definition {
            let lifecycle = lifecycle_contract(&declaration)?;
            let wire = wire_contract(&protocol)?;
            let eligibility = state
                .persistent_sessions
                .validate_contract_eligibility(&lifecycle, &wire)?;
            Some(PersistentSessionEligibilityPreview {
                ready_for_admission: eligibility.ready_for_admission(),
                status: eligibility.code().to_owned(),
            })
        } else {
            None
        };
        let ready = source
            .as_ref()
            .is_none_or(|preview| preview.ready_for_admission)
            && external_content
                .as_ref()
                .is_none_or(|preview| preview.ready_for_admission)
            && session
                .as_ref()
                .is_none_or(|preview| preview.ready_for_admission);
        admission_ready &= ready;
        execution_dependencies.insert(
            name.clone(),
            ExecutionDependencyValidationPreview {
                canonical_ref: dependency.canonical_ref.clone(),
                resolution: dependency.resolution.as_launched_digest(),
                source,
                external_content,
                session,
                admission_ready: ready,
            },
        );
    }

    for (name, dependency) in &prepared.content_dependencies {
        dependency
            .validate()
            .with_context(|| format!("validate prepared content dependency `{name}`"))?;
        let resolution = dependency.resolution.restore();
        let preview = ryeos_app::external_content_admission::preview_portable_content_dependency_with_realizations(
                state,
                &resolution,
                &dependency.external_content_policy,
                subject_resolution_authority,
                resolution_roots.signer_project(),
            )?;
        let ready = preview.validation.ready_for_admission;
        if let Some(realized) = preview.realizations.as_ref() {
            validate_dependency_search(state, name, dependency, realized)?;
            for target in &dependency.targets {
                entries_by_target
                    .entry(target.clone())
                    .or_default()
                    .extend(realized.iter().cloned());
                search_by_target.entry(target.clone()).or_default().extend(
                    dependency
                        .executable_search
                        .iter()
                        .map(|entry| ExecutableSearchPathEntry {
                            realization_id: entry.realization_id.clone(),
                            relative_directory: entry.relative_directory.clone(),
                        }),
                );
            }
            realizations_by_dependency.insert(name.clone(), realized.clone());
        }
        admission_ready &= ready;
        content_dependencies.insert(
            name.clone(),
            ContentDependencyValidationPreview {
                binding: dependency.binding.clone(),
                canonical_ref: dependency.canonical_ref.clone(),
                resolution: resolution.as_launched_digest(),
                targets: dependency.targets.clone(),
                executable_search: dependency.executable_search.clone(),
                external_content_policy: dependency.external_content_policy.clone(),
                external_content: preview.validation,
                admission_ready: ready,
            },
        );
    }
    validate_content_target_aggregation(entries_by_target, search_by_target)?;
    let environment_by_target = resolve_target_environments(
        state,
        &prepared.environment_contributions,
        &realizations_by_dependency,
    )?;
    for (target, environment) in &environment_by_target {
        if !environment.is_empty()
            && execution_dependencies
                .get(target)
                .is_none_or(|dependency| dependency.session.is_none())
        {
            bail!(
                "environment contribution target `{target}` is not a persistent-session dependency"
            );
        }
    }
    for (name, contribution) in &prepared.environment_contributions {
        environment_contributions.insert(
            name.clone(),
            EnvironmentContributionValidationPreview {
                targets: contribution.targets.clone(),
                variables: contribution.variables.clone(),
            },
        );
    }

    Ok(PreparedDependencyValidationPreview {
        binding_records: prepared.binding_records.clone(),
        execution_dependencies,
        content_dependencies,
        environment_contributions,
        admission_ready,
    })
}

/// Content contributions do not widen the receiving execution kind. Check
/// captured source/runtime ceilings and aggregate target ceilings independently;
/// no rebinding to the target, live item lookup, or evidence-policy substitution.
fn validate_prepared_content_targets(
    state: &AppState,
    engine: &ryeos_engine::engine::Engine,
    prepared: &PreparedRuntimeLaunch,
) -> Result<()> {
    use ryeos_engine::external_content::{
        declaring_authority, effective_external_content_declarations,
    };
    let mut by_target: BTreeMap<
        String,
        (
            ryeos_engine::kind_registry::KindExternalContentDecl,
            Vec<ryeos_engine::external_content::ExternalContentDeclaration>,
        ),
    > = BTreeMap::new();
    for (name, dependency) in &prepared.content_dependencies {
        dependency.validate()?;
        let resolution = dependency.resolution.restore();
        let source_contract = dependency.external_content_policy.declaration_contract();
        let declarations = effective_external_content_declarations(
            &resolution,
            Some(&source_contract),
            declaring_authority(&resolution)?,
        )?
        .ok_or_else(|| anyhow!("content dependency `{name}` has no declarations"))?;
        if declarations.is_empty()
            || declarations.iter().any(|entry| {
                entry.locator.is_some()
                    || entry.mode != ryeos_state::objects::ExternalContentMode::Pinned
            })
        {
            bail!("content dependency `{name}` is not locator-free pinned content");
        }
        let mut supports_execution_runtime = state.isolation.is_enforced();
        if !supports_execution_runtime {
            supports_execution_runtime = !dependency.target_content_contracts.is_empty();
            for target in dependency.target_content_contracts.keys() {
                let Some(target_dependency) = prepared.execution_dependencies.get(target) else {
                    supports_execution_runtime = false;
                    break;
                };
                let Some((_, protocol)) =
                    session_contract(engine, target_dependency, state.isolation.as_ref())?
                else {
                    supports_execution_runtime = false;
                    break;
                };
                if !protocol_supports_private_descriptor_realizations(&protocol.descriptor)? {
                    supports_execution_runtime = false;
                    break;
                }
            }
        }
        super::external_content::require_supported_mount_roots(
            declarations.iter().map(|entry| entry.mount_root),
            supports_execution_runtime,
        )?;
        ryeos_app::external_content_admission::validate_retained_declaration_totals(
            state,
            Some(&source_contract),
            &declarations,
        )?;
        for (target, contract) in &dependency.target_content_contracts {
            if !prepared.execution_dependencies.contains_key(target) {
                bail!("content dependency `{name}` target `{target}` is absent");
            }
            let (incumbent, aggregate) = by_target
                .entry(target.clone())
                .or_insert_with(|| (contract.clone(), Vec::new()));
            if serde_json::to_value(&*incumbent)? != serde_json::to_value(contract)? {
                bail!("content contributions disagree on target `{target}` contract");
            }
            aggregate.extend(declarations.iter().cloned());
        }
    }
    for (target, (contract, contributed)) in by_target {
        let resolution = &prepared.execution_dependencies[&target].resolution;
        let combined = combined_target_content_declarations(
            &resolution.composed.composed,
            declaring_authority(resolution)?,
            &contract,
            &contributed,
        )
        .with_context(|| format!("content target `{target}` exceeds its retained kind contract"))?;
        ryeos_app::external_content_admission::validate_retained_declaration_totals(
            state,
            Some(&contract),
            &combined,
        )
        .with_context(|| format!("content target `{target}` exceeds its retained storage grant"))?;
    }
    Ok(())
}

fn combined_target_content_declarations(
    composed: &Value,
    declarer: ryeos_engine::external_content::DeclaringAuthority<'_>,
    contract: &ryeos_engine::kind_registry::KindExternalContentDecl,
    contributed: &[ryeos_engine::external_content::ExternalContentDeclaration],
) -> Result<Vec<ryeos_engine::external_content::ExternalContentDeclaration>> {
    use ryeos_engine::external_content::declarations_from_composed;
    let mut declarations =
        declarations_from_composed(composed, Some(contract), declarer)?.unwrap_or_default();
    declarations.extend(contributed.iter().cloned());
    Ok(declarations_from_composed(
        &json!({"external_content": declarations}),
        Some(contract),
        declarer,
    )?
    .expect("combined declaration list is present"))
}

/// Validate actual retained manifests after capture, not locator declarations.
/// The conversion is only an input to the existing storage-budget validator;
/// it does not replace authored declarations or the admitted realization set.
fn validate_captured_target_content(
    state: &AppState,
    resolution: &ryeos_engine::resolution::ResolutionOutput,
    contract: &ryeos_engine::kind_registry::KindExternalContentDecl,
    evidence: &[PreparedEvidenceAttachment],
) -> Result<()> {
    let realized = realization_set(resolution)?;
    let declarations = captured_target_content_declarations(&realized, evidence)?;
    ryeos_app::external_content_admission::validate_retained_declaration_totals(
        state,
        Some(contract),
        &declarations,
    )
}

fn captured_target_content_declarations(
    realized: &ryeos_engine::external_realization::RealizedExternalContentSet,
    evidence: &[PreparedEvidenceAttachment],
) -> Result<Vec<ryeos_engine::external_content::ExternalContentDeclaration>> {
    let evidence_ids = evidence_realizations(evidence)?
        .iter()
        .map(|entry| entry.id.clone())
        .collect::<BTreeSet<_>>();
    Ok(realized
        .iter()
        .filter(|entry| !evidence_ids.contains(&entry.id))
        .map(
            |entry| ryeos_engine::external_content::ExternalContentDeclaration {
                id: entry.id.clone(),
                kind: entry.kind,
                mode: ryeos_state::objects::ExternalContentMode::Pinned,
                locator: None,
                bundle_binary: None,
                digest: Some(entry.manifest_hash.clone()),
                exclude: Vec::new(),
                metadata_hint: None,
                // A retained mount does not reconstruct signed qualification
                // authority. Admission resolves that from the consumer item.
                qualification_allowance: None,
                mount_root: entry.mount_root,
                mount: entry.mount.clone(),
            },
        )
        .collect::<Vec<_>>())
}

type TargetContentSets =
    BTreeMap<String, ryeos_engine::external_realization::RealizedExternalContentSet>;
type TargetExecutableSearch = BTreeMap<String, Vec<ExecutableSearchPathEntry>>;
type TargetSessionProcessEnvironment =
    BTreeMap<String, BTreeMap<String, ryeos_state::objects::SessionProcessEnvironmentValue>>;
type RealizationsByDependency =
    BTreeMap<String, ryeos_engine::external_realization::RealizedExternalContentSet>;

/// Resolve invocation-time witnesses before any manifest preview, target
/// aggregation, or admission. A preparer only selects signed dependency slots;
/// it cannot manufacture the configured operator's product authority.
fn prepare_product_selections(
    state: &AppState,
    engine: &ryeos_engine::engine::Engine,
    prepared: &mut PreparedRuntimeLaunch,
    subject: &SubjectResolutionAuthority,
    recovered: bool,
    handler_context: Option<&ryeos_app::handler_context::HandlerContext>,
    roots: &ryeos_engine::item_resolution::ResolutionRoots,
) -> Result<()> {
    for (name, dependency) in &mut prepared.content_dependencies {
        let mut resolution = dependency.resolution.restore();
        let retained =
            ryeos_engine::external_content::resolved_external_product_selections(&resolution)?;
        if dependency.product_selections.is_empty() {
            if retained.is_some() {
                bail!(
                    "content dependency `{name}` has product authority without a sealed selector"
                );
            }
            continue;
        }
        let context = handler_context.ok_or_else(|| {
            anyhow!("product selection requires retained local operator authority")
        })?;
        if recovered {
            ryeos_app::external_content::product_composition::verify_recovered_selections(
                state,
                &resolution,
                subject,
                &context.fingerprint,
                &dependency.product_selections,
            )?;
        } else {
            // Content-only dependencies use their already resolved data as D0.
            // Executable roots have a separate source/hook/validator admission
            // phase and must not be smuggled through this data dependency lane.
            let kind =
                ryeos_engine::canonical_ref::CanonicalRef::parse(&resolution.root.resolved_ref)?
                    .kind;
            let schema = engine.kinds.get(&kind).ok_or_else(|| {
                anyhow!("product content dependency `{name}` has no signed kind contract")
            })?;
            if schema.execution.is_some() {
                bail!(
                    "product content dependency `{name}` is executable; select its products through root execution admission"
                );
            }
            let qualification_project_context_resolver =
                super::project_source::qualification_project_context_resolver(state);
            ryeos_app::external_content::product_composition::select_products_with_project_context_resolver(
                state,
                context,
                engine,
                roots,
                subject,
                &mut resolution,
                &dependency.product_selections,
                Some(qualification_project_context_resolver.as_ref()),
            )?;
            dependency.resolution =
                ryeos_engine::resolution::RetainedResolutionOutput::capture(&resolution);
        }
    }
    Ok(())
}

/// `logical_project` is the outer launch's established project identity: a
/// project-dependent content dependency binds to it.
fn admit_or_verify_content_dependencies(
    state: &AppState,
    prepared: &mut PreparedRuntimeLaunch,
    subject_resolution_authority: &SubjectResolutionAuthority,
    logical_project: &LogicalProject,
    recovered: bool,
) -> Result<(
    TargetContentSets,
    TargetExecutableSearch,
    RealizationsByDependency,
    Vec<ryeos_state::PendingCasPublication>,
)> {
    let mut entries_by_target: BTreeMap<
        String,
        Vec<ryeos_engine::external_realization::RealizedExternalContent>,
    > = BTreeMap::new();
    let mut search_by_target: TargetExecutableSearch = BTreeMap::new();
    let mut realizations_by_dependency = BTreeMap::new();
    let mut publications = Vec::new();
    for (name, dependency) in &mut prepared.content_dependencies {
        dependency
            .validate()
            .with_context(|| format!("validate content dependency `{name}`"))?;
        let mut resolution = dependency.resolution.restore();
        let realized = if recovered {
            ryeos_app::external_content_admission::recover_external_realizations(
                state,
                &resolution,
            )?
            .ok_or_else(|| anyhow!("recovered content dependency `{name}` has no realization"))?;
            realization_set(&resolution)?
        } else {
            let mut publication = None;
            ryeos_app::external_content_admission::admit_portable_content_dependency_in_publication(
                state,
                &mut resolution,
                &dependency.external_content_policy,
                subject_resolution_authority,
                logical_project,
                None,
                &mut publication,
            )?;
            dependency.resolution =
                ryeos_engine::resolution::RetainedResolutionOutput::capture(&resolution);
            if let Some(publication) = publication {
                publications.push(publication);
            }
            realization_set(&resolution)?
        };
        validate_dependency_search(state, name, dependency, &realized)?;
        for target in &dependency.targets {
            entries_by_target
                .entry(target.clone())
                .or_default()
                .extend(realized.iter().cloned());
            search_by_target.entry(target.clone()).or_default().extend(
                dependency
                    .executable_search
                    .iter()
                    .map(|entry| ExecutableSearchPathEntry {
                        realization_id: entry.realization_id.clone(),
                        relative_directory: entry.relative_directory.clone(),
                    }),
            );
        }
        realizations_by_dependency.insert(name.clone(), realized);
    }
    for binding in &prepared.evidence_attachments {
        entries_by_target
            .entry(binding.target.clone())
            .or_default()
            .extend(
                evidence_realizations(std::slice::from_ref(binding))?
                    .iter()
                    .cloned(),
            );
    }
    let (content_by_target, search_by_target) =
        validate_content_target_aggregation(entries_by_target, search_by_target)?;
    Ok((
        content_by_target,
        search_by_target,
        realizations_by_dependency,
        publications,
    ))
}

fn validate_content_target_aggregation(
    entries_by_target: BTreeMap<
        String,
        Vec<ryeos_engine::external_realization::RealizedExternalContent>,
    >,
    search_by_target: TargetExecutableSearch,
) -> Result<(TargetContentSets, TargetExecutableSearch)> {
    let content_by_target = entries_by_target
        .into_iter()
        .map(|(target, entries)| {
            Ok((
                target,
                ryeos_engine::external_realization::RealizedExternalContentSet::new(entries)?,
            ))
        })
        .collect::<Result<BTreeMap<_, _>>>()?;
    for search in search_by_target.values() {
        if search.len() > ryeos_state::objects::MAX_EXECUTABLE_SEARCH_PATH_ENTRIES {
            bail!("combined executable search exceeds the session capsule bound");
        }
        let mut seen = BTreeSet::new();
        if search.iter().any(|entry| {
            !seen.insert((
                entry.realization_id.as_str(),
                entry.relative_directory.as_str(),
            ))
        }) {
            bail!("combined executable search contains duplicate entries");
        }
    }
    Ok((content_by_target, search_by_target))
}

fn merge_target_environment(
    target: &mut BTreeMap<String, ryeos_state::objects::SessionProcessEnvironmentValue>,
    additional: &BTreeMap<String, ryeos_state::objects::SessionProcessEnvironmentValue>,
) -> Result<()> {
    for (name, value) in additional {
        if target.insert(name.clone(), value.clone()).is_some() {
            bail!("combined session process environment contains duplicate variable `{name}`");
        }
    }
    Ok(())
}

fn realization_set(
    resolution: &ryeos_engine::resolution::ResolutionOutput,
) -> Result<ryeos_engine::external_realization::RealizedExternalContentSet> {
    let value = resolution
        .composed
        .derived
        .get(ryeos_state::objects::EXTERNAL_REALIZATIONS_DERIVED_KEY)
        .ok_or_else(|| anyhow!("content dependency has no retained external realization"))?;
    ryeos_engine::external_realization::RealizedExternalContentSet::from_value(value)
}

fn validate_dependency_search(
    state: &AppState,
    name: &str,
    dependency: &PreparedContentDependency,
    realized: &ryeos_engine::external_realization::RealizedExternalContentSet,
) -> Result<()> {
    for search in &dependency.executable_search {
        let entry = realized
            .iter()
            .find(|entry| entry.id == search.realization_id)
            .ok_or_else(|| {
                anyhow!(
                    "content dependency `{name}` executable search names absent realization `{}`",
                    search.realization_id
                )
            })?;
        if entry.kind != ryeos_state::objects::ExternalContentKind::Tree {
            bail!(
                "content dependency `{name}` executable search names non-tree realization `{}`",
                search.realization_id
            );
        }
        let cas_read = state.acquire_cas_read()?;
        let object = cas_read
            .cas()
            .get_object(&entry.manifest_hash)?
            .ok_or_else(|| {
                anyhow!(
                    "content dependency `{name}` executable search realization `{}` has no retained manifest",
                    search.realization_id
                )
            })?;
        let manifest_kind = object
            .get("kind")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                anyhow!(
                    "content dependency `{name}` executable search realization `{}` manifest has no kind",
                    search.realization_id
                )
            })?;
        let directory_exists = match manifest_kind {
            ryeos_state::objects::EXTERNAL_CONTENT_MANIFEST_KIND => {
                let manifest =
                    ryeos_state::objects::ExternalContentManifestObject::from_value(&object)?;
                manifest_materializes_directory(
                    &search.relative_directory,
                    manifest
                        .entries
                        .iter()
                        .map(|entry| (entry.path.as_str(), entry.kind)),
                )
            }
            ryeos_state::objects::EXTERNAL_LARGE_CONTENT_MANIFEST_KIND => {
                let manifest =
                    ryeos_state::objects::ExternalLargeContentManifestObject::from_value(&object)?;
                manifest_materializes_directory(
                    &search.relative_directory,
                    manifest
                        .entries
                        .iter()
                        .map(|entry| (entry.path.as_str(), entry.kind)),
                )
            }
            other => bail!(
                "content dependency `{name}` executable search realization `{}` names unsupported manifest kind `{other}`",
                search.realization_id
            ),
        };
        if !directory_exists {
            bail!(
                "content dependency `{name}` executable search directory `{}` is absent from realization `{}`",
                search.relative_directory,
                search.realization_id
            );
        }
    }
    Ok(())
}

fn resolve_target_environments(
    state: &AppState,
    contributions: &BTreeMap<String, super::launch_preparation::PreparedEnvironmentContribution>,
    realizations_by_dependency: &RealizationsByDependency,
) -> Result<TargetSessionProcessEnvironment> {
    let mut by_target = TargetSessionProcessEnvironment::new();
    for (name, contribution) in contributions {
        contribution
            .validate()
            .with_context(|| format!("validate environment contribution `{name}`"))?;
        let resolved = validate_environment_contribution(
            state,
            name,
            contribution,
            realizations_by_dependency,
        )?;
        for target in &contribution.targets {
            merge_target_environment(by_target.entry(target.clone()).or_default(), &resolved)?;
        }
    }
    for environment in by_target.values() {
        ryeos_state::objects::validate_session_process_environment(environment)?;
    }
    Ok(by_target)
}

fn validate_environment_contribution(
    state: &AppState,
    name: &str,
    contribution: &super::launch_preparation::PreparedEnvironmentContribution,
    realizations_by_dependency: &RealizationsByDependency,
) -> Result<BTreeMap<String, ryeos_state::objects::SessionProcessEnvironmentValue>> {
    use ryeos_handler_protocol::LaunchEnvironmentValueWire as Wire;
    use ryeos_state::objects::SessionProcessEnvironmentValue as Retained;

    let mut retained = BTreeMap::new();
    for (variable, value) in &contribution.variables {
        let value = match value {
            Wire::Literal { value } => Retained::Literal {
                value: value.clone(),
            },
            Wire::RuntimeViewDirectory { relative_path } => Retained::RuntimeViewDirectory {
                relative_path: relative_path.clone(),
            },
            Wire::DeliveredSecret { name } => Retained::DeliveredSecret { name: name.clone() },
            Wire::ContentPath {
                content_dependency,
                realization_id,
                relative_path,
                path_kind,
            } => {
                let realized = realizations_by_dependency
                    .get(content_dependency)
                    .ok_or_else(|| {
                        anyhow!(
                            "environment contribution `{name}` has no realized content dependency `{content_dependency}`"
                        )
                    })?;
                let entry = realized
                    .iter()
                    .find(|entry| entry.id == *realization_id)
                    .ok_or_else(|| {
                        anyhow!(
                            "environment contribution `{name}` content dependency `{content_dependency}` names absent realization `{realization_id}`"
                        )
                    })?;
                if entry.mode != ryeos_state::objects::ExternalContentMode::Pinned {
                    bail!(
                        "environment contribution `{name}` content dependency `{content_dependency}` names a realization that is not pinned: `{realization_id}`"
                    );
                }
                if entry.kind == ryeos_state::objects::ExternalContentKind::File
                    && (relative_path != "."
                        || *path_kind
                            != ryeos_handler_protocol::LaunchEnvironmentPathKindWire::File)
                {
                    bail!(
                        "environment contribution `{name}` names file realization `{realization_id}` and must address the file itself as path kind `file` with relative path `.`"
                    );
                }
                let member_sha256 = validate_realization_path_exists(
                    state,
                    content_dependency,
                    entry,
                    relative_path,
                    *path_kind,
                    "environment",
                )?;
                Retained::RealizationPath {
                    member_sha256,
                    realization_id: realization_id.clone(),
                    relative_path: relative_path.clone(),
                    path_kind: match path_kind {
                        ryeos_handler_protocol::LaunchEnvironmentPathKindWire::File => {
                            ryeos_state::objects::SessionProcessEnvironmentPathKind::File
                        }
                        ryeos_handler_protocol::LaunchEnvironmentPathKindWire::Directory => {
                            ryeos_state::objects::SessionProcessEnvironmentPathKind::Directory
                        }
                    },
                }
            }
        };
        retained.insert(variable.clone(), value);
    }
    ryeos_state::objects::validate_session_process_environment(&retained)?;
    Ok(retained)
}

/// The kind and content digest a manifest records for `lookup_path`, or the
/// directory it implies when only deeper entries exist.
fn observed_manifest_entry(
    object: &Value,
    lookup_path: &str,
    dependency_name: &str,
    use_kind: &str,
    realization_id: &str,
) -> Result<
    Option<(
        ryeos_state::objects::ExternalContentManifestEntryKind,
        Option<String>,
    )>,
> {
    Ok(match object.get("kind").and_then(Value::as_str) {
        Some(ryeos_state::objects::EXTERNAL_CONTENT_MANIFEST_KIND) => {
            let manifest = ryeos_state::objects::ExternalContentManifestObject::from_value(object)?;
            manifest
                .entries
                .iter()
                .find(|entry| entry.path == lookup_path)
                .map(|entry| (entry.kind, entry.blob_hash.clone()))
                .or_else(|| {
                    manifest
                        .entries
                        .iter()
                        .any(|entry| entry.path.starts_with(&format!("{lookup_path}/")))
                        .then_some((
                            ryeos_state::objects::ExternalContentManifestEntryKind::Dir,
                            None,
                        ))
                })
        }
        Some(ryeos_state::objects::EXTERNAL_LARGE_CONTENT_MANIFEST_KIND) => {
            let manifest =
                ryeos_state::objects::ExternalLargeContentManifestObject::from_value(object)?;
            manifest
                .entries
                .iter()
                .find(|entry| entry.path == lookup_path)
                .map(|entry| {
                    (
                        entry.kind,
                        entry
                            .file_sha256
                            .clone()
                            .or_else(|| entry.blob_hash.clone()),
                    )
                })
                .or_else(|| {
                    manifest
                        .entries
                        .iter()
                        .any(|entry| entry.path.starts_with(&format!("{lookup_path}/")))
                        .then_some((
                            ryeos_state::objects::ExternalContentManifestEntryKind::Dir,
                            None,
                        ))
                })
        }
        Some(other) => bail!(
            "content dependency `{dependency_name}` {use_kind} realization `{realization_id}` names unsupported manifest kind `{other}`",
        ),
        None => bail!(
            "content dependency `{dependency_name}` {use_kind} realization `{realization_id}` manifest has no kind",
        ),
    })
}

/// The entry a realization's retained manifest holds for `member`.
fn manifest_member_entry(
    state: &AppState,
    realization: &ryeos_state::objects::ExternalContentRealization,
    member: &str,
) -> Result<
    Option<(
        ryeos_state::objects::ExternalContentManifestEntryKind,
        Option<String>,
    )>,
> {
    let cas_read = state.acquire_cas_read()?;
    let object = cas_read
        .cas()
        .get_object(&realization.manifest_hash)?
        .ok_or_else(|| anyhow!("realization `{}` has no retained manifest", realization.id))?;
    observed_manifest_entry(
        &object,
        member,
        &realization.id,
        "session target",
        &realization.id,
    )
}

fn validate_realization_path_exists(
    state: &AppState,
    dependency_name: &str,
    realization: &ryeos_engine::external_realization::RealizedExternalContent,
    relative_path: &str,
    expected_kind: ryeos_handler_protocol::LaunchEnvironmentPathKindWire,
    use_kind: &str,
) -> Result<Option<String>> {
    let mut lookup_path = relative_path;
    if relative_path == "." {
        let expected = match realization.kind {
            ryeos_state::objects::ExternalContentKind::File => {
                ryeos_handler_protocol::LaunchEnvironmentPathKindWire::File
            }
            ryeos_state::objects::ExternalContentKind::Tree => {
                ryeos_handler_protocol::LaunchEnvironmentPathKindWire::Directory
            }
        };
        if expected_kind != expected {
            bail!(
                "a realization root environment path must be a {}",
                if expected == ryeos_handler_protocol::LaunchEnvironmentPathKindWire::File {
                    "file for a file realization"
                } else {
                    "directory"
                }
            );
        }
        if expected == ryeos_handler_protocol::LaunchEnvironmentPathKindWire::Directory {
            return Ok(None);
        }
        lookup_path = ryeos_state::objects::FILE_REALIZATION_ENTRY_PATH;
    }
    let cas_read = state.acquire_cas_read()?;
    let object = cas_read
        .cas()
        .get_object(&realization.manifest_hash)?
        .ok_or_else(|| {
            anyhow!(
                "content dependency `{dependency_name}` {use_kind} realization `{}` has no retained manifest",
                realization.id
            )
        })?;
    let observed = observed_manifest_entry(
        &object,
        lookup_path,
        dependency_name,
        use_kind,
        &realization.id,
    )?;
    let Some((observed_kind, member_digest)) = observed else {
        bail!(
            "content dependency `{dependency_name}` {use_kind} path `{relative_path}` is absent from realization `{}`",
            realization.id
        );
    };
    let kind_matches = matches!(
        (expected_kind, observed_kind),
        (
            ryeos_handler_protocol::LaunchEnvironmentPathKindWire::File,
            ryeos_state::objects::ExternalContentManifestEntryKind::File
        ) | (
            ryeos_handler_protocol::LaunchEnvironmentPathKindWire::Directory,
            ryeos_state::objects::ExternalContentManifestEntryKind::Dir
        )
    );
    if !kind_matches {
        bail!(
            "content dependency `{dependency_name}` {use_kind} path `{relative_path}` has the wrong entry kind in realization `{}`",
            realization.id
        );
    }
    match (observed_kind, member_digest) {
        (ryeos_state::objects::ExternalContentManifestEntryKind::File, Some(digest)) => {
            let digest = lillux::Sha256Digest::from_bare_hex(&digest).with_context(|| {
                format!("content dependency `{dependency_name}` path `{relative_path}` has a malformed digest")
            })?;
            Ok(Some(digest.to_string()))
        }
        (ryeos_state::objects::ExternalContentManifestEntryKind::File, None) => bail!(
            "content dependency `{dependency_name}` {use_kind} path `{relative_path}` has no recorded digest in realization `{}`",
            realization.id
        ),
        _ => Ok(None),
    }
}

fn manifest_materializes_directory<'a>(
    relative_directory: &str,
    entries: impl IntoIterator<
        Item = (
            &'a str,
            ryeos_state::objects::ExternalContentManifestEntryKind,
        ),
    >,
) -> bool {
    if relative_directory == "." {
        return true;
    }
    let child_prefix = format!("{relative_directory}/");
    for (path, kind) in entries {
        if path == relative_directory {
            return kind == ryeos_state::objects::ExternalContentManifestEntryKind::Dir;
        }
        // Materialization creates canonical parents before publishing each
        // entry, so a retained descendant is also exact evidence that the
        // requested directory will exist.
        if path.starts_with(&child_prefix) {
            return true;
        }
    }
    false
}

pub(crate) fn session_contract(
    engine: &ryeos_engine::engine::Engine,
    dependency: &PreparedExecutionDependency,
    isolation: &ryeos_engine::isolation::IsolationRuntime,
) -> Result<Option<(PersistentSessionDecl, VerifiedProtocol)>> {
    let kind = &dependency.captured_verified_subject()?.resolved.kind;
    let execution = engine
        .kinds
        .get(kind)
        .and_then(|schema| schema.execution.as_ref())
        .ok_or_else(|| anyhow!("execution dependency kind `{kind}` is not executable"))?;
    let Some(mut declaration) = execution.persistent_session.clone() else {
        return Ok(None);
    };
    apply_resource_overrides(&mut declaration, &dependency.resolution.composed.composed)?;
    let TerminatorDecl::Subprocess { .. } = execution
        .terminator
        .as_ref()
        .ok_or_else(|| anyhow!("persistent-session kind `{kind}` has no terminator"))?
    else {
        bail!("persistent-session kind `{kind}` is not subprocess-terminated");
    };
    // The session runs under the protocol this node selects: the item's single
    // protocol, or the listed one the node's own guarantees meet.
    let protocol = ryeos_engine::protocols::select_subprocess_protocol(
        execution,
        &dependency.resolution.composed.composed,
        &engine.protocols,
        isolation,
    )
    .map_err(|reason| anyhow!("persistent-session kind `{kind}`: {reason}"))?
    .ok_or_else(|| anyhow!("persistent-session kind `{kind}` is not subprocess-terminated"))?
    .protocol
    .clone();
    let protocol_ref = protocol.canonical_ref.clone();
    validate_persistent_session_protocol(&protocol.descriptor)
        .map_err(|error| anyhow!("persistent-session protocol `{protocol_ref}`: {error}"))?;
    if let Some(target) = execution
        .project_target_requirement(&dependency.resolution.composed.composed)
        .map_err(anyhow::Error::msg)?
    {
        target.validate_current_platform()?;
    }
    Ok(Some((declaration, protocol)))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PersistentSessionResourceOverrides {
    real_uid_process_limit: Option<u64>,
    max_cpu_seconds: Option<u64>,
    max_address_space_bytes: Option<u64>,
    request_timeout_ms: Option<u64>,
    idle_timeout_ms: Option<u64>,
}

/// Judge one stated override against its signed kind ceiling. Zero and any
/// value above the ceiling are refused; the accepted value is returned.
fn bounded_override(label: &str, stated: u64, ceiling: u64) -> Result<u64> {
    if stated == 0 || stated > ceiling {
        bail!("persistent-session {label} {stated} exceeds its signed kind ceiling {ceiling}");
    }
    Ok(stated)
}

pub(crate) fn apply_resource_overrides(
    declaration: &mut PersistentSessionDecl,
    composed: &Value,
) -> Result<()> {
    let Some(path) = declaration.resource_overrides_path.as_ref() else {
        return Ok(());
    };
    let mut value = composed;
    for segment in path {
        let Some(next) = value.get(segment) else {
            return Ok(());
        };
        value = next;
    }
    let overrides: PersistentSessionResourceOverrides = serde_json::from_value(value.clone())
        .context("decode signed persistent-session resource overrides")?;
    if let Some(limit) = overrides.real_uid_process_limit {
        declaration.real_uid_process_limit = bounded_override(
            "real-UID process limit",
            limit,
            declaration.max_real_uid_process_limit,
        )?;
    }
    if let Some(seconds) = overrides.max_cpu_seconds {
        declaration.max_cpu_seconds =
            bounded_override("CPU seconds", seconds, declaration.max_cpu_seconds_ceiling)?;
    }
    if let Some(bytes) = overrides.max_address_space_bytes {
        declaration.max_address_space_bytes = bounded_override(
            "address-space bytes",
            bytes,
            declaration.max_address_space_bytes_ceiling,
        )?;
    }
    if let Some(millis) = overrides.request_timeout_ms {
        declaration.request_timeout_ms = bounded_override(
            "request timeout",
            millis,
            declaration.request_timeout_ms_ceiling,
        )?;
    }
    if let Some(millis) = overrides.idle_timeout_ms {
        declaration.idle_timeout_ms =
            bounded_override("idle timeout", millis, declaration.idle_timeout_ms_ceiling)?;
    }
    Ok(())
}

fn admit_session_capsule(
    state: &AppState,
    engine: &ryeos_engine::engine::Engine,
    dependency: &mut PreparedExecutionDependency,
    declaration: &PersistentSessionDecl,
    protocol: &VerifiedProtocol,
    inherited_content: Option<&ryeos_engine::external_realization::RealizedExternalContentSet>,
    executable_search: &[ExecutableSearchPathEntry],
    environment: &BTreeMap<String, ryeos_state::objects::SessionProcessEnvironmentValue>,
    evidence_attachments: &[PreparedEvidenceAttachment],
    content_target_contract: Option<&ryeos_engine::kind_registry::KindExternalContentDecl>,
    roots: &ryeos_engine::item_resolution::ResolutionRoots,
    subject_resolution_authority: &SubjectResolutionAuthority,
    handler_context: Option<&ryeos_app::handler_context::HandlerContext>,
    outer_filesystem_authority_ceiling: ryeos_engine::isolation::IsolationFilesystemAuthorityCeiling,
    outer_network_authority_ceiling: ryeos_engine::isolation::IsolationNetworkAuthorityCeiling,
    outer_resource_authority_ceiling: ryeos_engine::contracts::ExecutionResourceAuthorityCeiling,
) -> Result<(String, Vec<ryeos_state::PendingCasPublication>)> {
    let mut resolution = dependency.resolution.clone();
    let mut publication = None;
    let captured_source = ryeos_app::source_closure_admission::admit_source_closure_in_publication(
        state,
        engine,
        &dependency.captured_verified_subject()?.resolved.kind,
        &mut resolution,
        roots,
        None,
        None,
        &mut publication,
        None,
    )?;
    if !dependency.product_selections.is_empty() {
        let context = handler_context
            .context("execution-dependency product selection has no authenticated ingress")?;
        ryeos_app::effective_program_preparation::prepare_hookless_preselection_effective_program(
            engine,
            &dependency.captured_verified_subject()?.resolved.kind,
            &mut resolution,
        )?;
        ryeos_app::external_content::product_composition::select_products(
            state,
            context,
            engine,
            roots,
            subject_resolution_authority,
            &mut resolution,
            &dependency.product_selections,
        )?;
    }
    let captured_external =
        ryeos_app::external_content_admission::admit_external_realizations_in_publication(
            state,
            engine,
            &dependency.captured_verified_subject()?.resolved.kind,
            &mut resolution,
            roots,
            subject_resolution_authority,
            inherited_content,
            &mut publication,
        )?;
    if let Some(contract) = content_target_contract {
        validate_captured_target_content(state, &resolution, contract, evidence_attachments)?;
    }
    let validation = engine.effective_validators.validate(
        &dependency.captured_verified_subject()?.resolved.kind,
        &resolution,
    )?;
    let candidate =
        ryeos_engine::effective_program::lock_validated_effective_program(resolution, validation)?;
    let proof = ryeos_engine::effective_program::prove_finalization_authority(
        &candidate,
        engine
            .kinds
            .get(&dependency.captured_verified_subject()?.resolved.kind)
            .and_then(|schema| schema.execution.as_ref())
            .and_then(|execution| execution.external_content.as_ref()),
        &[],
        roots,
        None,
        captured_external
            .as_ref()
            .map(|captured| captured.finalization_evidence()),
        captured_source
            .as_ref()
            .map(|captured| captured.finalization_evidence()),
    )?;
    let finalized = ryeos_engine::effective_program::finalize_effective_program(candidate, proof)?;
    // The outer runtime capsule must retain the exact augmented dependency the
    // session capsule executes, including its admitted external-realization
    // projection. Keeping only the pre-admission resolution would make outer
    // recovery compare two different programs.
    dependency.resolution = finalized.resolution().clone();
    let retained_product_selections =
        ryeos_engine::external_content::resolved_external_product_selections(
            finalized.resolution(),
        )?;
    let semantic_resolution =
        ryeos_state::external_content::products::composition::project_resolution_product_selections_for_identity(
            &serde_json::to_value(ryeos_engine::resolution::RetainedResolutionOutput::capture(
                finalized.resolution(),
            ))?,
        )?;
    let exact_program = PersistentSessionExactProgram {
        effective_definition_digest: finalized.effective_definition_digest().as_str().to_owned(),
        resolution_output: serde_json::from_value(semantic_resolution)?,
        evidence_attachments: evidence_attachments.to_vec(),
    };
    let exact_program_value = serde_json::to_value(&exact_program)?;
    let exact_program_hash = canonical_hash(&exact_program_value)?;
    let workspace = logical_admission_workspace();
    let lifecycle = lifecycle_contract(declaration)?;
    let wire = wire_contract(protocol)?;
    if !environment.is_empty()
        && !protocol.descriptor.session.as_ref().is_some_and(|session| {
            session
                .runtime_env_allowlist
                .iter()
                .any(|name| name == ryeos_state::objects::SESSION_PROCESS_ENVIRONMENT_ENV)
        })
    {
        bail!("persistent-session protocol does not authorize a session process environment");
    }
    let verified = dependency.captured_verified_subject()?;
    let mut request = direct_request(state, dependency, &verified, String::new())?;
    let session = validate_persistent_session_protocol(&protocol.descriptor)
        .map_err(|error| anyhow!(error))?;
    let mut plan = prepare_captured_item_plan(
        engine,
        &request,
        &verified,
        &finalized,
        &state.isolation,
        None,
        session.workspace_authority.filesystem_ceiling(),
    )?;
    let executor_ref = plan
        .execution_plan()
        .executor_chain
        .get(1)
        .cloned()
        .ok_or_else(|| anyhow!("persistent-session plan has no executor-chain hop"))?;
    request.executor_ref = executor_ref.clone();
    // Freeze the signed session constraints before hashing the direct plan.
    // Testimony and every later boot consume this same narrowed pair, not a
    // presumed isolation mode derived from the fact that this is a session.
    plan.restrict_isolation_authority(
        session
            .workspace_authority
            .filesystem_ceiling()
            .intersect(outer_filesystem_authority_ceiling),
        session
            .network_authority
            .network_ceiling()
            .intersect(outer_network_authority_ceiling),
        outer_resource_authority_ceiling,
    );
    program_check::refuse_unrunnable_program(
        plan.verified_program(),
        session
            .workspace_authority
            .filesystem_ceiling()
            .intersect(outer_filesystem_authority_ceiling),
        environment,
    )?;
    if let Some(program) = plan.verified_program() {
        let realized = match finalized
            .resolution()
            .composed
            .derived
            .get(ryeos_state::objects::EXTERNAL_REALIZATIONS_DERIVED_KEY)
        {
            Some(value) => ryeos_state::objects::ExternalContentRealizationSet::from_value(value)?,
            None => ryeos_state::objects::ExternalContentRealizationSet::default(),
        };
        session_exec_pin::require_session_exec_target_pin(
            program.source_path,
            program.args,
            program.env,
            &realized,
            |realization, member| manifest_member_entry(state, realization, member),
        )?;
    }
    engine
        .admit_execution_target(
            plan.target_requirement(),
            plan.execution_plan().resource_authority_ceiling,
        )
        .map_err(|error| anyhow!(error))?;
    plan.bind_persistent_session_workspace(&workspace)?;
    let artifact_identity = plan.admitted_artifact_identity(&request, protocol)?;

    let authority = publication
        .as_ref()
        .map(|publication| publication.authority().try_clone())
        .transpose()?
        .unwrap_or(state.state_store.pinned_state_authority()?);
    let structured_session_profile = if wire.wire_protocol == "ryeos.structured-session" {
        let captured = captured_source
            .as_ref()
            .ok_or_else(|| anyhow!("structured-session worker has no admitted source closure"))?;
        // The guard covers only the exact source reads. Qualification below
        // may start handler processes, which a thread holding a CAS mutation
        // guard cannot do, so the profile is the only product of this segment.
        let profile = {
            let guard = authority.acquire_shared_guard()?;
            authority.ensure_guard(&guard)?;
            let profile =
                ryeos_app::source_closure_admission::compile_admitted_structured_worker_profile(
                    captured, &guard,
                )?;
            authority.ensure_guard(&guard)?;
            profile
        };
        if (!profile.auxiliary_configs.is_empty() || !profile.runtime_configs.is_empty())
            && !state.isolation.is_enforced()
        {
            bail!("signed session configuration inventory requires enforced read-only isolation");
        }
        validate_required_session_environment(&profile, environment)?;
        // The controller guarantees the profile declares are judged against
        // this node's signed capability report before the session capsule
        // is admitted; its credential kind is judged when a start binds one.
        ryeos_app::node_requirement_admission::admit_structured_session_controller(
            state,
            &profile.contract,
        )?;
        Some(profile)
    } else {
        None
    };
    let mut prepared_runtime_content = None;
    let external_candidate = match structured_session_profile.as_ref() {
        Some(profile) => match profile.external_candidate_requirement()? {
            Some(requirement) => {
                let derived = &finalized.resolution().composed.derived;
                let source = ryeos_state::objects::EffectiveSourceClosureProjection::from_value(
                    derived
                        .get(ryeos_state::objects::SOURCE_CLOSURE_DERIVED_KEY)
                        .context("external candidate has no admitted source projection")?,
                )?;
                let realized = ryeos_state::objects::ExternalContentRealizationSet::from_value(
                    derived
                        .get(ryeos_state::objects::EXTERNAL_REALIZATIONS_DERIVED_KEY)
                        .context("external candidate has no admitted provider realization")?,
                )?;
                let qualification_use = ryeos_state::external_execution::admission::ExternalCandidateQualificationUse::from_admitted_inputs(
                    &requirement,
                    profile,
                    &source,
                    &realized,
                    executable_search,
                    environment,
                )?;
                let placement =
                    ryeos_engine::structured_session_profile::external_program_placement(
                        &profile.contract,
                        lifecycle.ready_timeout_ms,
                    )?;
                let program = match requirement.runtime_authority {
                    ryeos_state::external_execution::admission::ExternalCandidateRuntimeAuthority::CapturedProduct =>
                        requirement.resolve_for_use(retained_product_selections.as_ref(), &qualification_use, placement)?,
                    ryeos_state::external_execution::admission::ExternalCandidateRuntimeAuthority::ActivatedContent => {
                        let (program, content) = ryeos_app::external_placement::prepare_content_candidate_program(
                            state, &requirement, &qualification_use, &realized, placement,
                        )?;
                        program.verify_runtime_authority(retained_product_selections.as_ref(), Some(&content))?;
                        prepared_runtime_content = Some(content);
                        program
                    }
                };
                Some(program)
            }
            None => None,
        },
        None => None,
    };
    if let Some(value) = finalized
        .resolution()
        .composed
        .derived
        .get(ryeos_state::objects::EXTERNAL_REALIZATIONS_DERIVED_KEY)
    {
        let realized = ryeos_state::objects::ExternalContentRealizationSet::from_value(value)?;
        super::external_content::require_supported_mount_roots(
            realized.iter().map(|entry| entry.mount_root),
            external_candidate.is_some()
                || state.isolation.is_enforced()
                || supports_private_descriptor_realizations(session),
        )?;
    }
    let (retained_external_runtime_qualification, retained_external_runtime_content_qualification) =
        if let Some(program) = external_candidate.as_ref() {
            // This capsule is never booted under the controller's local process
            // scope. Its signed connector route and external placement
            // incarnation own start, cleanup, and death proof instead.
            let (guest, content) =
                ryeos_app::external_placement::preflight_external_candidate_program(
                    state, program,
                )?;
            // Both sides are absent for a product-sourced runtime and present
            // for an activation-sourced one, so the comparison also refuses a
            // lane that disagrees with what preparation produced.
            ensure!(
                prepared_runtime_content == content,
                "runtime content testimony changed between program preparation and capsule admission"
            );
            (guest, content)
        } else {
            validate_session_process_control(state, session)?;
            (None, None)
        };
    let guard = authority.acquire_shared_guard()?;
    authority.ensure_guard(&guard)?;
    let cas = authority.cas_store()?;
    let execution_closure = {
        let _permit = state
            .write_barrier
            .acquire_with_timeout(ryeos_app::write_barrier::ONLINE_WRITE_PERMIT_TIMEOUT)
            .map_err(|error| anyhow!("cannot acquire persistent-session write permit: {error}"))?;
        plan.admit_execution_closure(
            &cas,
            &state.isolation,
            protocol,
            &engine.node_trust_store,
            Some(&workspace),
            None,
        )?
    };
    authority.ensure_guard(&guard)?;
    let session_authority = PersistentSessionAuthority {
        external_candidate: external_candidate.clone(),
        exact_program_hash: exact_program_hash.clone(),
        lifecycle: lifecycle.clone(),
        wire: wire.clone(),
        artifact_identity: artifact_identity.clone(),
        execution_closure: execution_closure.clone(),
        runtime_ref: plan.runtime_ref()?.to_owned(),
        executor_ref: executor_ref.clone(),
    };
    let realization = super::execution_realization::admit_persistent_session(
        state,
        &session_authority,
        finalized.resolution(),
        finalized.effective_definition_digest().as_str(),
        &protocol.canonical_ref,
        &protocol.raw_content_digest,
        publication.as_mut(),
    )?;
    if publication.is_none() {
        publication = realization.publication;
    }
    let mut publication = publication.ok_or_else(|| {
        anyhow!("persistent-session admission produced no durable CAS publication")
    })?;
    let capsule = AdmittedPersistentSessionCapsule {
        external_candidate,
        schema: PERSISTENT_SESSION_CAPSULE_SCHEMA_VERSION,
        kind: PERSISTENT_SESSION_CAPSULE_KIND.to_owned(),
        exact_program: exact_program_value,
        exact_program_hash,
        retained_product_selections,
        retained_external_runtime_qualification,
        retained_external_runtime_content_qualification,
        lifecycle,
        wire,
        artifact_identity,
        execution_closure,
        execution_realization_hash: realization.hash,
        source_binding_hash: captured_source
            .as_ref()
            .map(|captured| captured.binding().digest())
            .transpose()?,
        structured_session_profile,
        executable_search: executable_search.to_vec(),
        process_environment: environment.clone(),
        runtime_ref: session_authority.runtime_ref,
        executor_ref,
        workload_profile_id: declared_workload_profile(
            &verified.resolved.kind,
            &finalized.resolution().composed.composed,
        )?,
    };
    let canonical_capsule = capsule.to_canonical_bytes()?;
    let expected_hash = lillux::sha256_hex(&canonical_capsule);
    let guard = publication.authority().acquire_shared_guard()?;
    publication.authority().ensure_guard(&guard)?;
    let _permit = state
        .write_barrier
        .acquire_with_timeout(ryeos_app::write_barrier::ONLINE_WRITE_PERMIT_TIMEOUT)
        .map_err(|error| anyhow!("cannot acquire session-capsule write permit: {error}"))?;
    let cas = publication.authority().cas_store()?;
    let stored = publication.staged_roots_mut().store_object_bytes_admitted(
        &guard,
        &cas,
        &canonical_capsule,
        ryeos_state::objects::MAX_PERSISTENT_SESSION_CAPSULE_BYTES,
    )?;
    if stored != expected_hash {
        bail!(
            "persistent-session capsule hash mismatch: expected {expected_hash}, stored {stored}"
        );
    }
    Ok((stored, vec![publication]))
}

fn verify_session_capsule(
    state: &AppState,
    engine: &ryeos_engine::engine::Engine,
    dependency: &PreparedExecutionDependency,
    capsule_hash: &str,
    executable_search: &[ExecutableSearchPathEntry],
    environment: &BTreeMap<String, ryeos_state::objects::SessionProcessEnvironmentValue>,
    evidence_attachments: &[PreparedEvidenceAttachment],
    content_target_contract: Option<&ryeos_engine::kind_registry::KindExternalContentDecl>,
    outer_filesystem_authority_ceiling: ryeos_engine::isolation::IsolationFilesystemAuthorityCeiling,
    outer_network_authority_ceiling: ryeos_engine::isolation::IsolationNetworkAuthorityCeiling,
    outer_resource_authority_ceiling: ryeos_engine::contracts::ExecutionResourceAuthorityCeiling,
) -> Result<AdmittedPersistentSessionCapsule> {
    let capsule =
        load_capsule(state, capsule_hash).context(SessionCapsuleVerificationStage::Load)?;
    if capsule.external_candidate.is_some() {
        ryeos_app::external_placement::verify_retained_external_candidate_capsule(state, &capsule)
            .context(SessionCapsuleVerificationStage::Load)?;
    } else {
        let retained = retained_session_protocol(engine, &capsule)
            .context(SessionCapsuleVerificationStage::RetainedProtocol)?;
        validate_retained_session_process_control(state, &capsule, &retained)
            .context(SessionCapsuleVerificationStage::ProcessControl)?;
    }
    validate_capsule_nested_authority(
        &capsule,
        outer_filesystem_authority_ceiling,
        outer_network_authority_ceiling,
        outer_resource_authority_ceiling,
    )
    .context(SessionCapsuleVerificationStage::NestedAuthority)?;
    let exact =
        retained_exact_program(&capsule).context(SessionCapsuleVerificationStage::ExactProgram)?;
    let retained_dependency =
        ryeos_engine::resolution::RetainedResolutionOutput::capture(&dependency.resolution);
    if exact.resolution_output.root_ref() != dependency.canonical_ref
        || canonical_hash(&serde_json::to_value(&exact.resolution_output)?)?
            != canonical_hash(&serde_json::to_value(&retained_dependency)?)?
    {
        return Err(anyhow!("capsule contradicts its captured dependency"))
            .context(SessionCapsuleVerificationStage::CapturedDependency);
    }
    if capsule.executable_search != executable_search {
        return Err(anyhow!(
            "capsule contradicts its executable-search dependency"
        ))
        .context(SessionCapsuleVerificationStage::ExecutableSearch);
    }
    if &capsule.process_environment != environment {
        return Err(anyhow!(
            "capsule contradicts its process-environment contribution"
        ))
        .context(SessionCapsuleVerificationStage::ProcessEnvironment);
    }
    if exact.evidence_attachments != evidence_attachments {
        return Err(anyhow!("capsule contradicts its evidence attachments"))
            .context(SessionCapsuleVerificationStage::EvidenceAttachments);
    }
    validate_exact_evidence_attachments(&exact)
        .context(SessionCapsuleVerificationStage::EvidenceValidation)?;
    let observed_digest = exact
        .resolution_output
        .effective_definition_digest()
        .context(SessionCapsuleVerificationStage::EffectiveDefinition)?;
    if observed_digest.as_str() != exact.effective_definition_digest {
        return Err(anyhow!("exact effective-definition digest changed"))
            .context(SessionCapsuleVerificationStage::EffectiveDefinitionDigest);
    }
    validate_capsule_current_trust(engine, &capsule)
        .context(SessionCapsuleVerificationStage::CurrentTrust)?;
    let (protocol_ref, protocol_digest) = capsule_protocol_identity(&capsule)
        .context(SessionCapsuleVerificationStage::ProtocolIdentity)?;
    let resolution = exact.resolution_output.restore();
    ryeos_app::source_closure_admission::recover_source_closure(state, &state.engine, &resolution)
        .context(SessionCapsuleVerificationStage::SourceClosure)?;
    ryeos_app::external_content_admission::recover_external_realizations(state, &resolution)
        .context(SessionCapsuleVerificationStage::ExternalRealizations)?;
    if let Some(contract) = content_target_contract {
        validate_captured_target_content(state, &resolution, contract, evidence_attachments)
            .context(SessionCapsuleVerificationStage::TargetContent)?;
    }
    super::execution_realization::verify_persistent_session(
        state,
        &capsule,
        &resolution,
        &exact.effective_definition_digest,
        protocol_ref,
        protocol_digest,
    )
    .context(SessionCapsuleVerificationStage::PersistentSessionRealization)?;
    Ok(capsule)
}

fn validate_capsule_nested_authority(
    capsule: &AdmittedPersistentSessionCapsule,
    outer_filesystem: ryeos_engine::isolation::IsolationFilesystemAuthorityCeiling,
    outer_network: ryeos_engine::isolation::IsolationNetworkAuthorityCeiling,
    outer_resources: ryeos_engine::contracts::ExecutionResourceAuthorityCeiling,
) -> Result<()> {
    let ryeos_state::objects::AdmittedExecutionClosure::DirectItemExecutor {
        execution_plan, ..
    } = &capsule.execution_closure
    else {
        bail!("persistent-session capsule has a non-direct execution closure");
    };
    let plan: ryeos_engine::contracts::ExecutionPlan =
        serde_json::from_value(execution_plan.clone())
            .context("decode persistent-session execution plan")?;
    validate_nested_authority_values(
        plan.filesystem_authority_ceiling,
        plan.network_authority_ceiling,
        plan.resource_authority_ceiling,
        plan.target_requirement.as_ref(),
        outer_filesystem,
        outer_network,
        outer_resources,
    )
}

fn validate_nested_authority_values(
    inner_filesystem: ryeos_engine::isolation::IsolationFilesystemAuthorityCeiling,
    inner_network: ryeos_engine::isolation::IsolationNetworkAuthorityCeiling,
    inner_resources: ryeos_engine::contracts::ExecutionResourceAuthorityCeiling,
    target: Option<&ryeos_engine::contracts::ExecutionTargetRequirement>,
    outer_filesystem: ryeos_engine::isolation::IsolationFilesystemAuthorityCeiling,
    outer_network: ryeos_engine::isolation::IsolationNetworkAuthorityCeiling,
    outer_resources: ryeos_engine::contracts::ExecutionResourceAuthorityCeiling,
) -> Result<()> {
    if inner_filesystem.intersect(outer_filesystem) != inner_filesystem {
        bail!("persistent-session filesystem authority exceeds its outer launch ceiling");
    }
    if inner_network.intersect(outer_network) != inner_network {
        bail!("persistent-session network authority exceeds its outer launch ceiling");
    }
    validate_nested_resource_authority(inner_resources, target, outer_resources)
}

fn validate_nested_resource_authority(
    inner: ryeos_engine::contracts::ExecutionResourceAuthorityCeiling,
    target: Option<&ryeos_engine::contracts::ExecutionTargetRequirement>,
    outer: ryeos_engine::contracts::ExecutionResourceAuthorityCeiling,
) -> Result<()> {
    if inner.intersect(outer) != inner {
        bail!("persistent-session resource authority exceeds its outer launch ceiling");
    }
    inner.admits(target)?;
    Ok(())
}

pub fn inspect_capsule(
    state: &AppState,
    capsule_hash: &str,
) -> Result<AdmittedPersistentSessionIdentity> {
    let capsule = load_capsule(state, capsule_hash)?;
    validate_capsule_current_trust(&state.engine, &capsule)?;
    let exact = retained_exact_program(&capsule)?;
    validate_exact_evidence_attachments(&exact)?;
    let current_digest = exact.resolution_output.effective_definition_digest()?;
    if current_digest.as_str() != exact.effective_definition_digest {
        bail!("persistent-session exact program digest does not reproduce");
    }
    let resolution = exact.resolution_output.restore();
    ryeos_app::source_closure_admission::recover_source_closure(state, &state.engine, &resolution)?;
    super::execution_realization::verify_persistent_session(
        state,
        &capsule,
        &resolution,
        &exact.effective_definition_digest,
        capsule_protocol_identity(&capsule)?.0,
        capsule_protocol_identity(&capsule)?.1,
    )?;
    Ok(AdmittedPersistentSessionIdentity {
        canonical_ref: exact.resolution_output.root_ref().to_owned(),
        effective_definition_digest: exact.effective_definition_digest,
        capsule_hash: capsule_hash.to_owned(),
        execution_realization_hash: capsule.execution_realization_hash,
    })
}

pub fn execute_capsule<C, D>(
    state: &AppState,
    capsule_hash: &str,
    accounting_scope: Option<&ryeos_state::objects::AdmittedAccountingScope>,
    original_budget: Option<&ryeos_app::handler_context::OriginalExecutionBudget>,
    request_identity: &ryeos_app::persistent_session::PersistentSessionRequestIdentity,
    request_body: Value,
    cancelled: C,
    on_delta: D,
) -> Result<Value>
where
    C: Fn() -> bool,
    D: FnMut(Value) -> Result<()>,
{
    let capsule = load_capsule(state, capsule_hash)?;
    require_candidate_connector_ready(capsule.external_candidate.as_ref())?;
    validate_capsule_current_trust(&state.engine, &capsule)?;
    let session_protocol = retained_session_protocol(&state.engine, &capsule)?;
    validate_retained_session_process_control(state, &capsule, &session_protocol)?;
    if session_protocol.process_mode != PersistentSessionProcessMode::PooledRequests {
        let protocol_ref = capsule_protocol_identity(&capsule)?.0;
        bail!(
            "exclusive persistent-session protocol `{protocol_ref}` cannot enter the request pool"
        );
    }
    let exact = retained_exact_program(&capsule)?;
    validate_exact_evidence_attachments(&exact)?;
    let current_digest = exact.resolution_output.effective_definition_digest()?;
    if current_digest.as_str() != exact.effective_definition_digest {
        bail!("persistent-session exact program digest does not reproduce");
    }
    let resolution = exact.resolution_output.restore();
    super::execution_realization::verify_persistent_session(
        state,
        &capsule,
        &resolution,
        &exact.effective_definition_digest,
        capsule_protocol_identity(&capsule)?.0,
        capsule_protocol_identity(&capsule)?.1,
    )?;
    let pool_key = canonical_hash(&json!({
        "capsule_hash": capsule_hash,
        "execution_realization_hash": capsule.execution_realization_hash,
        "authority": capsule.authority().digest()?,
        "accounting_scope": accounting_scope,
    }))?;
    let lifecycle = capsule.lifecycle.clone();
    let wire = capsule.wire.clone();
    state.persistent_sessions.execute_attributed_owned_start(
        &pool_key,
        &lifecycle,
        &wire,
        Some(request_identity),
        request_body,
        |original_start| {
            start_capsule_process(
                original_start,
                state,
                capsule_hash,
                &capsule,
                &exact,
                accounting_scope,
                original_budget,
                &pool_key,
                &cancelled,
            )
        },
        &cancelled,
        on_delta,
    )
}

/// Re-admit a retained session capsule's protocol against this node as it is
/// now. Recovery pins the protocol the capsule was admitted under: the guarantees
/// that protocol's holding requires are re-checked against the node's current
/// report, and no selection among candidates is run again, so a node that lost
/// a guarantee refuses even when it would now select a different protocol for
/// a fresh launch.
fn validate_retained_session_process_control(
    state: &AppState,
    capsule: &AdmittedPersistentSessionCapsule,
    session: &ryeos_engine::protocols::descriptor::PersistentSessionProtocol,
) -> Result<()> {
    let descriptor = ryeos_app::persistent_session_admission::retained_session_descriptor(
        &state.engine,
        capsule,
    )?;
    // The retained executor must still provide the depth this protocol
    // requires; judged from the closure alone, after the signer refusals above.
    ryeos_app::persistent_session_admission::admit_retained_recording_depth(
        capsule_protocol_identity(capsule)?.0,
        &descriptor,
        &capsule.execution_closure,
    )
    .map_err(|refusal| {
        anyhow::Error::new(
            crate::dispatch_error::DispatchError::RecordingDepthUnavailable {
                reason: refusal.reason,
            },
        )
    })?;
    if let Some(holding) = descriptor.holding.as_ref() {
        let reported = state.isolation.reported_guarantees();
        ryeos_engine::protocols::require_holding_met(
            capsule_protocol_identity(capsule)?.0,
            holding,
            ryeos_state::node_guarantees::NodeGuarantees::new(
                &reported,
                state.isolation.capability_floor(),
            ),
        )?;
    }
    validate_session_process_control(state, session)
}

/// This is node admission of a retained protocol, not portable document
/// parsing. Refuse an unsupported dedicated lifecycle before creating its
/// worker reservation or spending an upstream model contact.
fn validate_session_process_control(
    state: &AppState,
    session: &ryeos_engine::protocols::descriptor::PersistentSessionProtocol,
) -> Result<()> {
    ryeos_engine::protocols::descriptor::validate_session_resource_cleanup_contract(session)
        .map_err(|error| anyhow!(error))?;
    if session.resource_cleanup_contract.is_some() {
        let node = state
            .node_policy
            .require::<ryeos_node_runtime::node_policy::sections::execution::NodeExecutionAdmissionPolicy>(
        )?;
        // The caller uses a verified protocol (or the reverified retained
        // capsule), and the node snapshot is independently node-signed. An
        // agreement value is private and cannot come from worker JSON.
        let authority =
            admit_session_resource_cleanup_contract(node.resource_authority.as_ref(), session)?
                .context("trusted resource cleanup agreement is missing")?;
        authority.require_executable_prerequisites()?;
    }
    match (session.process_mode, session.cleanup_authority) {
        (
            PersistentSessionProcessMode::PooledRequests,
            PersistentSessionCleanupAuthority::NotRequired,
        ) => {}
        (
            PersistentSessionProcessMode::PooledRequests,
            PersistentSessionCleanupAuthority::TrustedProcessGroup,
        ) => {
            // Parsing this explicit contract must not make an existing pooled
            // worker acquire resource cleanup authority. Until the retained
            // node/product owner and driver-retirement joins exist, refuse
            // before spawning or contacting the inference process.
            bail!(
                "trusted pooled session requires admitted resource settlement and driver-retirement authority"
            );
        }
        (
            PersistentSessionProcessMode::ExclusiveSession,
            PersistentSessionCleanupAuthority::LocalProcessScope,
        ) => {
            let readiness = &state
                .isolation
                .inspection()
                .process_scope_readiness
                .exclusive_session;
            if !readiness.ready {
                bail!(
                    "exclusive session requires qualified node process-scope support ({})",
                    readiness.reason.as_str()
                );
            }
            // Readiness is an inspection aid, not launch authority. Recheck the
            // retained generation and exact qualified capability set at admission.
            state
                .isolation
                .process_scope_control_timeout()
                .context("exclusive session requires qualified node process-scope support")?;
        }
        (
            PersistentSessionProcessMode::ExclusiveSession,
            PersistentSessionCleanupAuthority::DescendantContainment,
        ) => {
            // The node reports whether it can contain descendants, but this
            // generic dedicated-session owner journals only a cgroup scope
            // allocation. A containment-declaring session is launched by its
            // own owner (the enforced qualification Worker), which retains the
            // execution's PID-namespace init instead.
            bail!(
                "descendant-containment sessions are launched by their dedicated owner, not the generic dedicated-session path"
            );
        }
        (
            PersistentSessionProcessMode::ExclusiveSession,
            PersistentSessionCleanupAuthority::ExternalPlacementIncarnation,
        ) => {
            bail!("exclusive session requires protected external placement-incarnation authority");
        }
        (
            PersistentSessionProcessMode::ExclusiveSession,
            PersistentSessionCleanupAuthority::TrustedProcessGroup,
        ) => {
            let readiness = &state
                .isolation
                .inspection()
                .process_scope_readiness
                .trusted_exclusive_session;
            if !readiness.ready {
                bail!(
                    "trusted process-group session is disabled by node policy ({})",
                    readiness.reason.as_str()
                );
            }
        }
        (PersistentSessionProcessMode::PooledRequests, _) => {
            bail!("pooled persistent session cannot select dedicated cleanup authority");
        }
        (
            PersistentSessionProcessMode::ExclusiveSession,
            PersistentSessionCleanupAuthority::NotRequired,
        ) => {
            bail!("exclusive persistent session requires dedicated cleanup authority");
        }
    }
    Ok(())
}

/// Only agreement of independently verified node/product contracts. This is
/// neither a spawn permit nor authenticated process/driver retirement evidence.
/// Keep construction private, with no deserialization or public enum bridge.
struct AdmittedTrustedResourceCleanupContract {
    cleanup_contract_digest: String,
}

impl AdmittedTrustedResourceCleanupContract {
    fn require_executable_prerequisites(&self) -> Result<()> {
        bail!(
            "trusted resource cleanup contract {} requires driver retirement, financial prebinding and uncertain runtime custody before executable admission",
            self.cleanup_contract_digest
        );
    }
}

fn admit_session_resource_cleanup_contract(
    node: Option<
        &ryeos_node_runtime::node_policy::sections::execution::NodeExecutionResourcePolicy,
    >,
    session: &ryeos_engine::protocols::descriptor::PersistentSessionProtocol,
) -> Result<Option<AdmittedTrustedResourceCleanupContract>> {
    ryeos_engine::protocols::descriptor::validate_session_resource_cleanup_contract(session)
        .map_err(|error| anyhow!(error))?;
    let Some(product) = session.resource_cleanup_contract.as_ref() else {
        // Resource-free CPU and Q contracts do not request this authority.
        return Ok(None);
    };
    let node = node.context("node execution resource authority is disabled")?;
    node.validate()?;
    let ceiling = node
        .trusted_cleanup_contract_digest
        .as_ref()
        .context("node trusted resource cleanup authority is disabled")?;
    ensure!(
        ceiling == product,
        "node/product resource cleanup contracts differ"
    );
    Ok(Some(AdmittedTrustedResourceCleanupContract {
        cleanup_contract_digest: product.clone(),
    }))
}

fn supports_private_descriptor_realizations(
    session: &ryeos_engine::protocols::descriptor::PersistentSessionProtocol,
) -> bool {
    matches!(
        session.process_mode,
        PersistentSessionProcessMode::ExclusiveSession
            | PersistentSessionProcessMode::PooledRequests
    ) && session.cleanup_authority == PersistentSessionCleanupAuthority::TrustedProcessGroup
}

/// A qualification verifier (a tool whose signed protocol carries a
/// qualification callback) running under the trusted holding receives its
/// immutable runtime inputs through a node-owned private view rather than the
/// project copy. The selected protocol's holding decides it (node-policy
/// filesystem authority settled as an absent trusted process group); a
/// protocol that declares none keeps the node-posture rule. Either way it holds
/// only while isolation is not enforced and the node accepts trusted
/// process-group sessions; enforced isolation delivers inputs through its own
/// mounts.
pub(crate) fn tool_supports_private_descriptor_realizations(
    descriptor: &ryeos_engine::protocols::descriptor::ProtocolDescriptor,
    isolation: &ryeos_engine::isolation::IsolationRuntime,
) -> bool {
    use ryeos_state::external_content::products::qualification::VerifierProcessSettlementAuthority::TrustedProcessGroupAbsent;
    let trusted_holding = match descriptor.holding.as_ref() {
        Some(holding) => {
            holding.filesystem_authority
                == ryeos_engine::isolation::IsolationFilesystemAuthorityCeiling::NodePolicy
                && holding.root_settlement == TrustedProcessGroupAbsent
        }
        None => true,
    };
    trusted_holding
        && !isolation.is_enforced()
        && descriptor.qualification_callback.is_some()
        && isolation
            .inspection()
            .process_scope_readiness
            .trusted_exclusive_session
            .ready
}

fn protocol_supports_private_descriptor_realizations(
    descriptor: &ryeos_engine::protocols::descriptor::ProtocolDescriptor,
) -> Result<bool> {
    let session =
        validate_persistent_session_protocol(descriptor).map_err(|error| anyhow!(error))?;
    Ok(supports_private_descriptor_realizations(session))
}

fn retained_session_protocol(
    engine: &ryeos_engine::engine::Engine,
    capsule: &AdmittedPersistentSessionCapsule,
) -> Result<ryeos_engine::protocols::descriptor::PersistentSessionProtocol> {
    ryeos_app::persistent_session_admission::retained_session_protocol(engine, capsule)
}

fn start_capsule_process(
    original_start: &ryeos_app::persistent_session::PersistentSessionPooledStart,
    state: &AppState,
    capsule_hash: &str,
    capsule: &AdmittedPersistentSessionCapsule,
    exact: &PersistentSessionExactProgram,
    accounting_scope: Option<&ryeos_state::objects::AdmittedAccountingScope>,
    original_budget: Option<&ryeos_app::handler_context::OriginalExecutionBudget>,
    funding_owner: &str,
    cancelled: &dyn Fn() -> bool,
) -> Result<StartedPersistentSession> {
    let session_protocol = retained_session_protocol(&state.engine, capsule)?;
    if session_protocol.cleanup_authority == PersistentSessionCleanupAuthority::TrustedProcessGroup
    {
        original_start.retain_original_callback_budget(
            original_budget
                .context("trusted pooled start lacks actual original callback budget")?,
            accounting_scope.context("trusted pooled start lacks actual allocation scope")?,
        )?;
    }
    let original_deadline = if session_protocol.cleanup_authority
        == PersistentSessionCleanupAuthority::TrustedProcessGroup
    {
        Some(
            original_budget
                .context("trusted pooled attachment lacks original callback budget")?
                .contact_expiry(),
        )
    } else {
        None
    };
    validate_retained_session_process_control(state, capsule, &session_protocol)?;
    if session_protocol.process_mode != PersistentSessionProcessMode::PooledRequests {
        bail!("exclusive persistent-session protocol cannot use the pooled launcher");
    }
    let workspace_name = format!(
        "persistent-session-{}-{:08x}",
        &capsule_hash[..16],
        rand::random::<u32>()
    );
    let (workspace, workspace_lifeline) = ryeos_app::temp_dir_guard::create_projectless_workspace(
        &state.config.runtime_root().cache(),
        &workspace_name,
    )?;
    // The ORIGINAL group owns this same guard before any held contact. A
    // callback error must not let its local temporary holder remove scratch.
    original_start.retain_before_contact(vec![Box::new(Arc::clone(&workspace_lifeline))])?;
    let held = spawn_capsule_process_held(
        state,
        capsule_hash,
        capsule,
        exact,
        &workspace,
        None,
        None,
        &session_protocol,
        None,
        &BTreeMap::new(),
        &ryeos_engine::contracts::DeliveredSecretEnv::empty(),
        Vec::new(),
        accounting_scope,
        funding_owner,
        "pooled_session",
        &workspace_name,
        None,
        None,
        None,
        &|stage| original_start.note_stage(stage),
        Some((original_start, Arc::clone(&workspace_lifeline), cancelled)),
    )?;
    let pooled_owner_coordinate = workspace_name;
    let cleanup_observer = resource_cleanup_observer(
        state,
        &held.process.process_identity,
        PersistentResourceOwner::Pooled(pooled_owner_coordinate.clone()),
    );
    original_start
        .retain_cleanup_obligations(cleanup_observer.clone(), held.retirement_observer.clone())?;
    let attachment = match original_deadline {
        Some(deadline) => state.state_store.attach_pooled_resource_owner_until(
            &pooled_owner_coordinate,
            &held.process.process_identity,
            deadline,
        ),
        None => state
            .state_store
            .attach_pooled_resource_owner(&pooled_owner_coordinate, &held.process.process_identity),
    };
    if let Err(error) = attachment {
        let process_identity = held.process.process_identity.clone();
        let cleanup = settle_launch_retirement(
            held.process.abort_and_reap(),
            held.retirement_observer.as_ref(),
        );
        return Err(match cleanup {
            Ok(()) => {
                let evidence = ryeos_app::runtime_db::ProcessResourceCleanupEvidence::capture(
                    &process_identity,
                );
                match evidence.and_then(|evidence| {
                    ryeos_app::execution_resources::settle_process_resource_operations_after_cleanup(
                        state,
                        &process_identity,
                        &evidence,
                    )
                }) {
                    Ok(()) => error,
                    Err(financial) => error.context(format!(
                        "pooled owner attachment financial cleanup remained incomplete: {financial:#}"
                    )),
                }
            }
            Err(cleanup) => error
                .context(format!(
                    "pooled owner attachment cleanup remained incomplete: {cleanup:#}"
                ))
                .context(ryeos_app::persistent_session::PersistentSessionCleanupUnproved),
        });
    }
    let issue = match original_deadline {
        Some(deadline) => ryeos_app::execution_resources::issue_process_resource_operations_until(
            state,
            &held.process.process_identity.resource_operations,
            deadline,
        ),
        None => ryeos_app::execution_resources::issue_process_resource_operations(
            state,
            &held.process.process_identity.resource_operations,
        ),
    };
    if let Err(error) = issue {
        let process_identity = held.process.process_identity.clone();
        let cleanup = settle_launch_retirement(
            held.process.abort_and_reap(),
            held.retirement_observer.as_ref(),
        );
        let settlement = cleanup.as_ref().ok().map(|()| {
            let proposed =
                ryeos_app::runtime_db::ProcessResourceCleanupEvidence::capture(&process_identity)?;
            let evidence = state.state_store.prove_pooled_resource_owner_cleanup(
                &pooled_owner_coordinate,
                &process_identity,
                &proposed,
            )?;
            ryeos_app::execution_resources::settle_process_resource_operations_after_cleanup(
                state,
                &process_identity,
                &evidence,
            )?;
            state
                .state_store
                .clear_pooled_resource_owner(&pooled_owner_coordinate, &process_identity)
        });
        return Err(match (cleanup, settlement) {
            (Ok(()), Some(Ok(()))) => error,
            (cleanup, settlement) => error.context(format!(
                "pooled resource issue cleanup remained incomplete: process={cleanup:?}, settlement={settlement:?}"
            )).context(ryeos_app::persistent_session::PersistentSessionCleanupUnproved),
        });
    }

    let resource_attribution_sink =
        resource_attribution_sink(state, &held.process.process_identity);
    let resource_eligibility = resource_eligibility(state, &held.process.process_identity);
    let resource_occupancy_limit = held
        .process
        .process_identity
        .resource_occupancy_limit
        .clone();
    let released_process_identity = held.process.process_identity.clone();
    let release_authorization = if released_process_identity.resource_selections.is_empty() {
        Ok(())
    } else {
        let financial = match original_deadline {
            Some(deadline) => {
                ryeos_app::execution_resources::authorize_process_resource_release_until(
                    state,
                    &released_process_identity.resource_operations,
                    deadline,
                )
            }
            None => ryeos_app::execution_resources::authorize_process_resource_release(
                state,
                &released_process_identity.resource_operations,
            ),
        };
        financial.and_then(|()| match original_deadline {
            Some(deadline) => state
                .state_store
                .authorize_pooled_resource_owner_release_until(
                    &pooled_owner_coordinate,
                    &released_process_identity,
                    deadline,
                ),
            None => state.state_store.authorize_pooled_resource_owner_release(
                &pooled_owner_coordinate,
                &released_process_identity,
            ),
        })
    };
    let running = match release_authorization.and_then(|()| held.process.release_after_attachment())
    {
        Ok(running) => running,
        Err(error) => {
            let mut error = error;
            if ryeos_app::process::assert_reaped_process_group_absent(&released_process_identity) .is_ok() && let Err(settlement) = ryeos_app::runtime_db::ProcessResourceCleanupEvidence::capture( &released_process_identity, ) .and_then(|proposed| {
                        let evidence = state.state_store.prove_pooled_resource_owner_cleanup(
                            &pooled_owner_coordinate,
                            &released_process_identity,
                            &proposed,
                        )?;
                        ryeos_app::execution_resources::settle_process_resource_operations_after_cleanup(
                            state,
                            &released_process_identity,
                            &evidence,
                        )
                    })
                    .and_then(|()| {
                        state
                            .state_store
                            .clear_pooled_resource_owner(
                                &pooled_owner_coordinate,
                                &released_process_identity,
                            )
                    })
                {
                    error = error.context(format!(
                        "settle pooled resource owner after release failure: {settlement:#}"
                    ));
            }
            if let Err(cleanup) = settle_launch_retirement(
                ryeos_app::process::assert_reaped_process_group_absent(&released_process_identity),
                held.retirement_observer.as_ref(),
            ) {
                error = error
                    .context(format!("release-failure retirement unproved: {cleanup:#}"))
                    .context(ryeos_app::persistent_session::PersistentSessionCleanupUnproved);
            }
            return Err(error);
        }
    };
    if session_protocol.cleanup_authority == PersistentSessionCleanupAuthority::TrustedProcessGroup
    {
        // SAME actual callback state/original start; selected custody returns
        // uncertainty before Started/Ready, even when native facts correspond.
        original_start.retain_and_check_original_native(
            state,
            running,
            held.lifelines,
            cleanup_observer,
            held.retirement_observer,
        )?;
        bail!("original native diagnostic cannot admit pooled readiness");
    }
    Ok(StartedPersistentSession {
        running,
        socket: held.socket,
        lifelines: held.lifelines,
        relay_health: held.relay_health,
        relay_owner: held.relay_owner,
        // The connector settlement retires the relay and the empty mount
        // reservations; it is the session's in-memory and OS settlement.
        retirement_observer: None,
        retirement_os_only: held.retirement_observer,
        expected_boot_identity: None,
        observation_sink: None,
        cleanup_observer,
        resource_occupancy_limit,
        resource_cleanup_allowance_ms: released_process_identity.resource_cleanup_allowance_ms,
        resource_attribution_sink,
        resource_eligibility,
    })
}

/// Create a daemon-owned execution view under ryeos's code-enforced
/// `.ryeos/cache` snapshot exclusion. Disabled-isolation launches can materialize
/// immutable runtime inputs here without adding them to the project candidate.
pub(crate) fn create_node_owned_runtime_view(workspace: &Path) -> Result<lillux::PinnedDirectory> {
    let mut current = lillux::PinnedDirectory::open(workspace)?
        .ok_or_else(|| anyhow!("persistent-session workspace is missing"))?;
    for component in [".ryeos", "cache", "ryeos-runtime"] {
        current = current
            .open_or_create_child(std::ffi::OsStr::new(component), 0o700)
            .with_context(|| format!("open node-owned runtime-view component `{component}`"))?;
    }
    current.tighten_owner_private_directory()?;
    Ok(current)
}

fn prepare_session_process_environment(
    capsule: &AdmittedPersistentSessionCapsule,
    workspace: &Path,
    workspace_view: Option<&lillux::InheritedDescriptorAuthority>,
    workspace_authority: ryeos_engine::protocols::descriptor::PersistentSessionWorkspaceAuthority,
    enforced: bool,
) -> Result<(
    ryeos_state::objects::PreparedSessionProcessEnvironment,
    Vec<ryeos_engine::isolation::IsolationWritableRuntimeViewMountAuthority>,
)> {
    prepare_retained_session_process_environment(
        &capsule.process_environment,
        workspace,
        workspace_view,
        workspace_authority,
        enforced,
    )
}

/// Materialize an already-admitted process environment against the original
/// workspace view. Q has no ordinary persistent-session capsule, but its
/// accepted root carries the same signed environment values. The caller must
/// first prove the view's durable ownership and keep its original lifeline.
pub(crate) fn prepare_retained_session_process_environment(
    process_environment: &BTreeMap<String, ryeos_state::objects::SessionProcessEnvironmentValue>,
    workspace: &Path,
    workspace_view: Option<&lillux::InheritedDescriptorAuthority>,
    workspace_authority: ryeos_engine::protocols::descriptor::PersistentSessionWorkspaceAuthority,
    enforced: bool,
) -> Result<(
    ryeos_state::objects::PreparedSessionProcessEnvironment,
    Vec<ryeos_engine::isolation::IsolationWritableRuntimeViewMountAuthority>,
)> {
    use ryeos_state::objects::{
        PreparedSessionProcessEnvironment, SessionProcessEnvironmentValue,
        SessionRuntimeViewDelivery, runtime_view_mount_destination,
    };
    ryeos_state::objects::validate_session_process_environment(process_environment)?;
    let mut prepared = PreparedSessionProcessEnvironment {
        bindings: process_environment.clone(),
        runtime_view_delivery: SessionRuntimeViewDelivery::DescriptorWorkspace,
    };
    if !enforced {
        prepared.validate()?;
        return Ok((prepared, Vec::new()));
    }
    let runtime_views = process_environment
        .iter()
        .filter_map(|(name, value)| match value {
            SessionProcessEnvironmentValue::RuntimeViewDirectory { relative_path } => {
                Some((name, relative_path))
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    let destinations = runtime_views
        .iter()
        .map(|(name, _)| Ok(((*name).clone(), runtime_view_mount_destination(name)?)))
        .collect::<Result<BTreeMap<_, _>>>()?;
    prepared.runtime_view_delivery = SessionRuntimeViewDelivery::MountedNamespace { destinations };
    prepared.validate()?;
    let mut mounts = Vec::with_capacity(runtime_views.len());
    if !runtime_views.is_empty() {
        // Borrow the exact workspace incarnation, never its diagnostic host
        // pathname. Only the existing projectless scratch owner has no view.
        let _lease = lillux::try_retain_fork_sensitive_descriptors()?;
        let (workspace_is_retained_view, workspace) = match (workspace_view, workspace_authority) {
            (
                Some(view),
                ryeos_engine::protocols::descriptor::PersistentSessionWorkspaceAuthority::RuntimeWorkspace,
            ) => (true, view.clone()),
            (
                None,
                ryeos_engine::protocols::descriptor::PersistentSessionWorkspaceAuthority::EphemeralScratch,
            ) => {
                let scratch = lillux::PinnedDirectory::open(workspace)?
                    .ok_or_else(|| anyhow!("persistent-session scratch workspace is missing"))?
                    .into_inherited_descriptor_path()?;
                (false, scratch)
            }
            _ => bail!("runtime-view preparation contradicts its admitted workspace authority"),
        };
        for (name, relative_path) in runtime_views {
            let mut relative = PathBuf::from(".ryeos/cache/ryeos-runtime");
            if relative_path != "." {
                relative.push(relative_path);
            }
            let source = workspace.open_or_create_private_directory_descendant(&relative)?;
            mounts.push(if workspace_is_retained_view {
                let workspace_relative_path = relative
                    .to_str()
                    .ok_or_else(|| anyhow!("runtime-view workspace path is not UTF-8"))?
                    .to_owned();
                ryeos_engine::isolation::IsolationWritableRuntimeViewMountAuthority::new_workspace_descendant(
                    name.clone(),
                    workspace_relative_path,
                    source,
                )?
            } else {
                ryeos_engine::isolation::IsolationWritableRuntimeViewMountAuthority::new(
                    name.clone(),
                    source,
                )?
            });
        }
    }
    Ok((prepared, mounts))
}

fn prepare_external_guest_inputs(
    state: &AppState,
    placement: &str,
    capsule: &AdmittedPersistentSessionCapsule,
    exact: &PersistentSessionExactProgram,
    workspace_view: &lillux::InheritedDescriptorAuthority,
    base_snapshot_hash: &str,
) -> Result<ryeos_external_execution::guest_inputs::ExternalGuestInputAuthority> {
    use ryeos_external_execution_contract::{
        ExternalGuestInputProjection, GuestBaseSnapshotInput, GuestMountAccess,
        GuestMountContentAuthority, GuestMountInput, GuestMountKind, GuestMountRole,
        GuestProductManifestKind, GuestWorkspaceOutputAuthorityInput,
    };
    use ryeos_state::objects::{SessionProcessEnvironmentValue, runtime_view_mount_destination};

    let program = capsule
        .external_candidate
        .as_ref()
        .context("external guest input preparation has no admitted program")?;
    let state_authority = state.state_store.pinned_state_authority()?;
    let state_guard = state_authority.acquire_shared_guard()?;
    let base_transfer = ryeos_project_capture::prepare_project_snapshot_transfer(
        &state_authority,
        &state_guard,
        base_snapshot_hash,
    )?;
    drop(state_guard);
    let base_descriptor = base_transfer.descriptor();
    let (producer_chain_root_id, admitted_launch_capsule_hash, retained_launch_capsule) = state
        .state_store
        .admitted_launch_capsule_with_coordinates(placement)?
        .context("external guest workspace authority lost its admitted capsule")?;
    ensure!(
        retained_launch_capsule
            .project_authority
            .operational_snapshot_projection()
            == Some(base_snapshot_hash),
        "external guest workspace authority changed its base snapshot"
    );
    let (workspace_outputs, workspace_output_descriptor) = retained_launch_capsule
        .project_authority
        .workspace_outputs()
        .map(|outputs| {
            validate_external_workspace_output_transfer(outputs)?;
            let bytes = lillux::canonical_json(&serde_json::to_value(outputs)?)?;
            ensure!(
                bytes.len() <= ryeos_state::objects::MAX_WORKSPACE_OUTPUT_PARTITION_BYTES,
                "external guest workspace-output authority exceeds its bound"
            );
            let authority_hash = lillux::sha256_hex(bytes.as_bytes());
            let descriptor =
                lillux::sealed_memfd(c"ryeos-workspace-output-authority", bytes.as_bytes())
                    .map_err(anyhow::Error::msg)?;
            let input = GuestWorkspaceOutputAuthorityInput {
                descriptor: descriptor
                    .inherited_descriptor()
                    .map_err(anyhow::Error::msg)?,
                authority_hash,
                bytes: bytes.len() as u64,
                producer_chain_root_id: producer_chain_root_id.clone(),
                producer_thread_id: placement.to_owned(),
                admitted_launch_capsule_hash: admitted_launch_capsule_hash.clone(),
            };
            Ok::<_, anyhow::Error>((input, descriptor))
        })
        .transpose()?
        .map_or((None, None), |(input, descriptor)| {
            (Some(input), Some(descriptor))
        });
    program.verify_runtime_authority(
        capsule.retained_product_selections.as_ref(),
        capsule
            .retained_external_runtime_content_qualification
            .as_ref(),
    )?;
    let resolution = exact.resolution_output.restore();
    let runtime_id = &program.requirement.runtime_product_declaration_id;
    let super::external_guest_inputs::PreparedProductInputs {
        mut inputs,
        mut authorities,
        manifest_authorities,
        leases,
        destinations,
    } = super::external_guest_inputs::prepare_product_inputs(
        state,
        &resolution,
        Path::new("/workspace"),
        Some(super::external_guest_inputs::RuntimeDestinationOverride {
            realization_id: runtime_id,
            destination: Path::new(&program.requirement.runtime_recipe.runtime_mount_destination),
        }),
    )?;
    let realized = ryeos_state::objects::ExternalContentRealizationSet::from_value(
        resolution
            .composed
            .derived
            .get(ryeos_state::objects::EXTERNAL_REALIZATIONS_DERIVED_KEY)
            .context("external guest lost its exact realization projection")?,
    )?;
    ensure!(
        destinations
            == ryeos_state::external_execution::admission::ExternalCandidateGuestEnvironment::expected_destinations(
                &program.requirement,
                &realized,
            )?,
        "external guest materialized destinations differ from retained realization authority"
    );
    // Runtime selection is session authority, not generic product redemption.
    let runtime = inputs
        .iter()
        .find(|input| input.authority_id == *runtime_id)
        .context("external guest runtime product has no realized authority")?;
    let GuestMountContentAuthority::ProductManifest {
        manifest_kind,
        manifest_hash,
        ..
    } = &runtime.content_authority
    else {
        bail!("external guest runtime lost its product manifest authority");
    };
    ensure!(
        match manifest_kind {
            GuestProductManifestKind::Content =>
                program.runtime_manifest_kind
                    == ryeos_state::objects::EXTERNAL_CONTENT_MANIFEST_KIND,
            GuestProductManifestKind::LargeContent =>
                program.runtime_manifest_kind
                    == ryeos_state::objects::EXTERNAL_LARGE_CONTENT_MANIFEST_KIND,
        } && *manifest_hash == program.runtime_manifest_hash,
        "external guest runtime manifest changed its admitted product authority"
    );

    for (name, value) in &capsule.process_environment {
        if let SessionProcessEnvironmentValue::RuntimeViewDirectory { relative_path } = value {
            let mut relative = PathBuf::from(".ryeos/cache/ryeos-runtime");
            if relative_path != "." {
                relative.push(relative_path);
            }
            let source = workspace_view.open_or_create_private_directory_descendant(&relative)?;
            let destination = runtime_view_mount_destination(name)?;
            let destination = destination
                .to_str()
                .context("external guest scratch destination is not UTF-8")?
                .to_owned();
            let binding_hash = lillux::sha256_hex(
                lillux::canonical_json(&json!({
                    "domain": "ryeos.external-guest-private-scratch.v1",
                    "base_snapshot_hash": base_snapshot_hash,
                    "environment_name": name,
                    "workspace_relative_path": relative,
                }))?
                .as_bytes(),
            );
            inputs.push(GuestMountInput {
                role: GuestMountRole::PrivateScratch,
                authority_id: format!("scratch-{name}"),
                descriptor: source.inherited_descriptor().map_err(anyhow::Error::msg)?,
                destination: destination.clone(),
                kind: GuestMountKind::Directory,
                access: GuestMountAccess::PrivateWritable,
                normalized_mode: None,
                content_authority: GuestMountContentAuthority::PrivateScratch { binding_hash },
                bytes: 0,
            });
            authorities.push(source);
        }
    }
    let resolved_environment =
        ryeos_state::external_execution::admission::ExternalCandidateGuestEnvironment::derive(
            &program.requirement.runtime_recipe,
            &capsule.process_environment,
            &capsule.executable_search,
            &destinations,
        )?;
    let projection = ExternalGuestInputProjection {
        workspace_view: ryeos_external_execution_contract::GuestWorkspaceView::FullSnapshot,
        schema: ryeos_external_execution_contract::EXTERNAL_GUEST_INPUT_PROJECTION_SCHEMA,
        base_snapshot: GuestBaseSnapshotInput {
            descriptor: base_descriptor
                .inherited_descriptor()
                .map_err(anyhow::Error::msg)?,
            snapshot_hash: base_snapshot_hash.to_owned(),
            closure_digest: base_transfer.closure_digest().to_owned(),
            object_count: base_transfer.object_count(),
            blob_count: base_transfer.blob_count(),
            total_bytes: base_transfer.total_bytes(),
        },
        workspace_outputs,
        inputs,
        executable_search: resolved_environment.executable_search,
        environment: resolved_environment.environment,
    };
    let mut lifelines: Vec<Box<dyn Send + Sync>> = leases
        .into_iter()
        .map(|lease| Box::new(lease) as Box<dyn Send + Sync>)
        .collect();
    lifelines.push(Box::new(base_transfer));
    ryeos_external_execution::guest_inputs::ExternalGuestInputAuthority::new(
        projection,
        base_descriptor,
        workspace_output_descriptor,
        authorities,
        manifest_authorities,
        lifelines,
    )
}

fn validate_external_workspace_output_transfer(
    outputs: &ryeos_state::objects::WorkspaceOutputAuthority,
) -> Result<()> {
    use ryeos_state::external_content::products::ProductStorage;

    outputs.validate()?;
    ensure!(
        outputs
            .partition
            .roots
            .iter()
            .all(|root| root.storage == ProductStorage::Content),
        "external candidate workspace outputs require the content storage tier; large-content transfer is not admitted"
    );
    Ok(())
}

fn await_external_candidate_ready(
    state: &AppState,
    placement: &str,
    guest_inputs: ryeos_external_execution::guest_inputs::ExternalGuestInputAuthority,
) -> Result<Option<ExternalStructuredSessionRelayPump>> {
    let result =
        await_external_candidate_ready_inner(state, placement, guest_inputs).map_err(|error| {
            ryeos_app::external_placement::with_external_guest_owner_testimony(
                state, placement, error,
            )
        });
    match result {
        Ok(relay) => Ok(relay),
        Err(error) => Err(fence_external_candidate_start_failure(
            state,
            placement,
            error,
            "external candidate startup failed",
        )),
    }
}

fn fence_external_candidate_start_failure(
    state: &AppState,
    placement: &str,
    error: anyhow::Error,
    operation: &str,
) -> anyhow::Error {
    let request =
        ryeos_app::external_placement::request_external_candidate_cleanup(state, placement);
    let proved = request.is_ok()
        && ryeos_app::external_placement::external_candidate_cleanup_is_proved(state, placement)
            .unwrap_or(false);
    let error = error.context(format!("{operation}; durable cleanup request={request:?}"));
    if proved {
        error
    } else {
        // A controller process need not have launched yet. The contacted
        // external occurrence is an independent cleanup obligation and must
        // still fence the dedicated session, credential and workspace.
        error.context(ryeos_app::persistent_session::PersistentSessionCleanupUnproved)
    }
}

fn await_external_candidate_ready_inner(
    state: &AppState,
    placement: &str,
    guest_inputs: ryeos_external_execution::guest_inputs::ExternalGuestInputAuthority,
) -> Result<Option<ExternalStructuredSessionRelayPump>> {
    use ryeos_app::external_placement::ExternalCandidateStartProgress;
    let deadline =
        ryeos_app::external_placement::external_candidate_startup_deadline(state, placement)?;
    let mut guest_inputs = Some(guest_inputs);
    let mut transport = None;
    let mut relay = None;
    loop {
        // A stop abandons the wait between provider steps. The failure takes
        // the ordinary fence path below: cleanup is requested and its proof is
        // read, so the allocation is left for the next start's reconcile and
        // an unproved one keeps the pool fenced. A step already inside a
        // provider call runs to that call's own deadline.
        ensure!(
            !state.persistent_sessions.is_shutting_down(),
            "external candidate start abandoned for daemon shutdown"
        );
        ensure!(
            !deadline.has_elapsed(),
            "external candidate did not reach authenticated readiness before its signed timeout"
        );
        let progress = ryeos_app::external_placement::advance_external_candidate_start(
            state, placement, deadline,
        )
        .map_err(anyhow::Error::from)?;
        let progress = if progress == ExternalCandidateStartProgress::OccurrenceBound {
            let inputs = guest_inputs
                .take()
                .context("external candidate activation already consumed its guest inputs")?;
            ryeos_app::external_placement::advance_external_candidate_start_with_guest_inputs(
                state, placement, inputs, deadline,
            )
            .map_err(anyhow::Error::from)?
        } else {
            progress
        };
        if !matches!(
            progress,
            ExternalCandidateStartProgress::CleanupProved
                | ExternalCandidateStartProgress::CleanupRequired
        ) {
            if transport.is_none() {
                transport =
                    ryeos_app::external_placement::inspect_external_session_controller_transport(
                        state, placement,
                    )?;
                if let Some(
                    ryeos_app::external_placement::ExternalSessionControllerTransport::Relay {
                        poll_interval_ms,
                        poll_deadline_ms,
                        maximum_frames,
                    },
                ) = transport
                {
                    relay = Some(ExternalStructuredSessionRelayCursor::new(
                        poll_interval_ms,
                        poll_deadline_ms,
                        maximum_frames,
                    )?);
                }
            }
            if let Some(relay) = &mut relay {
                relay.advance_if_due(state, placement)?;
            }
        }
        match progress {
            ExternalCandidateStartProgress::Ready(binding) => {
                ensure!(
                    binding.placement_thread_id == placement
                        && matches!(
                            &binding.execution_mode,
                            ryeos_state::external_execution::ExternalExecutionMode::StructuredSession {}
                        )
                        && binding.candidate_export_max_bytes > 0,
                    "ordinary structured-session readiness changed its placement or export mode"
                );
                ensure!(
                    transport.is_some(),
                    "ordinary structured-session Ready has no retained controller transport"
                );
                let pump = relay
                    .take()
                    .map(|cursor| {
                        ExternalStructuredSessionRelayPump::start(
                            state,
                            placement.to_owned(),
                            cursor,
                        )
                    })
                    .transpose()?;
                if let Some(pump) = &pump {
                    pump.ensure_running()?;
                }
                return Ok(pump);
            }
            ExternalCandidateStartProgress::AllocationPending
            | ExternalCandidateStartProgress::OccurrenceBound
            | ExternalCandidateStartProgress::SupervisorPending
            | ExternalCandidateStartProgress::AttachmentPending
            | ExternalCandidateStartProgress::ChannelAttached => {
                lillux::time::sleep(
                    deadline
                        .remaining()
                        .min(lillux::time::Duration::from_millis(50)),
                );
            }
            ExternalCandidateStartProgress::CleanupProved => {
                bail!("external candidate ended without an executable occurrence")
            }
            ExternalCandidateStartProgress::CleanupRequired => {
                bail!("external candidate startup requires authoritative cleanup")
            }
        }
    }
}

fn prepare_structured_session_baseline(
    profile: &ryeos_state::objects::AdmittedStructuredSessionProfile,
    source_directory: &lillux::PinnedDirectory,
    state_root: &Path,
    enforced: bool,
) -> Result<Option<ryeos_engine::isolation::IsolationReadOnlyMountAuthority>> {
    prepare_structured_session_configuration_file(
        &profile.baseline_source,
        &profile.baseline_destination,
        source_directory,
        state_root,
        enforced,
    )
}

fn prepare_structured_session_configuration_file(
    source: &str,
    destination: &str,
    source_directory: &lillux::PinnedDirectory,
    state_root: &Path,
    enforced: bool,
) -> Result<Option<ryeos_engine::isolation::IsolationReadOnlyMountAuthority>> {
    // The profile compiler resolves source relative to the captured
    // source manifest root. The worker-visible mount/entry path is not an
    // ambient daemon path, nor an authority for reopening configuration.
    let byte_limit = ryeos_state::objects::MAX_SESSION_CONFIGURATION_FILE_BYTES;
    let source_file = source_directory
        .open_pinned_regular_descendant(Path::new(source), false)?
        .ok_or_else(|| anyhow!("admitted structured-session configuration is missing"))?;
    let bytes = source_file.read_bounded(byte_limit as u64)?;
    if bytes.is_empty() {
        bail!("admitted structured-session configuration is empty");
    }

    let state_directory = lillux::PinnedDirectory::open(state_root)?
        .ok_or_else(|| anyhow!("structured-session state root is missing"))?;
    let destination_name = std::ffi::OsStr::new(destination);
    let incumbent = state_directory
        .open_pinned_regular(destination_name, false)
        .context("open workload configuration through Lillux")?;
    let current_matches = incumbent
        .as_ref()
        .map(|entry| {
            Ok::<bool, anyhow::Error>(
                entry.permission_mode()? == 0o400
                    && entry.read_bounded(byte_limit as u64)? == bytes,
            )
        })
        .transpose()?
        .unwrap_or(false);
    if !current_matches {
        state_directory
            .atomic_write_pinned_if_same(
                destination_name,
                incumbent.as_ref(),
                &bytes,
                0o400,
                crate::EXECUTOR_TEMP_PURPOSE,
            )
            .context("publish workload configuration through Lillux")?;
    }
    if !enforced {
        return Ok(None);
    }
    let source_path = source_file.path().to_path_buf();
    let destination = state_root.join(destination);
    let source_descriptor = source_file.inherited_descriptor_authority()?;
    Ok(Some(
        ryeos_engine::isolation::IsolationReadOnlyMountAuthority::new_state_overlay(
            source_path,
            destination,
            source_descriptor,
        ),
    ))
}

pub(crate) fn prepare_structured_session_configurations(
    profile: &ryeos_state::objects::AdmittedStructuredSessionProfile,
    source_directory: &lillux::PinnedDirectory,
    state_root: &Path,
    enforced: bool,
) -> Result<Vec<ryeos_engine::isolation::IsolationReadOnlyMountAuthority>> {
    ryeos_state::objects::validate_session_auxiliary_configs(
        &profile.baseline_destination,
        &profile.auxiliary_configs,
    )?;
    ryeos_state::objects::validate_session_runtime_configs(&profile.runtime_configs)?;
    // Mode bits are not a same-UID write boundary. Refuse both fresh launch
    // and recovery before modifying the profile home unless the backend will
    // mount every additional config from admitted source read-only.
    if (!profile.auxiliary_configs.is_empty() || !profile.runtime_configs.is_empty()) && !enforced {
        bail!("signed session configuration inventory requires enforced read-only isolation");
    }
    let mut mounts = Vec::new();
    if let Some(mount) =
        prepare_structured_session_baseline(profile, source_directory, state_root, enforced)?
    {
        mounts.push(mount);
    }
    for config in &profile.auxiliary_configs {
        let mount = prepare_structured_session_configuration_file(
            &config.source,
            &config.destination,
            source_directory,
            state_root,
            enforced,
        )?
        .ok_or_else(|| anyhow!("auxiliary session configuration has no read-only authority"))?;
        mounts.push(mount);
    }
    for config in &profile.runtime_configs {
        let file = source_directory
            .open_pinned_regular_descendant(Path::new(&config.source), false)?
            .ok_or_else(|| anyhow!("admitted runtime configuration is missing"))?;
        mounts.push(
            ryeos_engine::isolation::IsolationReadOnlyMountAuthority::new_runtime_configuration(
                file.path().to_path_buf(),
                PathBuf::from(&config.destination),
                file.inherited_descriptor_authority()?,
            )?,
        );
    }
    Ok(mounts)
}

/// Environment slot that carries the number of the sealed secret descriptor to
/// the bridge. The slot holds a descriptor number only, never a value.
const SESSION_SECRET_FD_ENV: &str = "RYEOS_SESSION_SECRET_FD";

/// Descriptor at which an isolated target receives the sealed secret payload.
/// The environment slot carries this number, so the bridge adopts it exactly
/// as it adopts an inherited descriptor under disabled isolation. It sits
/// beside the other protected launch descriptors and clear of ordinary ones.
const SESSION_SECRET_TARGET_FD: u32 = 197;

#[derive(serde::Serialize)]
struct SessionSecretPayload<'a> {
    schema: u32,
    values: BTreeMap<&'a str, &'a str>,
}

/// Seal the delivered values of one session start into an immutable
/// descriptor for the bridge. The delivered names must equal the names the
/// capsule's process environment asks for; nothing is delivered that the
/// retained environment did not name, and nothing named goes undelivered.
/// Errors carry names and counts only, never values.
fn seal_delivered_secrets(
    process_environment: &BTreeMap<String, ryeos_state::objects::SessionProcessEnvironmentValue>,
    delivered: &ryeos_engine::contracts::DeliveredSecretEnv,
) -> Result<Option<lillux::InheritedDescriptorAuthority>> {
    let named = ryeos_state::objects::session_process_environment_delivered_secret_names(
        process_environment,
    );
    if named.is_empty() {
        ensure!(
            delivered.is_empty(),
            "delivered secrets were supplied to a session whose environment names none"
        );
        return Ok(None);
    }
    ensure!(
        named.iter().map(String::as_str).eq(delivered.names()),
        "delivered secret names differ from the names the session environment requires"
    );
    let mut values = BTreeMap::new();
    let mut capacity = 64_usize;
    for name in &named {
        let value = delivered
            .get(name)
            .ok_or_else(|| anyhow!("delivered secret `{name}` has no value"))?;
        ensure!(
            value.len() <= ryeos_state::objects::MAX_SESSION_DELIVERED_SECRET_VALUE_BYTES,
            "delivered secret `{name}` exceeds its byte bound"
        );
        ensure!(
            !value.chars().any(char::is_control),
            "delivered secret `{name}` holds control characters"
        );
        // Worst-case JSON escaping is six bytes per input byte; sizing the
        // buffer up front keeps the encoder from reallocating and leaving
        // unzeroed copies of a value behind.
        capacity += (name.len() + value.len()) * 6 + 8;
        values.insert(name.as_str(), value);
    }
    let mut payload = zeroize::Zeroizing::new(Vec::with_capacity(capacity));
    serde_json::to_writer(&mut *payload, &SessionSecretPayload { schema: 1, values })
        .context("encode session secret payload")?;
    lillux::sealed_secret_descriptor::seal_secret_payload(&payload)
        .map(Some)
        .map_err(anyhow::Error::msg)
}

fn spawn_capsule_process_held(
    state: &AppState,
    capsule_hash: &str,
    capsule: &AdmittedPersistentSessionCapsule,
    exact: &PersistentSessionExactProgram,
    workspace: &Path,
    workspace_view: Option<&lillux::InheritedDescriptorAuthority>,
    external_workspace_authority: Option<&lillux::InheritedDescriptorAuthority>,
    session_protocol: &ryeos_engine::protocols::descriptor::PersistentSessionProtocol,
    state_root: Option<&Path>,
    runtime_environment: &BTreeMap<String, String>,
    delivered_secrets: &ryeos_engine::contracts::DeliveredSecretEnv,
    mut extra_target_channels: Vec<ryeos_engine::isolation::IsolationTargetChannelAuthority>,
    accounting_scope: Option<&ryeos_state::objects::AdmittedAccountingScope>,
    funding_owner: &str,
    resource_owner_kind: &str,
    resource_owner_coordinate: &str,
    process_scope_allocation: Option<&lillux::ProcessScopeAllocation>,
    process_scope: Option<lillux::ProcessScope>,
    placement_thread_id: Option<&str>,
    // Records the admitted-start stage this launch has reached.
    admitted_stage: &dyn Fn(ryeos_app::persistent_session::AdmittedStartStage),
    pooled_start: Option<(
        &ryeos_app::persistent_session::PersistentSessionPooledStart,
        Arc<ryeos_app::temp_dir_guard::TempDirGuard>,
        &dyn Fn() -> bool,
    )>,
) -> Result<HeldPersistentSession> {
    let resolution = exact.resolution_output.restore();
    // A typed source-entry consumer does not require a project-code shadow.
    // Keep enforced source outside the retained CoW; creating its authored
    // namespace there would mutate the candidate merely to launch the worker.
    // Disabled isolation retains its separately budgeted private runtime view.
    let source_placement = if state.isolation.is_enforced() {
        super::source_closure::SourceMountPlacement::ExecutionRuntime
    } else {
        super::source_closure::SourceMountPlacement::Project
    };
    super::source_closure::validate_external_mount_separation(
        state,
        &resolution,
        source_placement,
    )?;
    let private_budget = (!state.isolation.is_enforced())
        .then(super::external_content::private_materialization_budget)
        .transpose()?;
    let private_runtime_view;
    let realization_workspace = if state.isolation.is_enforced()
        || session_protocol.process_mode == PersistentSessionProcessMode::PooledRequests
    {
        workspace
    } else {
        private_runtime_view = create_node_owned_runtime_view(workspace)?;
        private_runtime_view.path()
    };
    let bound = if state.isolation.is_enforced() {
        super::external_content::bind_external_realizations(state, &resolution, workspace)?
    } else if supports_private_descriptor_realizations(session_protocol) {
        // The trusted bridge resolves realizations through descriptors, so a
        // file the store holds by reference reaches it as its own descriptor
        // rather than as a private copy in the view.
        super::external_content::bind_external_realizations_in_private_runtime_view_retaining_references(
            state,
            &resolution,
            realization_workspace,
            private_budget
                .as_ref()
                .expect("disabled isolation has a private copy budget"),
        )?
    } else {
        super::external_content::bind_external_realizations_in_private_workspace_with_budget(
            state,
            &resolution,
            realization_workspace,
            private_budget
                .as_ref()
                .expect("disabled isolation has a private copy budget"),
        )?
    };
    let (mounts, external_env) = match bound.as_ref() {
        Some(bound) => (
            bound.mounts().to_vec(),
            Some(bound.sealed_set_env().to_owned()),
        ),
        None => (Vec::new(), None),
    };
    let external_descriptors_env = bound
        .as_ref()
        .map(|bound| bound.descriptor_delivery_env())
        .transpose()?
        .flatten();
    let mut leases = Vec::new();
    if realization_workspace != workspace && !exact.evidence_attachments.is_empty() {
        // The runtime view keeps executable dependencies out of the retained
        // candidate. Evidence also has an admitted project-relative address
        // consumed by the workload itself, whose cwd is `workspace`. Bind the
        // same immutable inputs there before attachment; fold-back derives
        // their operational exclusions from the root capsule on live/recovery
        // paths. The existing runtime-view bindings and environment stay exact.
        let evidence = evidence_realizations(&exact.evidence_attachments)?;
        let admitted = realization_set(&resolution)?;
        for entry in evidence.iter() {
            if !admitted.iter().any(|candidate| candidate == entry) {
                bail!("workspace evidence differs from the admitted session realization");
            }
        }
        let mut evidence_resolution = resolution.clone();
        evidence_resolution.composed.derived.insert(
            ryeos_engine::external_content::EXTERNAL_REALIZATIONS_DERIVED_KEY.to_owned(),
            evidence.to_value()?,
        );
        let bound_evidence =
            super::external_content::bind_external_realizations_in_private_workspace_with_budget(
                state,
                &evidence_resolution,
                workspace,
                private_budget
                    .as_ref()
                    .expect("private evidence uses the admitted copy budget"),
            )?
            .ok_or_else(|| anyhow!("admitted workspace evidence was not bound"))?;
        let (evidence_mounts, _, evidence_leases) = bound_evidence.into_spawn_parts();
        if !evidence_mounts.is_empty() {
            bail!("private workspace evidence unexpectedly required isolation mounts");
        }
        leases.extend(evidence_leases);
    }
    let source = if state.isolation.is_enforced() {
        // Enforced sessions place source in the execution runtime, which has
        // no copy-on-write base and so declares no placeholder.
        super::source_closure::bind_source(state, &resolution, workspace, source_placement, None)?
    } else {
        super::source_closure::bind_source_in_private_workspace_with_budget(
            state,
            &resolution,
            realization_workspace,
            private_budget
                .as_ref()
                .expect("disabled isolation has a private copy budget"),
        )?
    };
    let mut mounts = mounts;
    let (source_env, source_entry) = match source.as_ref() {
        Some(source) => {
            mounts.extend_from_slice(source.mounts());
            (
                Some(source.sealed_identity_env().to_owned()),
                Some(source.execution_entry_path().to_path_buf()),
            )
        }
        None => (None, None),
    };
    if let Some(profile) = capsule.structured_session_profile.as_ref() {
        validate_required_session_environment(profile, &capsule.process_environment)?;
        let bound_source = source
            .as_ref()
            .ok_or_else(|| anyhow!("structured-session capsule has no bound source authority"))?;
        let state_root = state_root
            .ok_or_else(|| anyhow!("structured-session capsule has no exact state root"))?;
        // The admission-compiled immutable argv is the structured workload's
        // configuration authority. An enforced generic isolation backend adds
        // a read-only overlay for the compatibility baseline, but the
        // structured-session substrate does not require one.
        mounts.extend(prepare_structured_session_configurations(
            profile,
            bound_source.source_directory(),
            state_root,
            state.isolation.is_enforced(),
        )?);
    }
    let authority = state.state_store.pinned_state_authority()?;
    let guard = authority.acquire_shared_guard()?;
    authority.ensure_guard(&guard)?;
    let cas = authority.cas_store()?;
    let mut plan =
        ryeos_app::thread_lifecycle::PreparedItemPlan::recover_from_persistent_session_capsule(
            capsule,
            &cas,
            &state.isolation,
            workspace,
        )?;
    // Recovery has converted the CAS objects into an owned prepared plan.
    // Release the CAS flock (and its fork-sensitive lease) before the direct
    // attachment fork; retaining it here would either make the same-thread
    // fork fail closed or let a held child inherit mutation authority.
    authority.ensure_guard(&guard)?;
    drop(cas);
    drop(guard);
    drop(authority);
    let (daemon_channel, worker_channel) = lillux::inherited_duplex_channel_pair()
        .map_err(anyhow::Error::msg)
        .context("create daemon-owned persistent-session channel")?;
    let daemon_socket = daemon_channel;
    let target_channel = ryeos_engine::isolation::IsolationTargetChannelAuthority::new(
        worker_channel,
        0,
        capsule.wire.channel_env.clone(),
    )?;
    extra_target_channels.push(target_channel);
    extra_target_channels.sort_by_key(|channel| channel.target_fd());
    let executable_search_env = (!capsule.executable_search.is_empty())
        .then(|| {
            lillux::canonical_json(&serde_json::to_value(&capsule.executable_search)?)
                .map_err(anyhow::Error::from)
        })
        .transpose()?;
    let (prepared_environment, writable_runtime_view_mounts) = prepare_session_process_environment(
        capsule,
        workspace,
        workspace_view,
        session_protocol.workspace_authority,
        state.isolation.is_enforced(),
    )?;
    let mut inherited_fds = Vec::new();
    if let Some(bound) = bound.as_ref() {
        // The descriptors named by the delivery document are inherited at the
        // numbers the document records.
        inherited_fds.extend(bound.retained_descriptors());
    }
    let mut external_lifelines: Vec<Box<dyn Send + Sync>> = Vec::new();
    let mut relay_health = None;
    let mut relay_owner = None;
    let mut retirement_observer = None;
    if capsule.external_candidate.is_some() {
        let placement = placement_thread_id
            .context("external candidate session has no exact placement owner")?;
        let workspace_view = external_workspace_authority
            .context("external candidate session has no retained workspace authority")?;
        let session = state
            .state_store
            .dedicated_session(placement)?
            .context("external candidate placement lost its dedicated session")?;
        let workspace_record = state
            .state_store
            .execution_workspace(&session.workspace_id)?
            .context("external candidate placement lost its workspace")?;
        ensure!(
            session.workspace_id == workspace_record.workspace_id
                && workspace_record.thread_id.as_deref() == Some(placement),
            "external candidate workspace changed its placement owner"
        );
        let guest_inputs = prepare_external_guest_inputs(
            state,
            placement,
            capsule,
            exact,
            workspace_view,
            &workspace_record.base_snapshot,
        )?;
        admitted_stage(ryeos_app::persistent_session::AdmittedStartStage::ProviderLease);
        let relay_pump = await_external_candidate_ready(state, placement, guest_inputs)?;
        let state_root = match state_root {
            Some(state_root) => state_root,
            None => {
                drop(relay_pump);
                return Err(fence_external_candidate_start_failure(
                    state,
                    placement,
                    anyhow!("external candidate provider has no protected state root"),
                    "prepare external candidate connector",
                ));
            }
        };
        let connector = match ryeos_app::external_connector::prepare_external_candidate_connector(
            state, placement, state_root,
        ) {
            Ok(connector) => connector,
            Err(error) => {
                drop(relay_pump);
                return Err(fence_external_candidate_start_failure(
                    state,
                    placement,
                    error,
                    "prepare external candidate connector",
                ));
            }
        };
        let (
            connector_mounts,
            connector_descriptors,
            connector_lifelines,
            settlement,
            _configuration_observation,
        ) = connector.into_parts();
        retirement_observer = Some(settlement);
        mounts.extend(connector_mounts);
        inherited_fds.extend(connector_descriptors);
        if let Some(relay_pump) = relay_pump {
            relay_health = Some(relay_pump.health_cell());
            relay_owner = Some(std::sync::Arc::new(relay_pump)
                as std::sync::Arc<
                    dyn ryeos_app::persistent_session::PersistentSessionRelayOwner,
                >);
            // This Arc is a custody anchor for the existing pooled precontact
            // retention slot. Health and stop/join remain on the typed owner
            // transferred separately into StartedPersistentSession.
            external_lifelines.push(Box::new(Arc::clone(
                relay_owner.as_ref().expect("relay owner just installed"),
            )));
        }
        external_lifelines.extend(connector_lifelines);
        external_lifelines.push(Box::new(
            ryeos_app::external_placement::ExternalCandidateCleanupLifeline::new(state, placement),
        ));
    }
    let mut lifelines: Vec<Box<dyn Send + Sync>> = Vec::new();
    if let Some(view) = workspace_view {
        lifelines.push(Box::new(view.clone()));
    }
    lifelines.extend(
        leases
            .into_iter()
            .map(|lease| Box::new(lease) as Box<dyn Send + Sync>),
    );
    match pooled_start.as_ref() {
        Some((original_start, original_workspace, cancelled))
            if session_protocol.cleanup_authority
                == PersistentSessionCleanupAuthority::TrustedProcessGroup =>
        {
            // Capture the COMPLETE actual bindings before any held contact.
            // This is not a launch permit; executable prerequisites stay closed.
            let bound = bound.map(Arc::new);
            let source = source.map(Arc::new);
            let mut original_bindings: Vec<Box<dyn Send + Sync>> = Vec::new();
            if let Some(bound) = bound.as_ref() {
                original_bindings.push(Box::new(Arc::clone(bound)));
            }
            if let Some(source) = source.as_ref() {
                original_bindings.push(Box::new(Arc::clone(source)));
            }
            original_start.retain_before_contact(original_bindings)?;
            let allocation_scope = accounting_scope
                .context("original trusted custody lacks actual allocation scope")?;
            original_start.retain_before_contact(lifelines)?;
            lifelines = Vec::new();
            let custody = custody::PreparedTrustedSessionCustody::capture(
                state,
                capsule_hash,
                workspace,
                Arc::clone(original_workspace),
                bound,
                source,
            )?;
            custody.stage_original_funding(
                state,
                original_start,
                allocation_scope,
                resource_owner_coordinate,
                *cancelled,
            )?;
        }
        Some((original_start, _, _)) => {
            if let Some(bound) = bound {
                lifelines.push(Box::new(bound));
            }
            if let Some(source) = source {
                lifelines.push(Box::new(source));
            }
            original_start.retain_before_contact(lifelines)?;
            lifelines = Vec::new();
        }
        None => {
            if let Some(bound) = bound {
                lifelines.push(Box::new(bound));
            }
            if let Some(source) = source {
                lifelines.push(Box::new(source));
            }
        }
    }
    if let Some((original_start, _, _)) = pooled_start.as_ref() {
        original_start.retain_before_contact(external_lifelines)?;
    } else {
        lifelines.extend(external_lifelines);
    }
    if let Some((original_start, _, _)) = pooled_start.as_ref() {
        original_start.retain_cleanup_obligations(None, retirement_observer.clone())?;
    }
    let process = (|| {
        let session_process_environment = (!capsule.process_environment.is_empty())
            .then(|| {
                lillux::canonical_json(&serde_json::to_value(&prepared_environment)?)
                    .map_err(anyhow::Error::from)
            })
            .transpose()?;
        plan.bind_persistent_session_spawn_environment(
            external_env.as_deref(),
            external_env.as_ref().map(|_| realization_workspace),
            external_env.as_ref().map(|_| {
                if state.isolation.is_enforced() {
                    ryeos_state::objects::ExternalRealizationDelivery::FixedNamespace
                } else {
                    ryeos_state::objects::ExternalRealizationDelivery::PrivateDescriptorRoot
                }
            }),
            source_env.as_deref(),
            source_entry.as_deref(),
            executable_search_env.as_deref(),
        )?;
        if let Some(descriptors) = external_descriptors_env.as_deref() {
            plan.bind_persistent_session_external_descriptors(descriptors)?;
        }
        let mut runtime_environment = runtime_environment.clone();
        if let Some(environment) = session_process_environment {
            let name = ryeos_state::objects::SESSION_PROCESS_ENVIRONMENT_ENV.to_owned();
            if runtime_environment
                .insert(name.clone(), environment)
                .is_some()
            {
                bail!("session process environment collides with runtime authority");
            }
        }
        let mut target_sealed_payloads = Vec::new();
        if let Some(descriptor) =
            seal_delivered_secrets(&capsule.process_environment, delivered_secrets)?
        {
            if state.isolation.is_enforced() {
                // An enforced launch refuses caller-supplied inherited
                // descriptors. The sealed payload travels as a typed target
                // authority, and the isolation layer publishes its exact
                // target descriptor under the environment name itself.
                if runtime_environment.contains_key(SESSION_SECRET_FD_ENV) {
                    bail!("session secret descriptor collides with runtime authority");
                }
                target_sealed_payloads.push(
                    ryeos_engine::isolation::IsolationTargetSealedPayloadAuthority::new(
                        descriptor,
                        SESSION_SECRET_TARGET_FD,
                        SESSION_SECRET_FD_ENV,
                    )?,
                );
            } else {
                let number = descriptor
                    .inherited_descriptor()
                    .map_err(anyhow::Error::msg)?;
                if runtime_environment
                    .insert(SESSION_SECRET_FD_ENV.to_owned(), number.to_string())
                    .is_some()
                {
                    bail!("session secret descriptor collides with runtime authority");
                }
                descriptor.retain_for_child(&mut inherited_fds);
            }
        }
        let mut runtime_env_allowlist = session_protocol.runtime_env_allowlist.clone();
        if let Some(name) = session_protocol.readiness_identity_env.as_ref() {
            runtime_env_allowlist.push(name.clone());
        }
        plan.bind_persistent_session_runtime_environment(
            &runtime_environment,
            &runtime_env_allowlist,
        )?;
        // `realization_workspace` is only the daemon-owned location for sealed
        // runtime inputs when outer isolation is disabled.  The process authority
        // remains the canonical runtime-workspace `project` child; substituting
        // the nested realization view here would change the admitted workspace
        // identity and fail the runtime-workspace layout check.
        plan.spawn_persistent_session_held(
            state,
            workspace,
            workspace_view,
            mounts,
            writable_runtime_view_mounts,
            inherited_fds,
            extra_target_channels,
            target_sealed_payloads,
            &capsule.lifecycle,
            session_protocol.workspace_authority,
            session_protocol.network_authority,
            state_root,
            &format!("session-{}", &capsule_hash[..24]),
            accounting_scope,
            funding_owner,
            resource_owner_kind,
            resource_owner_coordinate,
            process_scope_allocation,
            process_scope,
            pooled_start.as_ref().and_then(|(original, _, _)| {
                (session_protocol.cleanup_authority
                    == PersistentSessionCleanupAuthority::TrustedProcessGroup)
                    .then_some(*original)
            }),
        )
    })()
    .map_err(|error: anyhow::Error| {
        if error.is::<ryeos_app::persistent_session::PersistentSessionCleanupUnproved>() {
            // Preserve the reserved namespace; handle destruction is not death proof.
            return error;
        }
        match settle_launch_retirement(Ok(()), retirement_observer.as_ref()) {
            Ok(()) => error,
            Err(cleanup) => error
                .context(format!("launch reservation cleanup failed: {cleanup:#}"))
                .context(ryeos_app::persistent_session::PersistentSessionCleanupUnproved),
        }
    })?;
    Ok(HeldPersistentSession {
        process,
        socket: daemon_socket,
        lifelines,
        relay_health,
        relay_owner,
        retirement_observer,
    })
}

/// Start one session-owned process from an already-admitted capsule and
/// already-ready durable workspace. The exact held identity is committed
/// before Lillux authorizes child execution. The caller holds the existing
/// hosted-root and credential operation fences through completion; cold
/// reattach supplies the newly admitted root incarnation's original lifeline.
pub fn start_exclusive_capsule(
    state: &AppState,
    capsule_hash: &str,
    workspace: &Path,
    workspace_lifeline: std::sync::Arc<ryeos_app::temp_dir_guard::TempDirGuard>,
    state_root: Option<&Path>,
    runtime_environment: &BTreeMap<String, String>,
    delivered_secrets: ryeos_engine::contracts::DeliveredSecretEnv,
    extra_target_channels: Vec<ryeos_engine::isolation::IsolationTargetChannelAuthority>,
    identity: &ExclusivePersistentSessionIdentity,
    observation_sink: ryeos_app::persistent_session::PersistentSessionObservationSink,
) -> Result<()> {
    let capsule = load_capsule(state, capsule_hash)?;
    validate_capsule_current_trust(&state.engine, &capsule)?;
    let exact = retained_exact_program(&capsule)?;
    validate_exact_evidence_attachments(&exact)?;
    let session_protocol = retained_session_protocol(&state.engine, &capsule)?;
    if capsule.external_candidate.is_none() {
        // Recovery of an admitted capsule is not current node permission.
        // Recheck before local capacity reservation, realization preparation
        // or held spawn. External guests use their distinct placement owner.
        validate_retained_session_process_control(state, &capsule, &session_protocol)?;
    }
    use ryeos_engine::protocols::descriptor::PersistentSessionWorkspaceAuthority;
    if session_protocol.process_mode != PersistentSessionProcessMode::ExclusiveSession
        || !matches!(
            session_protocol.cleanup_authority,
            PersistentSessionCleanupAuthority::LocalProcessScope
                | PersistentSessionCleanupAuthority::TrustedProcessGroup
        )
        || session_protocol.workspace_authority
            != PersistentSessionWorkspaceAuthority::RuntimeWorkspace
    {
        bail!("persistent-session protocol does not authorize an exclusive runtime workspace");
    }
    if !workspace_lifeline.owns_effective_path(workspace) {
        bail!("exclusive session workspace differs from its original owner lifeline");
    }
    // Reuse root admission, not a synthetic worker thread or another registry.
    // Both current LaunchOwner and exact mount incarnation are checked before
    // any realization preparation or subprocess contact can use this view.
    // An enforced session binds its source in the execution runtime, never
    // in the project, so it declares no overlay placeholders.
    let workspace_view = super::runner::borrow_bound_workspace_view(
        state,
        Some(&workspace_lifeline),
        &identity.placement_thread_id,
        &[],
    )?;
    let owned_external_workspace = (capsule.external_candidate.is_some()
        && workspace_view.is_none())
    .then(|| workspace_lifeline.borrow_owned_effective_directory())
    .transpose()?;
    let external_workspace_authority = capsule
        .external_candidate
        .is_some()
        .then(|| {
            workspace_view
                .as_ref()
                .or(owned_external_workspace.as_ref())
        })
        .flatten();
    let reservation = state.persistent_sessions.reserve_exclusive(
        &identity.placement_thread_id,
        &capsule.lifecycle,
        &capsule.wire,
    )?;
    let mut runtime_environment = runtime_environment.clone();
    if let Some(profile) = capsule.structured_session_profile.as_ref()
        && runtime_environment
            .insert(
                "RYEOS_STRUCTURED_SESSION_PROFILE_HASH".to_owned(),
                profile.profile_hash.clone(),
            )
            .is_some()
    {
        bail!("structured-session profile identity collides with runtime authority");
    }
    if let Some(name) = session_protocol.readiness_identity_env.as_ref() {
        if runtime_environment
            .insert(name.clone(), identity.boot_identity_hash.clone())
            .is_some()
        {
            bail!("readiness identity environment collides with runtime authority");
        }
    } else {
        bail!("exclusive persistent-session protocol requires a readiness identity slot");
    }
    // Reserve against the admitted attempt before possible process contact.
    // This owner (not a provider/kind switch) requires a dedicated execution.
    // Qualified hosts allocate a protected local scope. An explicitly trusted
    // disposable host instead retains the direct process-group lifecycle and
    // makes no containment claim. Neither path may fall back to pooled work.
    let (scope, scope_cleanup, scope_allocation) = if session_protocol.cleanup_authority
        == PersistentSessionCleanupAuthority::LocalProcessScope
    {
        let control_timeout = state.isolation.process_scope_control_timeout()?;
        let allocation = state
            .isolation
            .plan_process_scope(&identity.worker_instance_id)?;
        state.state_store.reserve_dedicated_worker_scope(
            &identity.placement_thread_id,
            &identity.worker_instance_id,
            identity.boot_epoch,
            &allocation,
        )?;
        let scope = state
            .isolation
            .allocate_process_scope(&allocation)
            .map_err(|error| {
                let error = anyhow::Error::from(error);
                match allocation.discard_unlaunched() {
                    Ok(()) => error,
                    Err(cleanup) => error
                        .context(format!("unlaunched allocation cleanup unproved: {cleanup}"))
                        .context(ExclusiveWorkerCleanupUnproved),
                }
            })?;
        let scope_recovery = scope.recovery().clone();
        if let Err(error) = state.state_store.bind_dedicated_worker_scope(
            &identity.placement_thread_id,
            &identity.worker_instance_id,
            identity.boot_epoch,
            &scope_recovery,
        ) {
            return Err(match scope.retire_unlaunched(control_timeout) {
                Ok(()) => error,
                Err(retirement) => error.context(format!(
                    "unlaunched scope retirement failed: {retirement}; retained evidence: {scope_recovery:?}"
                )).context(ExclusiveWorkerCleanupUnproved),
            });
        }
        (
            Some(scope),
            Some((scope_recovery, control_timeout)),
            Some(allocation),
        )
    } else {
        // The trusted process group has no scope to reserve. Record, before
        // the spawn, the host lifetime the launcher starts under so a later
        // boot can prove an unattached launcher gone. A lifetime Lillux cannot
        // capture refuses the launch here.
        state.state_store.reserve_dedicated_worker_trusted_holding(
            &identity.placement_thread_id,
            &identity.worker_instance_id,
            identity.boot_epoch,
        )?;
        (None, None, None)
    };
    let trusted_holding_written = scope_cleanup.is_none() && scope_allocation.is_none();
    let mut held =
        spawn_capsule_process_held(
            state,
            capsule_hash,
            &capsule,
            &exact,
            workspace,
            workspace_view.as_ref(),
            external_workspace_authority,
            &session_protocol,
            state_root,
            &runtime_environment,
            &delivered_secrets,
            extra_target_channels,
            identity.accounting_scope.as_ref(),
            &identity.boot_identity_hash,
            "dedicated_worker",
            &identity.worker_instance_id,
            scope_allocation.as_ref(),
            scope,
            Some(&identity.placement_thread_id),
            &|stage| {
                tracing::info!(
                    thread_id = %identity.placement_thread_id,
                    worker_instance_id = %identity.worker_instance_id,
                    stage = ?stage,
                    "dedicated worker start reached a stage"
                );
                reservation.note_stage(stage)
            },
            None,
        )
        .map_err(|error| {
            // Preparation itself can fail after reservation but before spawn.
            // Settle the recorded scope even on that path. An empty scope does
            // not erase an independent unproved wrapper/reap obligation.
            let error = if trusted_holding_written
            && error
                .downcast_ref::<ryeos_app::persistent_session::PersistentSessionCleanupUnproved>()
                .is_none()
        {
            // The spawn failed before any process existed: the holding it
            // wrote goes with it. An unproved cleanup keeps the holding.
            match state.state_store.retire_dedicated_worker_trusted_holding(
                &identity.placement_thread_id,
                &identity.worker_instance_id,
                identity.boot_epoch,
            ) {
                Ok(()) => error,
                Err(retirement) => error
                    .context(format!("trusted worker holding retirement failed: {retirement:#}"))
                    .context(ExclusiveWorkerCleanupUnproved),
            }
        } else if let Some((scope_recovery, control_timeout)) = scope_cleanup.as_ref() {
            match scope_recovery.terminate_and_wait(*control_timeout) {
                Ok(()) => error,
                Err(cleanup) => {
                    return error
                        .context(format!(
                            "reserved process scope cleanup remains unproved: {cleanup}"
                        ))
                        .context(ExclusiveWorkerCleanupUnproved);
                }
            }
        } else {
            error
        };
            if error
                .downcast_ref::<ryeos_app::persistent_session::PersistentSessionCleanupUnproved>()
                .is_some()
            {
                error.context(ExclusiveWorkerCleanupUnproved)
            } else {
                error
            }
        })?;
    held.lifelines.push(Box::new(workspace_lifeline));
    let now = lillux::time::timestamp_millis() as i64;
    let record = WorkerProcessRecord {
        worker_instance_id: identity.worker_instance_id.clone(),
        boot_identity_hash: identity.boot_identity_hash.clone(),
        session_capsule_hash: capsule_hash.to_owned(),
        boot_epoch: identity.boot_epoch,
        lifecycle_generation: identity.lifecycle_generation,
        process_identity: held.process.process_identity.clone(),
        control_channel_identity: identity.control_channel_identity.clone(),
        state: WorkerProcessState::Attached,
        daemon_generation_id: daemon_generation_id().to_owned(),
        placement_thread_id: identity.placement_thread_id.clone(),
        cleanup_state: "owned".to_owned(),
        created_at_ms: now,
        updated_at_ms: now,
    };
    if let Err(error) = state.state_store.attach_worker_process(&record) {
        let process_identity = held.process.process_identity.clone();
        let cleanup = settle_launch_retirement(
            held.process.abort_and_reap(),
            held.retirement_observer.as_ref(),
        )
        .err();
        return Err(match cleanup {
            Some(cleanup) => {
                let reason = format!("exclusive held-process attachment cleanup failed: {cleanup}");
                let evidence = state
                    .state_store
                    .fence_unproved_worker_start(&record, &reason);
                let error = error.context(reason);
                match evidence {
                    Ok(()) => error.context(ExclusiveWorkerCleanupUnproved),
                    Err(evidence) => error
                        .context(format!(
                            "persist exact unproved worker evidence failed: {evidence}"
                        ))
                        .context(ExclusiveWorkerCleanupUnproved),
                }
            }
            None => {
                let evidence = ryeos_app::runtime_db::ProcessResourceCleanupEvidence::capture(
                    &process_identity,
                );
                match evidence.and_then(|evidence| {
                    ryeos_app::execution_resources::settle_process_resource_operations_after_cleanup(
                        state,
                        &process_identity,
                        &evidence,
                    )
                }) {
                    Ok(()) => error,
                    Err(financial) => error.context(format!(
                        "exclusive attachment financial cleanup remained incomplete: {financial:#}"
                    )),
                }
            }
        });
    }
    if let Err(error) = ryeos_app::execution_resources::issue_process_resource_operations(
        state,
        &held.process.process_identity.resource_operations,
    ) {
        let process_identity = held.process.process_identity.clone();
        let cleanup = settle_launch_retirement(
            held.process.abort_and_reap(),
            held.retirement_observer.as_ref(),
        );
        let financial = cleanup.as_ref().ok().map(|()| {
            let proposed =
                ryeos_app::runtime_db::ProcessResourceCleanupEvidence::capture(&process_identity)?;
            let evidence = state.state_store.prove_dedicated_resource_owner_cleanup(
                &identity.worker_instance_id,
                &process_identity,
                &proposed,
            )?;
            ryeos_app::execution_resources::settle_process_resource_operations_after_cleanup(
                state,
                &process_identity,
                &evidence,
            )
        });
        let cleanup_state = if cleanup.is_ok() && financial.is_some_and(|result| result.is_ok()) {
            "reaped"
        } else {
            "unproved"
        };
        let _ = state.state_store.settle_worker_process(
            &identity.worker_instance_id,
            &identity.placement_thread_id,
            identity.boot_epoch,
            cleanup_state,
            "resource operation issue failed",
        );
        return Err(error.context(if cleanup_state == "reaped" {
            "issue persistent-session resource operation"
        } else {
            "issue persistent-session resource operation; cleanup or financial settlement remains unproved"
        }));
    }
    let released_process_identity = held.process.process_identity.clone();
    let cleanup_observer = resource_cleanup_observer(
        state,
        &released_process_identity,
        PersistentResourceOwner::Dedicated(identity.worker_instance_id.clone()),
    );
    let resource_attribution_sink = resource_attribution_sink(state, &released_process_identity);
    let resource_eligibility = resource_eligibility(state, &released_process_identity);
    let release_authorization = if released_process_identity.resource_selections.is_empty() {
        Ok(())
    } else {
        ryeos_app::execution_resources::authorize_process_resource_release(
            state,
            &released_process_identity.resource_operations,
        )
        .and_then(|()| {
            state
                .state_store
                .authorize_dedicated_resource_owner_release(
                    &identity.worker_instance_id,
                    &released_process_identity,
                )
        })
    };
    let running = match release_authorization.and_then(|()| held.process.release_after_attachment())
    {
        Ok(running) => running,
        Err(error) => {
            let mut error = error;
            if ryeos_app::process::assert_reaped_process_group_absent(&released_process_identity)
                .is_ok()
                && let Err(financial) = (|| {
                    let proposed = ryeos_app::runtime_db::ProcessResourceCleanupEvidence::capture(
                        &released_process_identity,
                    )?;
                    let evidence = state.state_store.prove_dedicated_resource_owner_cleanup(
                        &identity.worker_instance_id,
                        &released_process_identity,
                        &proposed,
                    )?;
                    ryeos_app::execution_resources::settle_process_resource_operations_after_cleanup(
                        state,
                        &released_process_identity,
                        &evidence,
                    )
                })()
            {
                error = error.context(format!(
                    "settle resource operation after release failure also failed: {financial:#}"
                ));
            }
            if let Err(cleanup) = settle_launch_retirement(
                ryeos_app::process::assert_reaped_process_group_absent(&released_process_identity),
                held.retirement_observer.as_ref(),
            ) {
                error = error.context(format!("release-failure retirement unproved: {cleanup:#}"));
            }
            if let Err(settlement) = state.state_store.settle_worker_process(
                &identity.worker_instance_id,
                &identity.placement_thread_id,
                identity.boot_epoch,
                "unproved",
                "held process release failed",
            ) {
                error = error.context(format!(
                    "persist held-process release failure also failed: {settlement:#}"
                ));
            }
            return Err(error.context(ExclusiveWorkerCleanupUnproved));
        }
    };
    let started = StartedPersistentSession {
        running,
        socket: held.socket,
        lifelines: held.lifelines,
        relay_health: held.relay_health,
        relay_owner: held.relay_owner,
        // The connector settlement retires the relay and the empty mount
        // reservations; it is the session's in-memory and OS settlement.
        retirement_observer: None,
        retirement_os_only: held.retirement_observer,
        expected_boot_identity: Some(identity.boot_identity_hash.clone()),
        observation_sink: Some(observation_sink),
        cleanup_observer,
        resource_occupancy_limit: released_process_identity.resource_occupancy_limit.clone(),
        resource_cleanup_allowance_ms: released_process_identity.resource_cleanup_allowance_ms,
        resource_attribution_sink,
        resource_eligibility,
    };
    let start_guard = match reservation.bind(started) {
        Ok(start_guard) => start_guard,
        Err(error) => {
            let cleanup_unproved = error
                .downcast_ref::<ryeos_app::persistent_session::PersistentSessionCleanupUnproved>()
                .is_some();
            let cleanup_state = if cleanup_unproved {
                "unproved"
            } else {
                "reaped"
            };
            let mut error = error;
            if let Err(settlement) = state.state_store.settle_worker_process(
                &identity.worker_instance_id,
                &identity.placement_thread_id,
                identity.boot_epoch,
                cleanup_state,
                "exclusive worker readiness failed",
            ) {
                error = error.context(format!(
                    "persist exclusive readiness cleanup also failed: {settlement:#}"
                ));
            }
            return Err(if cleanup_unproved {
                error.context(ExclusiveWorkerCleanupUnproved)
            } else {
                error
            });
        }
    };
    if let Err(error) = state.state_store.complete_worker_binding(
        &identity.worker_instance_id,
        &identity.placement_thread_id,
        identity.boot_epoch,
    ) {
        let mut error = error;
        let cleanup_state = match ryeos_app::dedicated_session_service::retire_worker_process(
            state,
            &identity.placement_thread_id,
            &record,
        ) {
            Ok(cleanup_state) => cleanup_state,
            Err(cleanup) => {
                error = error.context(format!(
                    "retire worker after durable readiness publication failure also failed: {cleanup:#}"
                ));
                "unproved"
            }
        };
        if let Err(settlement) = state.state_store.settle_worker_process(
            &identity.worker_instance_id,
            &identity.placement_thread_id,
            identity.boot_epoch,
            cleanup_state,
            "durable readiness publication failed",
        ) {
            error = error.context(format!(
                "persist durable readiness cleanup also failed: {settlement:#}"
            ));
        }
        return Err(if cleanup_state == "reaped" {
            error
        } else {
            error.context(ExclusiveWorkerCleanupUnproved)
        });
    }
    drop(start_guard);
    // Wake attachment-gated controllers only after the held process has been
    // released, the exclusive transport is bound, and the durable worker row
    // is live. The projection remains the authority; this process-local signal
    // only removes a polling loop and is safe to lose across restart.
    ryeos_app::dedicated_session_service::notify_projection_change(&identity.placement_thread_id);
    Ok(())
}

/// Validate selected workload ingress against the already compiled dependency
/// before releasing a worker boot. No mutable profile lookup or inference from
/// an installed binary may enable an interface.
pub fn validate_workload_client_profile(
    state: &AppState,
    capsule_hash: &str,
    request: &ryeos_runtime::workload_client::WorkloadClientRequestContract,
) -> Result<String> {
    use ryeos_runtime::workload_client::WorkloadClientIngress;
    request.validate()?;
    let capsule = load_capsule(state, capsule_hash)?;
    let profile = capsule
        .structured_session_profile
        .ok_or_else(|| anyhow!("workload client requires a compiled structured-session profile"))?;
    profile.validate()?;
    for binding in &request.bindings {
        let supported = match binding.ingress() {
            WorkloadClientIngress::Cli => {
                profile
                    .contract
                    .pointer("/workload_client/cli_endpoint_env")
                    .and_then(Value::as_str)
                    == Some(ryeos_runtime::workload_client::WORKLOAD_CLIENT_ENDPOINT_ENV)
            }
            WorkloadClientIngress::StructuredSession => profile
                .contract
                .pointer("/workload_client/structured_session")
                .is_some_and(Value::is_object),
        };
        if !supported {
            bail!("selected workload ingress is absent from the admitted protocol profile");
        }
    }
    Ok(profile.profile_hash)
}

fn validate_required_session_environment(
    profile: &ryeos_state::objects::AdmittedStructuredSessionProfile,
    environment: &BTreeMap<String, ryeos_state::objects::SessionProcessEnvironmentValue>,
) -> Result<()> {
    let names = profile
        .contract
        .get("required_process_environment")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            anyhow!("compiled profile lacks its required process environment contract")
        })?;
    for name in names {
        let name = name
            .as_str()
            .ok_or_else(|| anyhow!("invalid required environment name"))?;
        if !environment.contains_key(name) {
            bail!("required process environment `{name}` is absent from admitted session inputs");
        }
    }
    Ok(())
}

fn require_candidate_connector_ready(
    program: Option<&ryeos_state::external_execution::admission::AdmittedExternalCandidateProgram>,
) -> Result<()> {
    if program.is_some() {
        bail!("external candidate execution requires its protected connector and contact permit");
    }
    Ok(())
}

fn load_capsule(state: &AppState, hash: &str) -> Result<AdmittedPersistentSessionCapsule> {
    if !lillux::valid_hash(hash) {
        bail!("persistent-session capsule hash is not canonical");
    }
    let authority = state.state_store.pinned_state_authority()?;
    let guard = authority.acquire_shared_guard()?;
    authority.ensure_guard(&guard)?;
    let cas = authority.cas_store()?;
    let value = cas
        .get_object_bounded(
            hash,
            ryeos_state::objects::MAX_PERSISTENT_SESSION_CAPSULE_BYTES as u64,
        )?
        .ok_or_else(|| anyhow!("persistent-session capsule {hash} is unavailable"))?;
    authority.ensure_guard(&guard)?;
    let capsule = AdmittedPersistentSessionCapsule::from_current_value(&value)?;
    if capsule.content_hash()? != hash {
        bail!("persistent-session capsule content hash changed");
    }
    Ok(capsule)
}

fn retained_exact_program(
    capsule: &AdmittedPersistentSessionCapsule,
) -> Result<PersistentSessionExactProgram> {
    ryeos_app::persistent_session_admission::retained_exact_program(capsule)
}

fn validate_capsule_current_trust(
    engine: &ryeos_engine::engine::Engine,
    capsule: &AdmittedPersistentSessionCapsule,
) -> Result<()> {
    ryeos_app::persistent_session_admission::validate_capsule_current_trust(engine, capsule)?;
    validate_retained_bundle_member_source_trust(engine, capsule)
}

fn validate_retained_bundle_member_source_trust(
    engine: &ryeos_engine::engine::Engine,
    capsule: &AdmittedPersistentSessionCapsule,
) -> Result<()> {
    let ryeos_state::objects::AdmittedLaunchArtifactIdentity::DirectItemExecutor {
        executable_identity:
            ryeos_state::objects::DirectExecutableIdentity::BundleExecutor {
                content_hash,
                executor_manifest_hash,
                executor_manifest_signer_fingerprint,
                member_source_proof,
            },
        ..
    } = &capsule.artifact_identity
    else {
        return Ok(());
    };

    // Capsule parsing already joined this owner to its exact authenticated
    // plan position. Reapply current trust here before reuse; the selected
    // Bundle identity remains historical evidence rooted in that capsule,
    // because the signed Bundle manifest bytes are not retained separately.
    let owner = &member_source_proof.runtime_selection.definition_owner;
    if !matches!(
        owner.trust_class,
        ryeos_state::objects::RetainedTrustClassV1::TrustedBundle
            | ryeos_state::objects::RetainedTrustClassV1::TrustedProject
            | ryeos_state::objects::RetainedTrustClassV1::TrustedNode
    ) {
        bail!("persistent-session Bundle runtime owner is not trusted");
    }
    let owner_signer = owner
        .signer_fingerprint
        .as_deref()
        .ok_or_else(|| anyhow!("persistent-session Bundle runtime owner has no signer"))?;
    for (label, fingerprint) in [
        ("runtime owner", owner_signer),
        (
            "Bundle selection",
            member_source_proof
                .selected_bundle
                .signer_fingerprint
                .as_str(),
        ),
        (
            "executor manifest",
            executor_manifest_signer_fingerprint.as_str(),
        ),
    ] {
        if !engine.node_trust_store.is_trusted(fingerprint) {
            bail!("persistent-session retained {label} signer is no longer trusted");
        }
    }
    let verifier = engine
        .node_trust_store
        .get(executor_manifest_signer_fingerprint)
        .ok_or_else(|| anyhow!("persistent-session executor manifest signer was revoked"))?;
    ryeos_engine::binary_resolver::verify_retained_bundle_executor_member_proof(
        member_source_proof,
        executor_manifest_hash,
        executor_manifest_signer_fingerprint,
        content_hash,
        &verifier.verifying_key,
    )?;
    Ok(())
}

fn capsule_protocol_identity(capsule: &AdmittedPersistentSessionCapsule) -> Result<(&str, &str)> {
    match &capsule.artifact_identity {
        ryeos_state::objects::AdmittedLaunchArtifactIdentity::DirectItemExecutor {
            protocol_ref,
            protocol_content_hash,
            ..
        } => Ok((protocol_ref, protocol_content_hash)),
        _ => bail!("persistent-session capsule has a non-direct artifact identity"),
    }
}

fn direct_request(
    state: &AppState,
    dependency: &PreparedExecutionDependency,
    verified: &ryeos_engine::contracts::VerifiedItem,
    executor_ref: String,
) -> Result<ResolvedExecutionRequest> {
    // An execution dependency is an implementation selected inside a signed
    // runtime launch contract, not a child action dispatched by the outer
    // caller. `resolve_execution_dependencies` has already enforced that
    // contract's kind/space/trust ceiling and captured the exact verified
    // bundle subject. Give plan compilation only the exact execute scope for
    // that captured subject; never borrow the caller's scopes and never mint a
    // wildcard. The outer launch capsule seals both the signed runtime
    // descriptor and this prepared dependency before the session can run.
    dependency.validate()?;
    let principal =
        dependency_plan_principal(state.identity.fingerprint(), &dependency.canonical_ref)?;
    let site = state.threads.site_id().to_owned();
    Ok(ResolvedExecutionRequest {
        kind: verified.resolved.kind.clone(),
        item_ref: dependency.canonical_ref.clone(),
        executor_ref,
        launch_mode: "wait".to_owned(),
        current_site_id: site.clone(),
        origin_site_id: site.clone(),
        target_site_id: None,
        requested_by: Some(state.identity.fingerprint().to_owned()),
        usage_subject: None,
        usage_subject_asserted_by: None,
        run_owner: None,
        parameters: Value::Object(Default::default()),
        ref_bindings: BTreeMap::new(),
        product_selections: Vec::new(),
        resolved_item: verified.resolved.clone(),
        root_raw_content_digest: dependency.subject.raw_content_digest.clone(),
        plan_context: PlanContext {
            logical_project: LogicalProject::Absent(LogicalProjectAbsence::Projectless),
            requested_by: principal,
            project_context: ProjectContext::None,
            subject_resolution_authority: SubjectResolutionAuthority::Projectless,
            current_site_id: site.clone(),
            origin_site_id: site,
            execution_hints: ExecutionHints::default(),
            scheduled_fire: None,
            validate_only: false,
        },
        // This is not a separately admitted thread root. The captured-plan
        // builder receives our FinalizedEffectiveProgram for composed policy
        // projection; never substitute the enclosing runtime's root admission.
        root_admission: None,
    })
}

fn dependency_plan_principal(node_fingerprint: &str, item_ref: &str) -> Result<EffectivePrincipal> {
    let canonical = ryeos_engine::canonical_ref::CanonicalRef::parse(item_ref)?;
    if canonical.suffix.is_some() || canonical.to_string() != item_ref {
        bail!("persistent-session dependency ref is not exact and unsuffixed");
    }
    let execute_cap =
        ryeos_runtime::authorizer::canonical_cap(&canonical.kind, &canonical.bare_id, "execute");
    Ok(EffectivePrincipal::Local(Principal {
        fingerprint: node_fingerprint.to_owned(),
        scopes: vec![execute_cap],
    }))
}

/// The workload profile the launched item declares: the string the worker kind
/// requires on every worker item. An item that is not a worker has none.
fn declared_workload_profile(kind: &str, composed: &Value) -> Result<Option<String>> {
    match composed.get("workload_profile") {
        Some(Value::String(id)) => Ok(Some(id.clone())),
        None if kind != "worker" => Ok(None),
        _ => bail!(
            "persistent_session_workload_profile_missing: the launched {kind} item declares no workload profile"
        ),
    }
}

pub(crate) fn lifecycle_contract(
    declaration: &PersistentSessionDecl,
) -> Result<PersistentSessionLifecycleContract> {
    let contract = PersistentSessionLifecycleContract {
        max_processes: declaration.max_processes,
        max_inflight_per_process: declaration.max_inflight_per_process,
        max_address_space_bytes: declaration.max_address_space_bytes,
        max_cpu_seconds: declaration.max_cpu_seconds,
        real_uid_process_limit: declaration.real_uid_process_limit,
        ready_timeout_ms: declaration.ready_timeout_ms,
        request_timeout_ms: declaration.request_timeout_ms,
        idle_timeout_ms: declaration.idle_timeout_ms,
        max_lifetime_seconds_ceiling: declaration.max_lifetime_seconds_ceiling,
    };
    contract.validate()?;
    Ok(contract)
}

pub(crate) fn wire_contract(protocol: &VerifiedProtocol) -> Result<PersistentSessionWireContract> {
    let session = validate_persistent_session_protocol(&protocol.descriptor)
        .map_err(|error| anyhow!(error))?;
    let contract = PersistentSessionWireContract {
        channel_env: session.channel_env.clone(),
        wire_protocol: session.wire_protocol.clone(),
        wire_version: session.wire_version,
        max_frame_bytes: session.max_frame_bytes,
    };
    contract.validate()?;
    Ok(contract)
}

/// Canonical identity-space root for persistent-session plans. This is never
/// opened on the host. Recovery relocates it to the daemon-owned workspace in
/// the mutable spawn copy, keeping runtime-root paths out of plan hashes and
/// retained capsules.
fn logical_admission_workspace() -> PathBuf {
    PathBuf::from("/ryeos/persistent-session-workspace")
}

fn canonical_hash(value: &Value) -> Result<String> {
    Ok(lillux::sha256_hex(
        lillux::canonical_json(value)?.as_bytes(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_contained_holding_never_takes_private_realizations() {
        let body = "kind: protocol\nname: direct\ncategory: test\nabi_version: v1\nstdin: {shape: opaque}\nstdout: {shape: opaque_bytes, mode: terminal}\nenv_injections:\n  - {name: RYE_THREAD_ID, source: thread_id}\ncapabilities: {allows_pushed_head: false, allows_target_site: false, allows_detached: false}\nlifecycle: {mode: managed}\ncallback_channel: none\nrecording_depth: opaque\n";
        let mut descriptor: ryeos_engine::protocols::descriptor::ProtocolDescriptor =
            serde_yaml::from_str(body).unwrap();
        descriptor.qualification_callback =
            Some(ryeos_engine::protocols::QualificationCallbackAuthority::RemoteConsumer);
        descriptor.holding = Some(
            serde_json::from_value(json!({
                "requires_guarantees": ["isolation:enforced"],
                "filesystem_authority": "captured_execution",
                "root_settlement": "containment_empty",
            }))
            .unwrap(),
        );
        let isolation = ryeos_engine::isolation::IsolationRuntime::disabled_for_authoring();
        assert!(!tool_supports_private_descriptor_realizations(
            &descriptor,
            &isolation
        ));
    }

    #[test]
    fn tool_private_realizations_require_callback_protocol_and_trusted_lane() {
        let body = "kind: protocol\nname: direct\ncategory: test\nabi_version: v1\nstdin: {shape: opaque}\nstdout: {shape: opaque_bytes, mode: terminal}\nenv_injections:\n  - {name: RYE_THREAD_ID, source: thread_id}\ncapabilities: {allows_pushed_head: false, allows_target_site: false, allows_detached: false}\nlifecycle: {mode: managed}\ncallback_channel: none\nrecording_depth: opaque\n";
        let mut descriptor: ryeos_engine::protocols::descriptor::ProtocolDescriptor =
            serde_yaml::from_str(body).unwrap();
        let isolation = ryeos_engine::isolation::IsolationRuntime::disabled_for_authoring();
        assert!(!isolation.is_enforced());
        assert!(
            !isolation
                .inspection()
                .process_scope_readiness
                .trusted_exclusive_session
                .ready
        );
        // No callback authority: never eligible.
        assert!(!tool_supports_private_descriptor_realizations(
            &descriptor,
            &isolation
        ));
        // A callback protocol on a node without the trusted lane: not eligible.
        descriptor.qualification_callback =
            Some(ryeos_engine::protocols::QualificationCallbackAuthority::RemoteConsumer);
        assert!(!tool_supports_private_descriptor_realizations(
            &descriptor,
            &isolation
        ));
    }

    fn workspace_output_authority(
        storage: ryeos_state::external_content::products::ProductStorage,
    ) -> ryeos_state::objects::WorkspaceOutputAuthority {
        let policy = ryeos_state::objects::ProjectSnapshotPolicy::new(
            ryeos_state::project_sync::ProjectSyncScope::FullProject,
            Vec::new(),
            Vec::new(),
            Default::default(),
        )
        .unwrap();
        let bounds = ryeos_state::external_content::products::ProductBounds {
            maximum_entries: 8,
            maximum_depth: 4,
            maximum_file_bytes: 1024,
            maximum_total_bytes: 4096,
        };
        let mut partition = ryeos_state::objects::WorkspaceOutputPartition {
            schema: ryeos_state::objects::WORKSPACE_OUTPUT_PARTITION_SCHEMA.into(),
            recipe_binding: "remote_products".into(),
            recipe_ref: "config:fixtures/remote-products".into(),
            recipe_raw_content_digest: "d".repeat(64),
            declarations_hash: "e".repeat(64),
            project_snapshot_policy_hash: ryeos_state::objects::canonical_value_digest(
                &policy.to_value(),
            )
            .unwrap(),
            roots: vec![ryeos_state::objects::WorkspaceOutputRoot {
                name: "artifact".into(),
                path: "products/artifact".into(),
                storage,
                declared_bounds: bounds.clone(),
                effective_bounds: bounds,
                effective_blob_file_bytes: 32 * 1024 * 1024,
                effective_manifest_bytes: 1024 * 1024,
            }],
            products: Vec::new(),
            partition_identity: String::new(),
            capture_policy_digest: String::new(),
        };
        partition.capture_policy_digest = partition.derived_capture_policy_digest(&policy).unwrap();
        partition.partition_identity = partition.derived_partition_identity().unwrap();
        ryeos_state::objects::WorkspaceOutputAuthority::initial(partition).unwrap()
    }

    #[test]
    fn external_workspace_output_storage_refuses_before_placement_contact() {
        use ryeos_state::external_content::products::ProductStorage;

        validate_external_workspace_output_transfer(&workspace_output_authority(
            ProductStorage::Content,
        ))
        .unwrap();
        let error = validate_external_workspace_output_transfer(&workspace_output_authority(
            ProductStorage::LargeContent,
        ))
        .unwrap_err();
        assert!(error.to_string().contains("large-content transfer"));
    }

    fn realization_delivery_session(
        process_mode: PersistentSessionProcessMode,
        cleanup_authority: PersistentSessionCleanupAuthority,
    ) -> ryeos_engine::protocols::descriptor::PersistentSessionProtocol {
        use ryeos_engine::protocols::descriptor::{
            PersistentSessionChannel, PersistentSessionFraming, PersistentSessionNetworkAuthority,
            PersistentSessionWorkspaceAuthority,
        };
        ryeos_engine::protocols::descriptor::PersistentSessionProtocol {
            process_mode,
            cleanup_authority,
            startup_contract: None,
            resource_cleanup_contract: (process_mode
                == PersistentSessionProcessMode::PooledRequests
                && cleanup_authority == PersistentSessionCleanupAuthority::TrustedProcessGroup)
                .then(|| "a".repeat(64)),
            workspace_authority: PersistentSessionWorkspaceAuthority::RuntimeWorkspace,
            network_authority: PersistentSessionNetworkAuthority::NodePolicy,
            runtime_env_allowlist: Vec::new(),
            readiness_identity_env: Some("RYEOS_SESSION_BOOT_IDENTITY".to_owned()),
            channel: PersistentSessionChannel::InheritedUnixSocket,
            channel_env: "RYEOS_SESSION_FD".to_owned(),
            framing: PersistentSessionFraming::U32BeJson,
            wire_protocol: "fixture.session".to_owned(),
            wire_version: 1,
            max_frame_bytes: 4096,
        }
    }

    #[test]
    fn trusted_resource_cleanup_agreement_requires_exact_node_and_product() {
        use ryeos_engine::contracts::{
            ExecutionResourceAccess, ExecutionResourceAdmissionPolicy, ExecutionResourceAllocation,
            ExecutionTargetLimits,
        };
        use ryeos_node_runtime::node_policy::sections::execution::NodeExecutionResourcePolicy;
        let session = realization_delivery_session(
            PersistentSessionProcessMode::PooledRequests,
            PersistentSessionCleanupAuthority::TrustedProcessGroup,
        );
        assert!(admit_session_resource_cleanup_contract(None, &session).is_err());
        let mut node = NodeExecutionResourcePolicy {
            admission: ExecutionResourceAdmissionPolicy {
                limits: ExecutionTargetLimits {
                    max_requirements: 1,
                    max_resource_count: 1,
                    max_facts_per_requirement: 4,
                },
                max_total_resource_count: 1,
                max_concurrent_exclusive_allocations: 1,
                allowed_classes: vec!["accelerator".to_owned()],
                allowed_allocations: vec![ExecutionResourceAllocation::Exclusive],
                allowed_access: vec![ExecutionResourceAccess::DeploymentVisible],
            },
            cleanup_allowance_ms: 1_000,
            trusted_cleanup_contract_digest: None,
            resources: Vec::new(),
        };
        assert!(admit_session_resource_cleanup_contract(Some(&node), &session).is_err());
        node.trusted_cleanup_contract_digest = Some("b".repeat(64));
        assert!(admit_session_resource_cleanup_contract(Some(&node), &session).is_err());
        node.trusted_cleanup_contract_digest = Some("A".repeat(64));
        assert!(admit_session_resource_cleanup_contract(Some(&node), &session).is_err());
        node.trusted_cleanup_contract_digest = session.resource_cleanup_contract.clone();
        let agreed = admit_session_resource_cleanup_contract(Some(&node), &session)
            .unwrap()
            .unwrap();
        assert_eq!(agreed.cleanup_contract_digest, "a".repeat(64));
        assert!(agreed.require_executable_prerequisites().is_err());

        // A retained product (and a prior agreement) must not reuse a node
        // permission revoked or changed between admission and recovery.
        node.trusted_cleanup_contract_digest = None;
        assert!(admit_session_resource_cleanup_contract(Some(&node), &session).is_err());
        node.trusted_cleanup_contract_digest = Some("c".repeat(64));
        assert!(admit_session_resource_cleanup_contract(Some(&node), &session).is_err());
        let mut recovered_exclusive = session;
        recovered_exclusive.process_mode = PersistentSessionProcessMode::ExclusiveSession;
        assert!(
            admit_session_resource_cleanup_contract(Some(&node), &recovered_exclusive).is_err()
        );
        node.trusted_cleanup_contract_digest = Some("a".repeat(64));
        let recovered = admit_session_resource_cleanup_contract(Some(&node), &recovered_exclusive)
            .unwrap()
            .unwrap();
        assert!(recovered.require_executable_prerequisites().is_err());
    }

    #[test]
    fn resource_free_sessions_do_not_acquire_resource_cleanup_authority() {
        for (mode, cleanup) in [
            (
                PersistentSessionProcessMode::PooledRequests,
                PersistentSessionCleanupAuthority::NotRequired,
            ),
            (
                PersistentSessionProcessMode::ExclusiveSession,
                PersistentSessionCleanupAuthority::TrustedProcessGroup,
            ),
        ] {
            let session = realization_delivery_session(mode, cleanup);
            assert!(
                admit_session_resource_cleanup_contract(None, &session)
                    .unwrap()
                    .is_none()
            );
        }
    }

    #[test]
    fn private_descriptor_realizations_require_the_exact_trusted_session_class() {
        assert!(supports_private_descriptor_realizations(
            &realization_delivery_session(
                PersistentSessionProcessMode::ExclusiveSession,
                PersistentSessionCleanupAuthority::TrustedProcessGroup,
            )
        ));
        assert!(supports_private_descriptor_realizations(
            &realization_delivery_session(
                PersistentSessionProcessMode::PooledRequests,
                PersistentSessionCleanupAuthority::TrustedProcessGroup,
            )
        ));
        assert!(!supports_private_descriptor_realizations(
            &realization_delivery_session(
                PersistentSessionProcessMode::ExclusiveSession,
                PersistentSessionCleanupAuthority::LocalProcessScope,
            )
        ));
        assert!(!supports_private_descriptor_realizations(
            &realization_delivery_session(
                PersistentSessionProcessMode::PooledRequests,
                PersistentSessionCleanupAuthority::NotRequired,
            )
        ));
    }

    #[test]
    fn session_capsule_verification_stages_have_closed_stable_labels() {
        let labels =
            SessionCapsuleVerificationStage::ALL.map(SessionCapsuleVerificationStage::stable_label);
        assert_eq!(
            labels,
            [
                "session-capsule/load",
                "session-capsule/retained-protocol",
                "session-capsule/process-control",
                "session-capsule/nested-authority",
                "session-capsule/exact-program",
                "session-capsule/captured-dependency",
                "session-capsule/executable-search",
                "session-capsule/process-environment",
                "session-capsule/evidence-attachments",
                "session-capsule/evidence-validation",
                "session-capsule/effective-definition",
                "session-capsule/effective-definition-digest",
                "session-capsule/current-trust",
                "session-capsule/protocol-identity",
                "session-capsule/source-closure",
                "session-capsule/external-realizations",
                "session-capsule/target-content",
                "session-capsule/persistent-session-realization",
            ]
        );
        for (stage, label) in SessionCapsuleVerificationStage::ALL.into_iter().zip(labels) {
            assert_eq!(stage.to_string(), label);
        }
        let unique = labels.into_iter().collect::<BTreeSet<_>>();
        assert_eq!(unique.len(), SessionCapsuleVerificationStage::ALL.len());
    }

    #[test]
    fn nested_session_authority_is_non_narrowable_by_the_dependency() {
        use ryeos_engine::contracts::{
            ExecutionResourceAccess, ExecutionResourceAllocation,
            ExecutionResourceAuthorityCeiling as Ceiling, ExecutionResourceRequirement,
            ExecutionTargetRequirement,
        };

        let target = ExecutionTargetRequirement {
            os: "linux".to_owned(),
            arch: "x86_64".to_owned(),
            resources: vec![ExecutionResourceRequirement {
                class: "accelerator".to_owned(),
                count: 1,
                allocation: ExecutionResourceAllocation::Exclusive,
                access: ExecutionResourceAccess::ExecutionRestricted,
                exact_facts: BTreeMap::new(),
                minimum_facts: BTreeMap::new(),
            }],
        };
        use ryeos_engine::isolation::{
            IsolationFilesystemAuthorityCeiling as Filesystem,
            IsolationNetworkAuthorityCeiling as Network,
        };
        assert!(
            validate_nested_authority_values(
                Filesystem::NodePolicy,
                Network::NodePolicy,
                Ceiling::NodePolicy,
                None,
                Filesystem::CapturedExecution,
                Network::NodePolicy,
                Ceiling::NodePolicy,
            )
            .is_err()
        );
        assert!(
            validate_nested_authority_values(
                Filesystem::CapturedExecution,
                Network::NodePolicy,
                Ceiling::NodePolicy,
                None,
                Filesystem::CapturedExecution,
                Network::Isolated,
                Ceiling::NodePolicy,
            )
            .is_err()
        );
        assert!(validate_nested_resource_authority(
            Ceiling::NodePolicy,
            Some(&target),
            Ceiling::Denied,
        )
        .is_err());
        assert!(
            validate_nested_resource_authority(Ceiling::Denied, Some(&target), Ceiling::Denied,)
                .is_err()
        );
        assert!(
            validate_nested_resource_authority(Ceiling::Denied, None, Ceiling::Denied,).is_ok()
        );

        let inherited = Ceiling::NodePolicy
            .intersect(Ceiling::Denied)
            .intersect(Ceiling::NodePolicy);
        assert_eq!(inherited, Ceiling::Denied);
        assert!(validate_nested_resource_authority(Ceiling::NodePolicy, None, inherited,).is_err());
    }

    #[test]
    fn transferred_content_keeps_project_generation_without_overlaying_bundle_dependencies() {
        use ryeos_engine::contracts::ItemSpace;
        use ryeos_engine::item_resolution::ResolutionRoots;
        let project = std::path::PathBuf::from("/admitted/definition-generation");
        let roots = ResolutionRoots::from_registered(
            Some(project.clone()),
            &[],
            LogicalProject::Absent(LogicalProjectAbsence::NotStated),
        );
        let subject = SubjectResolutionAuthority::CowWorkspace {
            base_snapshot_hash: "a".repeat(64),
            current_operational_generation: "b".repeat(64),
        };
        let request = |space, roots: &ResolutionRoots, subject: &SubjectResolutionAuthority| {
            transferred_content_resolution_request(
                ryeos_engine::canonical_ref::CanonicalRef::parse("config:fixture/content").unwrap(),
                space,
                roots,
                subject,
            )
        };
        let bundle = request(ItemSpace::Bundle, &roots, &subject).unwrap();
        assert!(bundle.project_root.is_none());
        assert_eq!(
            bundle.subject_resolution_authority,
            SubjectResolutionAuthority::Projectless
        );
        let pinned = request(ItemSpace::Project, &roots, &subject).unwrap();
        assert_eq!(pinned.project_root, Some(project));
        assert_eq!(pinned.subject_resolution_authority, subject);
        assert!(
            request(
                ItemSpace::Project,
                &roots,
                &SubjectResolutionAuthority::LiveFs
            )
            .is_err()
        );
        assert!(
            request(
                ItemSpace::Project,
                &roots,
                &SubjectResolutionAuthority::Projectless
            )
            .is_err()
        );
        assert!(
            request(
                ItemSpace::Project,
                &ResolutionRoots::from_registered(
                    None,
                    &[],
                    LogicalProject::Absent(LogicalProjectAbsence::Projectless),
                ),
                &subject
            )
            .is_err()
        );
        assert!(request(ItemSpace::Node, &roots, &subject).is_err());
    }

    #[test]
    fn evidence_destination_is_strictly_below_its_signed_prefix() {
        validate_evidence_destination("evidence", "evidence/reports/result.json").unwrap();
        assert!(validate_evidence_destination("evidence", "evidence").is_err());
        assert!(validate_evidence_destination("evidence", "other/result.json").is_err());
        assert!(validate_evidence_destination("evidence", "evidence/../secret").is_err());
    }

    #[test]
    fn evidence_realization_retains_its_exact_project_mount_root() {
        let mut binding = PreparedEvidenceAttachment {
            binding_id: "report".to_owned(),
            bundle_id: "fixture".to_owned(),
            event_kind: "report".to_owned(),
            chain_id: "chain-1".to_owned(),
            event_hash: "a".repeat(64),
            attachment_name: "result.json".to_owned(),
            blob_hash: "b".repeat(64),
            size_bytes: 7,
            media_type: Some("application/json".to_owned()),
            target: "worker".to_owned(),
            destination_path: "evidence/result.json".to_owned(),
            access: ryeos_handler_protocol::EvidenceAttachmentAccessWire::ReadOnly,
            manifest_hash: "c".repeat(64),
            binding_digest: String::new(),
        };
        binding.binding_digest = binding.reproduce_binding_digest().unwrap();
        let realized = evidence_realizations(std::slice::from_ref(&binding)).unwrap();
        let entry = realized.iter().next().unwrap();
        assert_eq!(entry.id, "ev-report");
        assert_eq!(
            entry.mount_root,
            ryeos_state::objects::ExternalContentMountRoot::Project
        );
        assert_eq!(entry.mount, binding.destination_path);
        assert_eq!(entry.manifest_hash, binding.manifest_hash);
        assert_eq!(entry.total_bytes, binding.size_bytes);
        assert_eq!(
            ryeos_engine::external_realization::RealizedExternalContentSet::from_value(
                &realized.to_value().unwrap()
            )
            .unwrap(),
            realized
        );
        let mut captured = test_realization("own", "runtime/own", 'd');
        captured.mode = ryeos_state::objects::ExternalContentMode::Captured;
        let mut combined = realized.iter().cloned().collect::<Vec<_>>();
        combined.push(captured.clone());
        combined.push(test_realization(
            "ev-not-an-attachment",
            "runtime/contributed",
            'e',
        ));
        let combined =
            ryeos_engine::external_realization::RealizedExternalContentSet::new(combined).unwrap();
        let budget_entries = captured_target_content_declarations(&combined, &[binding]).unwrap();
        assert_eq!(budget_entries.len(), 2);
        let own = budget_entries
            .iter()
            .find(|entry| entry.id == "own")
            .unwrap();
        assert_eq!(own.digest.as_ref(), Some(&captured.manifest_hash));
        assert!(own.locator.is_none());
        assert!(
            budget_entries
                .iter()
                .any(|entry| entry.id == "ev-not-an-attachment")
        );
    }

    #[test]
    fn absent_content_binding_keeps_its_typed_launch_classification() {
        let error = anyhow::Error::new(
            ryeos_app::external_content_admission::ExternalContentBindingUnavailable {
                manifest_hash: "a".repeat(64),
                consumer_ref: "worker:fixture/exact".to_owned(),
                project: None,
            },
        )
        .context("admit prepared content dependency");
        let dispatch = classify_prepared_session_admission_error(&error).unwrap();
        assert_eq!(dispatch.code(), "external_content_binding_unavailable");
        assert!(matches!(
            dispatch,
            crate::dispatch_error::DispatchError::LaunchContentBindingRefused {
                ref binding,
                ..
            } if binding.as_deref() == Some("worker:fixture/exact")
        ));
    }

    #[test]
    fn a_changed_executor_payload_or_sidecar_keeps_its_typed_launch_classification() {
        use ryeos_engine::error::EngineError;
        let payload = anyhow::Error::new(EngineError::BinHashMismatch {
            bin: "worker-adapter".to_owned(),
            declared: "a".repeat(64),
            computed: "b".repeat(64),
        })
        .context("admit persistent-session dependency `session_worker`")
        .context("admit persistent-session dependency `session_worker`");
        let dispatch = classify_prepared_session_admission_error(&payload).unwrap();
        assert_eq!(dispatch.code(), EXECUTOR_IDENTITY_CHANGED_CODE);
        assert!(dispatch.to_string().contains("hash mismatch"), "{dispatch}");

        let sidecar = anyhow::Error::new(EngineError::BinSidecarInvalid {
            bin: "worker-adapter".to_owned(),
            reason: "signature verification failed".to_owned(),
        })
        .context("admit persistent-session dependency `session_worker`");
        let dispatch = classify_prepared_session_admission_error(&sidecar).unwrap();
        assert_eq!(dispatch.code(), EXECUTOR_IDENTITY_CHANGED_CODE);
        assert!(
            dispatch.to_string().contains("sidecar invalid"),
            "{dispatch}"
        );

        // Text that only looks like the engine's message is not classified.
        let text_only = anyhow::anyhow!(
            "binary `worker-adapter` hash mismatch: manifest declares x, on-disk computed y"
        );
        assert!(classify_prepared_session_admission_error(&text_only).is_none());
        // Another engine error is left unclassified.
        let other = anyhow::Error::new(EngineError::BinNotRegularFile {
            bin: "worker-adapter".to_owned(),
        });
        assert!(classify_prepared_session_admission_error(&other).is_none());
    }

    #[test]
    fn a_missing_worker_program_is_refused_typed_naming_the_item_and_the_path() {
        use ryeos_engine::error::EngineError;
        let missing = anyhow::Error::new(EngineError::BinNotFound {
            bin: "local-route-worker".to_owned(),
            searched: "/bundle/bin/x86_64-unknown-linux-gnu/local-route-worker".to_owned(),
        })
        .context("admit persistent-session dependency `session_worker`")
        .context(program_refusal::AdmittingWorkerItem(
            "worker:fixture/route".to_owned(),
        ));
        let dispatch = classify_prepared_session_admission_error(&missing).unwrap();
        assert_eq!(
            dispatch.code(),
            program_refusal::WORKER_PROGRAM_MISSING_CODE
        );
        assert_eq!(dispatch.http_status(), axum::http::StatusCode::NOT_FOUND);
        let text = dispatch.to_string();
        assert!(text.contains("worker:fixture/route"), "{text}");
        assert!(
            text.contains("/bundle/bin/x86_64-unknown-linux-gnu/local-route-worker"),
            "{text}"
        );
        // The item is not recorded on the error: left unclassified, never given
        // an invented binding.
        let no_item = anyhow::Error::new(EngineError::BinNotFound {
            bin: "local-route-worker".to_owned(),
            searched: "/p".to_owned(),
        });
        assert!(classify_prepared_session_admission_error(&no_item).is_none());
        // Text that only looks like the engine's message is not classified.
        let text_only = anyhow::anyhow!("binary `x` not found in bundle (searched: /p)");
        assert!(classify_prepared_session_admission_error(&text_only).is_none());
    }

    #[test]
    fn executable_search_requires_a_materialized_directory() {
        use ryeos_state::objects::ExternalContentManifestEntryKind::{Dir, File, Symlink};

        assert!(manifest_materializes_directory(".", [("bin/tool", File)]));
        assert!(manifest_materializes_directory(
            "bin",
            [("bin", Dir), ("bin/tool", File)]
        ));
        assert!(manifest_materializes_directory(
            "libexec",
            [("libexec/tool", File)]
        ));
        assert!(!manifest_materializes_directory(
            "bin",
            [("bin", File), ("bin/tool", File)]
        ));
        assert!(!manifest_materializes_directory("bin", [("bin", Symlink)]));
        assert!(!manifest_materializes_directory(
            "bin",
            [("sbin/tool", File)]
        ));
    }

    fn test_realization(
        id: &str,
        mount: &str,
        hash_seed: char,
    ) -> ryeos_engine::external_realization::RealizedExternalContent {
        ryeos_engine::external_realization::RealizedExternalContent {
            id: id.to_owned(),
            kind: ryeos_state::objects::ExternalContentKind::Tree,
            mode: ryeos_state::objects::ExternalContentMode::Pinned,
            manifest_hash: std::iter::repeat_n(hash_seed, 64).collect(),
            entry_count: 1,
            total_bytes: 1,
            mount_root: ryeos_state::objects::ExternalContentMountRoot::Project,
            mount: mount.to_owned(),
        }
    }

    #[test]
    fn content_target_projection_reuses_live_collision_and_search_bounds() {
        let valid = BTreeMap::from([(
            "runtime".to_owned(),
            vec![test_realization("toolchain", "opt/toolchain", 'a')],
        )]);
        let search = BTreeMap::from([(
            "runtime".to_owned(),
            vec![ExecutableSearchPathEntry {
                realization_id: "toolchain".to_owned(),
                relative_directory: "bin".to_owned(),
            }],
        )]);
        validate_content_target_aggregation(valid.clone(), search.clone()).unwrap();

        let duplicate_realization = BTreeMap::from([(
            "runtime".to_owned(),
            vec![
                test_realization("toolchain", "opt/toolchain", 'a'),
                test_realization("toolchain", "opt/other", 'b'),
            ],
        )]);
        assert!(
            validate_content_target_aggregation(duplicate_realization, search.clone()).is_err()
        );

        let duplicate_search = BTreeMap::from([(
            "runtime".to_owned(),
            vec![search["runtime"][0].clone(), search["runtime"][0].clone()],
        )]);
        assert!(validate_content_target_aggregation(valid, duplicate_search).is_err());
    }

    #[test]
    fn prepared_content_target_checks_authored_and_all_contributed_declarations() {
        use ryeos_engine::external_content::{DeclaringAuthority, ExternalContentDeclaration};
        use ryeos_state::objects::ExternalContentMountRoot::{ExecutionRuntime, Project};
        let mut contract = ryeos_engine::kind_registry::KindExternalContentDecl {
            realization_derived: "effective_external_realizations".into(),
            allowed_roots: vec![],
            allowed_mount_roots: vec![Project],
            max_declarations: 2,
            large_content: None,
        };
        let declaration = |id: &str, mount_root| {
            serde_json::from_value::<ExternalContentDeclaration>(json!({
                "id":id, "kind":"tree", "mode":"pinned", "digest":"a".repeat(64),
                "mount_root":mount_root, "mount":id
            }))
            .unwrap()
        };
        let own = json!({"external_content":[declaration("own", Project)]});
        let first = declaration("first", Project);
        let second = declaration("second", Project);
        let compile = |contract: &_, entries: &[_]| {
            combined_target_content_declarations(
                &own,
                DeclaringAuthority::Bundle("fixture"),
                contract,
                entries,
            )
        };
        assert_eq!(
            compile(&contract, std::slice::from_ref(&first))
                .unwrap()
                .len(),
            2
        );
        assert!(compile(&contract, &[first.clone(), second.clone()]).is_err());
        contract.max_declarations = 3;
        assert_eq!(
            compile(&contract, &[first.clone(), second]).unwrap().len(),
            3
        );
        assert!(compile(&contract, &[declaration("runtime", ExecutionRuntime)]).is_err());
        assert!(compile(&contract, &[declaration("own", Project)]).is_err());
        contract.allowed_mount_roots.push(ExecutionRuntime);
        assert!(compile(&contract, &[declaration("runtime", ExecutionRuntime)]).is_ok());
        // A future kind edit cannot change the copied receiving contract.
        let retained = serde_json::to_value(&contract).unwrap();
        contract.allowed_mount_roots.clear();
        let retained = serde_json::from_value(retained).unwrap();
        assert!(compile(&retained, &[first]).is_ok());
    }

    #[test]
    fn prepared_content_target_contracts_are_mandatory_and_exact_on_recovery() {
        let exact = retained_program_fixture("/fixture/worker.yaml", 'a');
        let policy = ryeos_engine::runtime_registry::LaunchContentExternalPolicy {
            allowed_mount_roots: vec![ryeos_state::objects::ExternalContentMountRoot::Project],
            max_declarations: 8,
            large_content_max_total_bytes: None,
        };
        let mut dependency = PreparedContentDependency {
            binding: "environment".into(),
            product_selections: Vec::new(),
            canonical_ref: exact.resolution_output.root_ref().into(),
            resolution: exact.resolution_output,
            targets: vec!["worker".into()],
            executable_search: vec![],
            target_content_contracts: BTreeMap::from([(
                "worker".into(),
                policy.declaration_contract(),
            )]),
            external_content_policy: policy,
        };
        dependency.validate().unwrap();
        let wire = serde_json::to_value(&dependency).unwrap();
        let decoded: PreparedContentDependency = serde_json::from_value(wire.clone()).unwrap();
        decoded.validate().unwrap();
        assert_eq!(
            serde_json::to_value(decoded.target_content_contracts).unwrap(),
            wire["target_content_contracts"]
        );
        let mut predecessor = wire;
        predecessor
            .as_object_mut()
            .unwrap()
            .remove("target_content_contracts");
        assert!(serde_json::from_value::<PreparedContentDependency>(predecessor).is_err());
        dependency.target_content_contracts.clear();
        assert!(dependency.validate().is_err());
    }

    #[test]
    fn prepared_content_cross_site_receiver_must_admit_the_retained_ceiling() {
        use ryeos_state::objects::ExternalContentMountRoot::{ExecutionRuntime, Project};
        let retained = ryeos_engine::kind_registry::KindExternalContentDecl {
            realization_derived: "effective_external_realizations".into(),
            allowed_roots: vec![],
            allowed_mount_roots: vec![Project, ExecutionRuntime],
            max_declarations: 4,
            large_content: Some(ryeos_engine::kind_registry::KindLargeContentGrant {
                max_total_bytes: Some(100),
            }),
        };
        require_receiving_content_contract(&retained, Some(&retained)).unwrap();
        assert!(require_receiving_content_contract(&retained, None).is_err());
        let mut receiving = retained.clone();
        receiving.allowed_mount_roots = vec![Project];
        assert!(require_receiving_content_contract(&retained, Some(&receiving)).is_err());
        receiving = retained.clone();
        receiving.max_declarations = 3;
        assert!(require_receiving_content_contract(&retained, Some(&receiving)).is_err());
        receiving = retained.clone();
        receiving.large_content = None;
        assert!(require_receiving_content_contract(&retained, Some(&receiving)).is_err());
        receiving = retained.clone();
        receiving.large_content.as_mut().unwrap().max_total_bytes = Some(99);
        assert!(require_receiving_content_contract(&retained, Some(&receiving)).is_err());
        receiving.large_content.as_mut().unwrap().max_total_bytes = None;
        require_receiving_content_contract(&retained, Some(&receiving)).unwrap();
    }

    fn resource_override_declaration() -> PersistentSessionDecl {
        PersistentSessionDecl {
            max_processes: 1,
            max_inflight_per_process: 1,
            max_address_space_bytes: 64 * 1024 * 1024,
            max_cpu_seconds: 1,
            real_uid_process_limit: 512,
            resource_overrides_path: Some(vec!["session_resources".to_owned()]),
            max_real_uid_process_limit: 4_096,
            max_address_space_bytes_ceiling: 128 * 1024 * 1024,
            max_cpu_seconds_ceiling: 100,
            request_timeout_ms_ceiling: 10_000,
            idle_timeout_ms_ceiling: 20_000,
            max_lifetime_seconds_ceiling: 603_600,
            ready_timeout_ms: 1,
            request_timeout_ms: 1,
            idle_timeout_ms: 1,
        }
    }

    #[test]
    fn signed_worker_resource_override_is_capped_and_frozen() {
        let mut declaration = resource_override_declaration();
        apply_resource_overrides(
            &mut declaration,
            &json!({"session_resources":{"real_uid_process_limit":1024}}),
        )
        .unwrap();
        assert_eq!(declaration.real_uid_process_limit, 1_024);

        let mut absent = resource_override_declaration();
        apply_resource_overrides(&mut absent, &json!({})).unwrap();
        assert_eq!(absent.real_uid_process_limit, 512);

        let mut excessive = resource_override_declaration();
        assert!(
            apply_resource_overrides(
                &mut excessive,
                &json!({"session_resources":{"real_uid_process_limit":4097}}),
            )
            .is_err()
        );

        let mut unknown = resource_override_declaration();
        assert!(
            apply_resource_overrides(&mut unknown, &json!({"session_resources":{"unknown":1}}),)
                .is_err()
        );
    }

    #[test]
    fn signed_worker_overrides_for_cpu_address_space_and_timeouts_are_capped() {
        let mut declaration = resource_override_declaration();
        apply_resource_overrides(
            &mut declaration,
            &json!({"session_resources":{
                "max_cpu_seconds":100,
                "max_address_space_bytes":128 * 1024 * 1024,
                "request_timeout_ms":10_000,
                "idle_timeout_ms":20_000
            }}),
        )
        .unwrap();
        assert_eq!(declaration.max_cpu_seconds, 100);
        assert_eq!(declaration.max_address_space_bytes, 128 * 1024 * 1024);
        assert_eq!(declaration.request_timeout_ms, 10_000);
        assert_eq!(declaration.idle_timeout_ms, 20_000);

        for (field, above) in [
            ("max_cpu_seconds", json!(101)),
            ("max_address_space_bytes", json!(128 * 1024 * 1024 + 1)),
            ("request_timeout_ms", json!(10_001)),
            ("idle_timeout_ms", json!(20_001)),
        ] {
            for refused in [above, json!(0)] {
                let mut declaration = resource_override_declaration();
                assert!(
                    apply_resource_overrides(
                        &mut declaration,
                        &json!({"session_resources":{ field: refused }}),
                    )
                    .is_err(),
                    "{field} must be refused outside (0, ceiling]"
                );
            }
        }
        let mut zero_uid = resource_override_declaration();
        assert!(
            apply_resource_overrides(
                &mut zero_uid,
                &json!({"session_resources":{"real_uid_process_limit":0}}),
            )
            .is_err()
        );
    }

    #[test]
    fn lifecycle_contract_freezes_the_signed_lifetime_ceiling() {
        let mut declaration = resource_override_declaration();
        declaration.max_lifetime_seconds_ceiling = 123_456;
        let contract = lifecycle_contract(&declaration).unwrap();
        assert_eq!(contract.max_lifetime_seconds_ceiling, 123_456);
    }

    fn retained_program_fixture(
        source_path: &str,
        body_digest_byte: char,
    ) -> PersistentSessionExactProgram {
        let resolution = ryeos_engine::resolution::ResolutionOutput {
            root: ryeos_engine::resolution::ResolvedAncestor {
                requested_id: "worker:fixture/session".to_owned(),
                resolved_ref: "worker:fixture/session".to_owned(),
                source_path: PathBuf::from(source_path),
                source_space: ryeos_engine::contracts::ItemSpace::Bundle,
                source_root: ryeos_engine::contracts::ItemSourceRoot::Bundle {
                    name: "fixture".to_owned(),
                },
                trust_class: ryeos_engine::resolution::TrustClass::TrustedBundle,
                signer_fingerprint: Some("f".repeat(64)),
                alias_resolution: None,
                added_by: ryeos_engine::resolution::ResolutionStepName::PipelineInit,
                raw_content: format!("body-{body_digest_byte}"),
                source_content_digest: body_digest_byte.to_string().repeat(64),
                raw_content_digest: body_digest_byte.to_string().repeat(64),
            },
            ancestors: Vec::new(),
            references_edges: Vec::new(),
            referenced_items: Vec::new(),
            step_outputs: BTreeMap::new().into_iter().collect(),
            effective_trust_class: ryeos_engine::resolution::TrustClass::TrustedBundle,
            composed: ryeos_engine::resolution::KindComposedView::identity(json!({
                "supported_target": {
                    "os": lillux::platform::current_target().os,
                    "arch": lillux::platform::current_target().arch,
                    "resources": []
                }
            })),
        };
        let digest = resolution.effective_definition_digest().unwrap();
        PersistentSessionExactProgram {
            effective_definition_digest: digest.as_str().to_owned(),
            resolution_output: ryeos_engine::resolution::RetainedResolutionOutput::capture(
                &resolution,
            ),
            evidence_attachments: Vec::new(),
        }
    }

    #[test]
    fn the_declared_workload_profile_is_read_from_the_launched_item() {
        let composed = json!({"workload_profile": "worker:claude-code/portable"});
        assert_eq!(
            declared_workload_profile("worker", &composed)
                .unwrap()
                .as_deref(),
            Some("worker:claude-code/portable")
        );
        // A worker that declares none is refused; any other kind carries none.
        let error = declared_workload_profile("worker", &json!({})).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("persistent_session_workload_profile_missing")
        );
        assert_eq!(declared_workload_profile("tool", &json!({})).unwrap(), None);
    }

    #[test]
    fn a_workers_capsule_must_carry_a_bounded_workload_profile_id() {
        let mut capsule = capsule_fixture(&retained_program_fixture("/fixture/worker.yaml", 'a'));
        capsule.exact_program = json!({"resolution_output": {"item_kind": "worker"}});
        capsule.exact_program_hash = canonical_hash(&capsule.exact_program).unwrap();
        capsule.workload_profile_id = None;
        let error = format!("{:#}", capsule.validate().unwrap_err());
        assert!(
            error.contains("persistent_session_workload_profile_missing"),
            "{error}"
        );
        capsule.workload_profile_id = Some(String::new());
        let error = format!("{:#}", capsule.validate().unwrap_err());
        assert!(
            error.contains("persistent_session_workload_profile_invalid"),
            "{error}"
        );
        capsule.workload_profile_id = Some("x".repeat(257));
        let error = format!("{:#}", capsule.validate().unwrap_err());
        assert!(
            error.contains("persistent_session_workload_profile_invalid"),
            "{error}"
        );
    }

    fn capsule_fixture(
        exact_program: &PersistentSessionExactProgram,
    ) -> AdmittedPersistentSessionCapsule {
        use ryeos_state::objects::{
            AdmittedDirectCommandClosure, AdmittedExecutionClosure, AdmittedLaunchArtifactIdentity,
            DirectExecutableIdentity, DirectRootSourceIdentity, DirectRuntimeIdentity,
            DirectRuntimeSourceSpace,
        };

        let exact_program = serde_json::to_value(exact_program).unwrap();
        let exact_program_hash = canonical_hash(&exact_program).unwrap();
        let executable_blob_hash = "e".repeat(64);
        let execution_path = ryeos_state::objects::admitted_direct_command_execution_path(
            &executable_blob_hash,
            std::path::Path::new("ryeos-session-exec"),
        )
        .unwrap();
        AdmittedPersistentSessionCapsule {
            workload_profile_id: None,
            external_candidate: None,
            schema: PERSISTENT_SESSION_CAPSULE_SCHEMA_VERSION,
            kind: PERSISTENT_SESSION_CAPSULE_KIND.to_owned(),
            exact_program,
            exact_program_hash,
            retained_product_selections: None,
            retained_external_runtime_qualification: None,
            retained_external_runtime_content_qualification: None,
            lifecycle: PersistentSessionLifecycleContract {
                max_processes: 1,
                max_inflight_per_process: 1,
                max_address_space_bytes: 64 * 1024 * 1024,
                max_cpu_seconds: 1,
                real_uid_process_limit: 1,
                ready_timeout_ms: 1,
                request_timeout_ms: 1,
                idle_timeout_ms: 1,
                max_lifetime_seconds_ceiling: 603_600,
            },
            wire: PersistentSessionWireContract {
                channel_env: "RYEOS_SESSION_FD".to_owned(),
                wire_protocol: "fixture.session".to_owned(),
                wire_version: 1,
                max_frame_bytes: 1024,
            },
            artifact_identity: AdmittedLaunchArtifactIdentity::DirectItemExecutor {
                executor_ref: "native:fixture".to_owned(),
                root_subject_source_content_digest: "a".repeat(64),
                root_subject_signer_fingerprint: Some("f".repeat(64)),
                root_subject_source_identity: DirectRootSourceIdentity::Bundle {
                    manifest_hash: "b".repeat(64),
                    manifest_signer_fingerprint: "f".repeat(64),
                },
                protocol_ref: "protocol:fixture/session".to_owned(),
                protocol_content_hash: "c".repeat(64),
                protocol_signer_fingerprint: "f".repeat(64),
                execution_plan_hash: lillux::sha256_hex(
                    lillux::canonical_json(&json!({})).unwrap().as_bytes(),
                ),
                executable_identity: DirectExecutableIdentity::CapturedContent {
                    content_hash: executable_blob_hash.clone(),
                },
                runtime_identity: DirectRuntimeIdentity {
                    runtime_ref: "runtime:fixture/session".to_owned(),
                    runtime_source_space: DirectRuntimeSourceSpace::Bundle,
                    runtime_content_hash: "6".repeat(64),
                    runtime_signer_fingerprint: "f".repeat(64),
                    runtime_bundle_manifest_hash: Some("7".repeat(64)),
                    runtime_bundle_signer_fingerprint: Some("f".repeat(64)),
                },
            },
            execution_closure: AdmittedExecutionClosure::DirectItemExecutor {
                execution_plan: json!({}),
                protocol_descriptor_document: "fixture protocol".to_owned(),
                command: AdmittedDirectCommandClosure::ContentAddressed {
                    executable_blob_hash,
                    execution_path,
                    host_origin: None,
                },
                admitted_project_root: Some(logical_admission_workspace()),
                recording_depths: Vec::new(),
            },
            execution_realization_hash: "8".repeat(64),
            source_binding_hash: None,
            structured_session_profile: None,
            executable_search: Vec::new(),
            process_environment: BTreeMap::new(),
            runtime_ref: "runtime:fixture/session".to_owned(),
            executor_ref: "native:fixture".to_owned(),
        }
    }

    const DEPTH_PROTOCOL_REF: &str = "protocol:ryeos/core/depth_session";

    /// A session capsule whose retained protocol document is signed by `key`,
    /// requires `required` and retains `depths` as the executor declarations.
    fn depth_session_capsule(
        key: &lillux::crypto::Ed25519SigningKey,
        required: &str,
        depths: &[(&str, &str)],
    ) -> AdmittedPersistentSessionCapsule {
        let body = format!(
            "kind: protocol\nname: depth_session\ncategory: ryeos/core\nabi_version: v1\n\
stdin: {{ shape: opaque }}\nstdout: {{ shape: opaque_bytes, mode: terminal }}\n\
env_injections: []\ncapabilities:\n  allows_pushed_head: false\n  allows_target_site: false\n  \
allows_detached: false\nlifecycle: {{ mode: managed }}\ncallback_channel: none\n\
recording_depth: {required}\nsession:\n  process_mode: pooled_requests\n  \
cleanup_authority: not_required\n  workspace_authority: runtime_workspace\n  \
network_authority: node_policy\n  runtime_env_allowlist: []\n  \
channel: inherited_unix_socket\n  channel_env: RYEOS_SESSION_FD\n  framing: u32_be_json\n  \
wire_protocol: fixture.session\n  wire_version: 1\n  max_frame_bytes: 4096\n"
        );
        let document = lillux::signature::sign_content(&body, key, "#", None);
        let fingerprint = lillux::signature::compute_fingerprint(&key.public_key());
        let mut capsule = capsule_fixture(&retained_program_fixture("/fixture/worker.yaml", 'a'));
        let ryeos_state::objects::AdmittedLaunchArtifactIdentity::DirectItemExecutor {
            protocol_ref,
            protocol_content_hash,
            protocol_signer_fingerprint,
            ..
        } = &mut capsule.artifact_identity
        else {
            unreachable!()
        };
        *protocol_ref = DEPTH_PROTOCOL_REF.to_owned();
        *protocol_content_hash = lillux::signature::content_hash(&body);
        *protocol_signer_fingerprint = fingerprint;
        let ryeos_state::objects::AdmittedExecutionClosure::DirectItemExecutor {
            execution_plan,
            protocol_descriptor_document,
            recording_depths,
            ..
        } = &mut capsule.execution_closure
        else {
            unreachable!()
        };
        *execution_plan = json!({
            "plan_id":"plan:depth", "root_executor_id":"tool:test/runtime",
            "root_ref":"tool:test/evaluate", "item_kind":"tool", "nodes":[],
            "entrypoint":"entry", "capabilities":{
                "requires_model":false, "requires_subprocess":true,
                "requires_network":false, "custom":[]
            },
            "materialization_requirements":[],
            "filesystem_authority_ceiling":"captured_execution",
            "network_authority_ceiling":"isolated",
            "target_requirement":null,
            "endpoint_requirement":{"kind":"local"},
            "external_endpoint_binding":null,
            "subprocess_limits":null, "resource_authority_ceiling":"node_policy",
            "cache_key":"depth", "executor_authorities":[]
        });
        *protocol_descriptor_document = document;
        *recording_depths = depths
            .iter()
            .map(
                |(protocol, depth)| ryeos_state::objects::AdmittedRecordingDepth {
                    protocol: (*protocol).to_owned(),
                    depth: (*depth).to_owned(),
                },
            )
            .collect();
        capsule
    }

    /// Session restore judges the recording depth the retained protocol
    /// requires from the retained executor declarations, with the typed code,
    /// before the holding and process-control checks are reached.
    #[test]
    fn a_retained_session_without_the_required_depth_is_refused_with_the_typed_code() {
        let key = lillux::crypto::Ed25519SigningKey::from_seed(&[91u8; 32]);
        let root = tempfile::tempdir().unwrap();
        let (_store, mut state) = ryeos_app::state::test_support::build(root.path()).unwrap();
        state.engine = Arc::new((*state.engine).clone().with_node_trust_store(
            ryeos_engine::trust::TrustStore::from_signers(vec![
                ryeos_engine::trust::TrustedSigner {
                    fingerprint: lillux::signature::compute_fingerprint(&key.public_key()),
                    verifying_key: key.public_key(),
                    label: None,
                },
            ]),
        ));
        let judge = |capsule: &AdmittedPersistentSessionCapsule| {
            let session = retained_session_protocol(&state.engine, capsule).unwrap();
            validate_retained_session_process_control(&state, capsule, &session)
        };
        let depth_refusal = |error: &anyhow::Error| {
            error.chain().find_map(|cause| {
                match cause.downcast_ref::<crate::dispatch_error::DispatchError>() {
                    Some(
                        dispatch
                        @ crate::dispatch_error::DispatchError::RecordingDepthUnavailable {
                            ..
                        },
                    ) => Some(dispatch.code().to_owned()),
                    _ => None,
                }
            })
        };

        let uncovered: [&[(&str, &str)]; 3] = [
            &[],
            &[("protocol:ryeos/core/other", "structured")],
            &[(DEPTH_PROTOCOL_REF, "captured")],
        ];
        for depths in uncovered {
            let error = judge(&depth_session_capsule(&key, "structured", depths))
                .expect_err("an uncovered depth was admitted on restore");
            assert_eq!(
                depth_refusal(&error).as_deref(),
                Some("recording_depth_unavailable"),
                "{error:#}"
            );
        }

        // A covering declaration, and an opaque protocol, pass the depth
        // judgement; nothing that follows may be reported as a depth refusal.
        for capsule in [
            depth_session_capsule(&key, "structured", &[(DEPTH_PROTOCOL_REF, "structured")]),
            depth_session_capsule(&key, "opaque", &[]),
        ] {
            if let Err(error) = judge(&capsule) {
                assert_eq!(depth_refusal(&error), None, "{error:#}");
            }
        }
    }

    fn downstream_identities(
        exact_program: &PersistentSessionExactProgram,
    ) -> (String, String, String) {
        let mut capsule = capsule_fixture(exact_program);
        let authority = capsule.authority();
        let realization = ryeos_state::objects::AdmittedExecutionRealization {
            schema: ryeos_state::objects::EXECUTION_REALIZATION_SCHEMA_VERSION,
            kind: ryeos_state::objects::ADMITTED_EXECUTION_REALIZATION_KIND.to_owned(),
            substrate_identity_hash: "1".repeat(64),
            substrate_attestation_hash: "2".repeat(64),
            launch_authority_digest: authority.digest().unwrap(),
            effective_definition_digest: exact_program.effective_definition_digest.clone(),
            artifact_identity_digest: authority.artifact_identity_digest().unwrap(),
            execution_closure_digest: authority.execution_closure_digest().unwrap(),
            contract_ref: "runtime:fixture/session".to_owned(),
            contract_digest: "3".repeat(64),
            components: Vec::new(),
            properties: BTreeMap::new(),
        };
        let realization_hash = realization.content_hash().unwrap();
        capsule.execution_realization_hash = realization_hash.clone();
        let capsule_hash = capsule.content_hash().unwrap();
        let coordinate = ryeos_provider_contract::RequestCoordinate {
            outer_effective_definition_digest: "4".repeat(64),
            transport: ryeos_provider_contract::TransportCoordinate::AdmittedLocalWorker {
                worker_ref: "worker:fixture/session".to_owned(),
                effective_definition_digest: exact_program.effective_definition_digest.clone(),
                capsule_hash: capsule_hash.clone(),
                execution_realization_hash: realization_hash.clone(),
            },
            provider_family: "local-fixture".to_owned(),
            provider_config_hash: "fixture-config".to_owned(),
            provider_config_value_digest: "5".repeat(64),
            provider_id: "local-fixture".to_owned(),
            profile_id: None,
            model_name: "fixture-model".to_owned(),
            public_headers: Vec::new(),
            credential_header_names: Vec::new(),
            body_sha256: "6".repeat(64),
            requested_output_ceiling: 1,
            credential_binding_hmac: "7".repeat(64),
            credential_authority_generation: "fixture-generation".to_owned(),
            authority_digest: "8".repeat(64),
            admitted_effect_class: Some(ryeos_effect_contract::EffectClass::Recorded),
        };
        let cache_key = coordinate.cache_key().unwrap();
        (capsule_hash, realization_hash, cache_key)
    }

    #[test]
    fn dependency_plan_authority_is_exact_and_never_wildcarded() {
        let EffectivePrincipal::Local(principal) =
            dependency_plan_principal("node-fp", "worker:fixture/session").unwrap()
        else {
            panic!("dependency plan principal must remain local node authority");
        };
        assert_eq!(principal.fingerprint, "node-fp");
        assert_eq!(principal.scopes, ["ryeos.execute.worker.fixture/session"]);
    }

    #[test]
    fn dependency_plan_authority_refuses_suffixes() {
        let error =
            dependency_plan_principal("node-fp", "worker:fixture/session@t:now").unwrap_err();
        assert!(error.to_string().contains("exact and unsuffixed"));
    }

    #[test]
    fn persistent_session_workspace_identity_is_node_path_independent() {
        let logical = logical_admission_workspace();
        assert_eq!(
            logical,
            std::path::Path::new("/ryeos/persistent-session-workspace")
        );
        assert!(!logical.starts_with("/tmp"));
        assert!(!logical.to_string_lossy().contains("cache"));
    }

    #[test]
    fn node_owned_runtime_view_is_snapshot_excluded_and_rejects_symlink_collisions() {
        use std::os::unix::fs::symlink;

        let workspace = tempfile::tempdir().unwrap();
        let view = create_node_owned_runtime_view(workspace.path()).unwrap();
        assert_eq!(
            view.path().strip_prefix(workspace.path()).unwrap(),
            std::path::Path::new(".ryeos/cache/ryeos-runtime")
        );
        assert!(
            ryeos_state::project_sync::is_project_snapshot_floor_excluded(
                ".ryeos/cache/ryeos-runtime/structured-session"
            )
        );

        let colliding_workspace = tempfile::tempdir().unwrap();
        symlink("/tmp", colliding_workspace.path().join(".ryeos")).unwrap();
        let error = create_node_owned_runtime_view(colliding_workspace.path()).unwrap_err();
        assert!(
            format!("{error:#}").contains("runtime-view component `.ryeos`"),
            "got {error:#}"
        );
    }

    #[test]
    fn prepared_runtime_views_borrow_exact_workspace_not_replacement_path() {
        use ryeos_engine::protocols::descriptor::PersistentSessionWorkspaceAuthority;
        use ryeos_state::objects::{SessionProcessEnvironmentValue, SessionRuntimeViewDelivery};
        let root = tempfile::tempdir().unwrap();
        let workspace = root.path().join("project");
        std::fs::create_dir(&workspace).unwrap();
        let view = {
            let _lease = lillux::try_retain_fork_sensitive_descriptors().unwrap();
            lillux::PinnedDirectory::open(&workspace)
                .unwrap()
                .unwrap()
                .into_inherited_descriptor_path()
                .unwrap()
        };
        let original = root.path().join("original");
        std::fs::rename(&workspace, &original).unwrap();
        std::fs::create_dir(&workspace).unwrap();
        let mut capsule = capsule_fixture(&retained_program_fixture("/fixture/worker.yaml", 'a'));
        capsule.process_environment.insert(
            "CARGO_HOME".to_owned(),
            SessionProcessEnvironmentValue::RuntimeViewDirectory {
                relative_path: "cargo/home".to_owned(),
            },
        );
        let (prepared, mounts) = prepare_session_process_environment(
            &capsule,
            &workspace,
            Some(&view),
            PersistentSessionWorkspaceAuthority::RuntimeWorkspace,
            true,
        )
        .unwrap();
        assert_eq!(mounts.len(), 1);
        assert!(matches!(
            prepared.runtime_view_delivery,
            SessionRuntimeViewDelivery::MountedNamespace { .. }
        ));
        assert!(
            original
                .join(".ryeos/cache/ryeos-runtime/cargo/home")
                .is_dir()
        );
        assert!(!workspace.join(".ryeos").exists());
        assert!(
            prepare_session_process_environment(
                &capsule,
                &workspace,
                None,
                PersistentSessionWorkspaceAuthority::RuntimeWorkspace,
                true,
            )
            .is_err()
        );
        let (disabled, mounts) = prepare_session_process_environment(
            &capsule,
            &workspace,
            None,
            PersistentSessionWorkspaceAuthority::RuntimeWorkspace,
            false,
        )
        .unwrap();
        assert!(matches!(
            disabled.runtime_view_delivery,
            SessionRuntimeViewDelivery::DescriptorWorkspace
        ));
        assert!(mounts.is_empty());
        assert!(!workspace.join(".ryeos").exists());

        let (scratch, mounts) = prepare_session_process_environment(
            &capsule,
            &workspace,
            None,
            PersistentSessionWorkspaceAuthority::EphemeralScratch,
            true,
        )
        .unwrap();
        assert!(matches!(
            scratch.runtime_view_delivery,
            SessionRuntimeViewDelivery::MountedNamespace { .. }
        ));
        assert_eq!(mounts.len(), 1);
        assert!(
            workspace
                .join(".ryeos/cache/ryeos-runtime/cargo/home")
                .is_dir()
        );
    }

    #[test]
    fn structured_session_baseline_does_not_require_enforced_isolation() {
        use std::os::unix::fs::PermissionsExt as _;

        let source_root = tempfile::tempdir().unwrap();
        let source_directory = lillux::PinnedDirectory::open(source_root.path())
            .unwrap()
            .unwrap();
        std::fs::write(
            source_root.path().join("baseline.toml"),
            b"setting = true\n",
        )
        .unwrap();
        let state_root = tempfile::tempdir().unwrap();
        let profile = ryeos_state::objects::AdmittedStructuredSessionProfile {
            profile_hash: "a".repeat(64),
            contract: json!({"fixture": true}),
            schema_hashes: BTreeMap::from([("fixture.json".to_owned(), "b".repeat(64))]),
            baseline_source: "baseline.toml".to_owned(),
            baseline_destination: "config.toml".to_owned(),
            configuration_absence: ryeos_state::objects::ConfigurationAbsence {
                absolute_paths: Vec::new(),
                startup_ancestor_paths: Vec::new(),
                route_ancestor_paths: Vec::new(),
            },
            auxiliary_configs: Vec::new(),
            runtime_configs: Vec::new(),
        };

        let overlay = prepare_structured_session_baseline(
            &profile,
            &source_directory,
            state_root.path(),
            false,
        )
        .unwrap();

        assert!(overlay.is_none());
        let destination = state_root.path().join("config.toml");
        assert_eq!(std::fs::read(&destination).unwrap(), b"setting = true\n");
        assert_eq!(
            std::fs::metadata(&destination)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o400
        );
        std::fs::set_permissions(&destination, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::write(&destination, b"workload = true\n").unwrap();
        let overlay = prepare_structured_session_baseline(
            &profile,
            &source_directory,
            state_root.path(),
            false,
        )
        .unwrap();
        assert!(overlay.is_none());
        assert_eq!(std::fs::read(&destination).unwrap(), b"setting = true\n");
        assert_eq!(
            std::fs::metadata(destination).unwrap().permissions().mode() & 0o777,
            0o400
        );
        // Enforced launch must construct its read-only overlay directly from
        // the same pinned source authority, without a worker mount in this
        // process's namespace. A nested baseline is relative to the captured
        // manifest root, exactly as it was during profile compilation.
        std::fs::create_dir(source_root.path().join("nested")).unwrap();
        std::fs::write(
            source_root.path().join("nested/baseline.toml"),
            b"nested = true\n",
        )
        .unwrap();
        let mut nested = profile;
        nested.baseline_source = "nested/baseline.toml".to_owned();
        let overlay = prepare_structured_session_baseline(
            &nested,
            &source_directory,
            state_root.path(),
            true,
        )
        .unwrap();
        assert!(overlay.is_some());
        assert_eq!(
            std::fs::read(state_root.path().join("config.toml")).unwrap(),
            b"nested = true\n"
        );
        std::os::unix::fs::symlink("baseline.toml", source_root.path().join("linked.toml"))
            .unwrap();
        nested.baseline_source = "linked.toml".to_owned();
        assert!(
            prepare_structured_session_baseline(
                &nested,
                &source_directory,
                state_root.path(),
                true,
            )
            .is_err()
        );
    }

    #[test]
    fn runtime_configuration_preparation_never_writes_a_host_destination() {
        use ryeos_state::objects::{
            AdmittedStructuredSessionProfile, SessionRuntimeConfigurationFile,
        };
        let source = tempfile::tempdir().unwrap();
        let state = tempfile::tempdir().unwrap();
        std::fs::write(source.path().join("baseline.conf"), b"baseline=true\n").unwrap();
        std::fs::write(source.path().join("policy.conf"), b"closed=true\n").unwrap();
        let directory = lillux::PinnedDirectory::open(source.path())
            .unwrap()
            .unwrap();
        let destination = "/etc/qualification-runtime-policy";
        let before = std::fs::read(destination).ok();
        let profile = AdmittedStructuredSessionProfile {
            profile_hash: "a".repeat(64),
            contract: json!({"fixture":true}),
            schema_hashes: BTreeMap::new(),
            baseline_source: "baseline.conf".into(),
            baseline_destination: "baseline.conf".into(),
            configuration_absence: ryeos_state::objects::ConfigurationAbsence {
                absolute_paths: Vec::new(),
                startup_ancestor_paths: Vec::new(),
                route_ancestor_paths: Vec::new(),
            },
            auxiliary_configs: Vec::new(),
            runtime_configs: vec![SessionRuntimeConfigurationFile {
                source: "policy.conf".into(),
                destination: destination.into(),
            }],
        };
        assert!(
            prepare_structured_session_configurations(&profile, &directory, state.path(), false)
                .is_err()
        );
        assert_eq!(std::fs::read_dir(state.path()).unwrap().count(), 0);
        let mounts =
            prepare_structured_session_configurations(&profile, &directory, state.path(), true)
                .unwrap();
        assert_eq!(mounts.len(), 2);
        assert_eq!(std::fs::read_dir(state.path()).unwrap().count(), 1);
        assert_eq!(std::fs::read(destination).ok(), before);
    }

    #[test]
    fn auxiliary_configuration_preparation_requires_read_only_authority() {
        use ryeos_state::objects::{AdmittedStructuredSessionProfile, SessionConfigurationFile};
        let source = tempfile::tempdir().unwrap();
        let state = tempfile::tempdir().unwrap();
        std::fs::write(source.path().join("baseline.conf"), b"baseline=true\n").unwrap();
        std::fs::write(source.path().join("environment.conf"), b"local=false\n").unwrap();
        let source_directory = lillux::PinnedDirectory::open(source.path())
            .unwrap()
            .unwrap();
        let profile = AdmittedStructuredSessionProfile {
            profile_hash: "a".repeat(64),
            contract: json!({"fixture":true}),
            schema_hashes: BTreeMap::new(),
            baseline_source: "baseline.conf".into(),
            baseline_destination: "runtime.conf".into(),
            configuration_absence: ryeos_state::objects::ConfigurationAbsence {
                absolute_paths: Vec::new(),
                startup_ancestor_paths: Vec::new(),
                route_ancestor_paths: Vec::new(),
            },
            auxiliary_configs: vec![SessionConfigurationFile {
                source: "environment.conf".into(),
                destination: "environment.conf".into(),
            }],
            runtime_configs: Vec::new(),
        };
        assert!(
            prepare_structured_session_configurations(
                &profile,
                &source_directory,
                state.path(),
                false,
            )
            .is_err()
        );
        assert_eq!(std::fs::read_dir(state.path()).unwrap().count(), 0);
        let mounts = prepare_structured_session_configurations(
            &profile,
            &source_directory,
            state.path(),
            true,
        )
        .unwrap();
        assert_eq!(mounts.len(), 2);
        assert_eq!(
            std::fs::read(state.path().join("environment.conf")).unwrap(),
            b"local=false\n"
        );
    }

    #[test]
    fn external_candidate_capsule_cannot_omit_or_invent_its_program_authority() {
        use ryeos_state::external_execution::admission::{
            AdmittedExternalCandidateProgram, ExternalCandidateProcFilesystem,
            ExternalCandidateRequirement, ExternalCandidateRuntimeRecipe, PROTOCOL,
        };
        let mut capsule = capsule_fixture(&retained_program_fixture("/fixture/worker.yaml", 'a'));
        capsule.validate().unwrap();
        require_candidate_connector_ready(capsule.external_candidate.as_ref()).unwrap();
        let original = capsule.authority().digest().unwrap();
        let mut missing = serde_json::to_value(&capsule).unwrap();
        missing
            .as_object_mut()
            .unwrap()
            .remove("external_candidate");
        assert!(AdmittedPersistentSessionCapsule::from_current_value(&missing).is_err());
        let runtime_recipe = ExternalCandidateRuntimeRecipe {
            schema: 2,
            runtime_mount_destination: "/runtime".into(),
            executable_relative_path: "bin/codex".into(),
            argv0: "codex".into(),
            arguments: vec!["exec-server".into(), "--listen".into(), "stdio".into()],
            cwd: "/workspace".into(),
            environment: std::collections::BTreeMap::new(),
            max_stdout_bytes: 1024 * 1024,
            max_stderr_bytes: 1024 * 1024,
            proc_filesystem: ExternalCandidateProcFilesystem::PidNamespaceNested,
            contain_process_group: false,
            nested_sandbox: true,
        };
        let runtime_recipe_digest = runtime_recipe.digest().unwrap();
        let requirement = ExternalCandidateRequirement {
            schema: 7,
            required_lifecycle_capabilities: Default::default(),
            protocol: PROTOCOL.into(),
            connector_protocol:
                ryeos_state::external_execution::admission::CONNECTOR_PROTOCOL.into(),
            execution_route: ryeos_state::external_execution::admission::ExternalCandidateExecutionRoute::ConnectorOnly,
            provider_declaration_id: "codex-hosted".into(),
            provider_configuration_destination: "environments.toml".into(),
            runtime_product_declaration_id: "candidate_runtime".into(),
            runtime_authority: ryeos_state::external_execution::admission::ExternalCandidateRuntimeAuthority::CapturedProduct,
            runtime_recipe,
        };
        let qualification_use =
            ryeos_state::external_execution::admission::test_support::fixture_qualification_use(
                &requirement,
            )
            .unwrap();
        capsule.external_candidate = Some(AdmittedExternalCandidateProgram {
            requirement,
            qualification_use,
            runtime_manifest_kind: ryeos_state::objects::EXTERNAL_CONTENT_MANIFEST_KIND.into(),
            runtime_manifest_hash: "1".repeat(64),
            runtime_source: ryeos_state::external_execution::admission::ExternalCandidateRuntimeSource::CapturedProduct { witness_hash: "2".repeat(64) },
            qualification_attestation_hash: "3".repeat(64),
            selection_identity_digest: "4".repeat(64),
            runtime_recipe_digest,
            placement: ryeos_state::external_execution::admission::ExternalProgramPlacement {
                workload_class: "fixture.workload".into(),
                lease: Vec::new(),
                guest: Vec::new(),
                ready_timeout_ms: 60_000,
            },
        });
        assert_ne!(original, capsule.authority().digest().unwrap());
        assert!(
            capsule
                .validate()
                .unwrap_err()
                .to_string()
                .contains("signed profile")
        );
        assert!(
            require_candidate_connector_ready(capsule.external_candidate.as_ref())
                .unwrap_err()
                .to_string()
                .contains("protected connector")
        );
    }

    #[test]
    fn persistent_session_capsule_identity_excludes_resolution_diagnostic_paths() {
        let first = retained_program_fixture("/opt/first/worker.yaml", 'a');
        let second = retained_program_fixture("/srv/second/worker.yaml", 'a');
        let first_capsule = capsule_fixture(&first);
        let second_capsule = capsule_fixture(&second);

        assert_eq!(
            first_capsule.exact_program_hash,
            second_capsule.exact_program_hash
        );
        assert_eq!(
            first_capsule.authority().digest().unwrap(),
            second_capsule.authority().digest().unwrap()
        );
        assert_eq!(
            first_capsule.content_hash().unwrap(),
            second_capsule.content_hash().unwrap()
        );
        assert_eq!(
            downstream_identities(&first),
            downstream_identities(&second)
        );
        let canonical = lillux::canonical_json(&first_capsule.exact_program).unwrap();
        assert!(!canonical.contains("/opt/first"));
        assert!(!canonical.contains("/srv/second"));

        let changed_capsule =
            capsule_fixture(&retained_program_fixture("/opt/first/worker.yaml", 'b'));
        assert_ne!(
            first_capsule.exact_program_hash,
            changed_capsule.exact_program_hash
        );
        assert_ne!(
            first_capsule.content_hash().unwrap(),
            changed_capsule.content_hash().unwrap()
        );
        assert_ne!(
            downstream_identities(&first),
            downstream_identities(&retained_program_fixture("/opt/first/worker.yaml", 'b'))
        );
    }
}
