//! Typed dispatch errors with explicit HTTP status mapping.
//!
//! Each enumerated variant carries the structured fields callers need
//! to reason about the failure, plus a `http_status()` method that
//! the execute response mode consults exactly once per request. Status
//! mapping is by variant, never by matching substrings of an error
//! message.
//!
//! The variant names — and the `http_status()` arms — are the source
//! of truth for `/execute` non-200 surfaces. The pin tests in
//! `crates/bin/daemon/tests/node_misc/dispatch_pin.rs` lock the resulting status codes and
//! JSON shapes; if a future variant changes the status mapping, the
//! pin test catches it before the HTTP contract drifts.
//!
//! Operator-fixable failures are distinct variants with honest status
//! codes: cap denial → 403, manifest miss → 502, push-first → 409,
//! unknown service handler → 502, materialization error → 502. Only
//! truly unexpected internal errors are 500.

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::http::StatusCode;
use ryeos_handler_protocol::LaunchDiagnosticScalarWire;

/// Per-field violation details carried by
/// `DispatchError::ComposedValueContractViolation`. Structured so the
/// wire envelope can include individual violation entries matching the
/// `items.effective` `contract_violation` shape.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ContractViolationDetails {
    pub errors: Vec<ContractViolationEntry>,
    pub warnings: Vec<ContractViolationEntry>,
}

/// A single field-level violation within a contract-violation report.
#[derive(Debug, Clone, serde::Serialize)]
pub struct ContractViolationEntry {
    pub path: String,
    pub code: String,
    pub expected: String,
    pub found: String,
}

impl ContractViolationDetails {
    /// Build from a `ryeos_engine::contracts::InstanceValidationReport`.
    pub fn from_report(report: &ryeos_engine::contracts::InstanceValidationReport) -> Self {
        let to_entry = |v: &ryeos_engine::contracts::InstanceViolation| ContractViolationEntry {
            path: v.path.clone(),
            code: v.code.to_string(),
            expected: v.expected.clone(),
            found: v.found.clone(),
        };
        Self {
            errors: report.errors.iter().map(to_entry).collect(),
            warnings: report.warnings.iter().map(to_entry).collect(),
        }
    }
}

#[derive(thiserror::Error, Debug)]
pub enum DispatchError {
    #[error("invalid item ref '{0}': {1}")]
    InvalidRef(String, String),
    #[error("kind '{kind}' is not root-executable: {detail}")]
    NotRootExecutable { kind: String, detail: String },
    /// One item name exists in more than one format in the folder that would
    /// win resolution. Resolution never ranks formats silently; the operator
    /// keeps exactly one of the candidate files.
    #[error(
        "item '{item_ref}' exists in more than one format in {space} ({}); keep exactly one of these files",
        candidates.join(", ")
    )]
    AmbiguousItemFormats {
        item_ref: String,
        space: String,
        candidates: Vec<String>,
    },
    /// A project file sits inside a namespace an installed bundle owns or is
    /// named for. The
    /// project cannot shadow it; the file moves to the project's own
    /// namespace and whatever named it is repointed.
    #[error(
        "project file {project_path} for '{item_ref}' is inside namespace '{namespace}' owned by (or named for) installed bundle '{bundle}'; a project cannot shadow an installed bundle's namespace or name"
    )]
    ReservedNamespaceShadow {
        item_ref: String,
        namespace: String,
        bundle: String,
        project_path: String,
    },
    #[error("insufficient capabilities for runtime '{runtime}': required {required:?} ({refusal})")]
    InsufficientCaps {
        runtime: String,
        required: Vec<String>,
        /// The one check's refusal: its code and message.
        refusal: String,
    },
    #[error("alias cycle detected resolving '{root_ref}': visited {visited:?}")]
    AliasCycle {
        root_ref: String,
        visited: Vec<String>,
    },
    #[error("alias chain exceeded MAX_HOPS ({max_hops}) resolving '{root_ref}'")]
    AliasChainTooLong { root_ref: String, max_hops: usize },
    #[error("schema misconfigured for kind '{kind}': {detail}")]
    SchemaMisconfigured { kind: String, detail: String },
    /// `Display` is the bare reason — pin tests assert byte-equality
    /// of the wording (`"detached mode not yet supported for native runtimes"`,
    /// etc.). The variant name carries the diagnostic context.
    #[error("{reason}")]
    CapabilityRejected { reason: String },
    /// A webhook handler's directive run has no owner to run under. `code` is
    /// one of the stable codes of `ryeos_app::route_handler_owner`.
    #[error("{code}: {message}")]
    HandlerDirectiveRefused { code: String, message: String },
    /// A launch declares a node requirement this node's signed capability
    /// report does not meet, or cannot be judged against. The refusal keeps
    /// its own code and, for an unmet requirement, every unmet entry as data.
    /// `Display` is the refusal's message.
    #[error("{}", .0.message)]
    NodeRequirementRefused(ryeos_app::node_requirement_admission::NodeRequirementRefused),
    #[error("streaming dispatch outcome is not implemented")]
    StreamingNotImplemented,
    /// The daemon is shutting down and admits no new dispatch.
    #[error("the daemon is shutting down; the dispatch was not started")]
    ShuttingDown,
    #[error("project source error: {0}")]
    ProjectSource(String),
    /// The person's own bundles could not join the launch: the registrations
    /// cannot be read (503) or a bundle has a node bundle's name (409).
    #[error("{code}: {detail}")]
    OwnBundles { code: &'static str, detail: String },
    // ── operator-fixable failures (not 500) ───────────────────────
    /// Service handler not found in the in-process handler registry.
    /// The kind schema declared `InProcessHandler { Services }` but
    /// no handler matched the item's service name.
    #[error(
        "service handler not found for '{service_ref}' in {registry}; available: [{available}]"
    )]
    ServiceHandlerMissing {
        service_ref: String,
        registry: String,
        available: String,
    },
    /// Service capability denied — the caller lacks the scope required
    /// by the service handler's declared capabilities.
    #[error(
        "service '{service_ref}' denied: caller scopes {caller_scopes:?} do not include required '{required}' ({reason_code}: {reason})"
    )]
    ServiceCapDenied {
        service_ref: String,
        required: String,
        caller_scopes: Vec<String>,
        /// The authority check's typed reason (`capability_missing`,
        /// `scope_outside`, `resource_outside`, `condition_unmet`).
        reason_code: &'static str,
        reason: String,
    },
    /// The node could not tell whether the caller's grant allows the service:
    /// a cause of the node's own, never a missing or unmet piece of the grant.
    #[error("service '{service_ref}': authority unavailable: {cause}")]
    AuthorityUnavailable { service_ref: String, cause: String },
    /// The service handler itself refused the call as forbidden, for the
    /// reason it gives. The caller held the service's declared capabilities
    /// (that check is `ServiceCapDenied`); this is the handler's own rule.
    #[error("service '{service_ref}' refused: {reason}")]
    ServiceRefused { service_ref: String, reason: String },
    /// Service is unavailable in the current execution mode (e.g.
    /// daemon-only service called from offline/standalone mode).
    #[error("service '{service_ref}' is unavailable in {mode} mode (requires {requires})")]
    ServiceUnavailable {
        service_ref: String,
        mode: String,
        requires: String,
    },
    /// The service item itself was not found in any installed bundle,
    /// project, or user space. Distinct from `ServiceHandlerMissing`
    /// (item YAML resolved but no compiled handler matched the
    /// endpoint): this means the bundle that ships the service item is
    /// not installed on this node. Carries the installed-bundle list so
    /// a remote operator can fix the deployment without source-level
    /// debugging.
    #[error(
        "service item '{service_ref}' was not found in installed bundles (installed: [{}])",
        installed_bundles.join(", ")
    )]
    ServiceNotInstalled {
        service_ref: String,
        installed_bundles: Vec<String>,
        searched_spaces: Vec<String>,
    },
    /// Subprocess executor missing — the resolved item's executor_ref
    /// does not correspond to a known executor.
    #[error("subprocess executor missing for '{item_ref}': {detail}")]
    SubprocessExecutorMissing { item_ref: String, detail: String },
    /// Root item has no executor_id. Terminal executors use
    /// `executor_id: null` to end a chain and are not launchable as
    /// root tools.
    #[error("root executor missing for '{item_ref}': {detail}")]
    RootExecutorMissing { item_ref: String, detail: String },
    /// A direct tool launch named a predecessor thread. Direct tools have no
    /// continuation admission, so the launch is refused before resolution or
    /// any secret access.
    #[error(
        "direct tool '{item_ref}' cannot continue thread '{previous_thread_id}': continuations run through the successor launch with the predecessor's sealed root request"
    )]
    DirectContinuationUnsupported {
        item_ref: String,
        previous_thread_id: String,
    },
    /// Subprocess run failed — the waited or detached run encountered
    /// an error after resolution succeeded.
    #[error("subprocess run failed for '{item_ref}': {detail}")]
    SubprocessRunFailed {
        item_ref: String,
        /// The step that failed (`run`, `settle`, `observe`, `join`, ...),
        /// answered as a typed field.
        step: String,
        detail: String,
        /// The thread whose diagnostics hold the reason, set only when that
        /// record was stored.
        thread_id: Option<String>,
        /// A code from a closed set naming what failed, never text from the
        /// cause chain.
        cause: Option<&'static str>,
    },
    /// A daemon-owned restartable launch resolved only mutable node-policy
    /// executable authority. Refuse before thread birth rather than silently
    /// weakening its lifecycle contract.
    #[error("execution '{item_ref}' is not restart eligible: {reason}")]
    ExecutionNotRestartEligible {
        item_ref: String,
        reason: String,
        remediation: String,
    },
    /// Runtime binary materialization failed — the native executor
    /// could not be resolved from the bundle CAS.
    #[error("runtime materialization failed for '{executor_ref}': {detail}")]
    RuntimeMaterializationFailed {
        executor_ref: String,
        detail: String,
    },
    /// A pre-minted launch reservation was cancelled before thread creation or
    /// the irreversible spawn handoff.
    #[error("launch was cancelled before {stage}")]
    LaunchCancelled { stage: &'static str },
    /// A declared required secret was not found in any source.
    /// Generic at the dispatch layer; the `source_kind`/`source_name`
    /// fields attribute which subsystem demanded the secret without
    /// coupling this generic error to any executable kind. The
    /// secret resolves from sealed vault, daemon host env, or `.env`
    /// overlay; `remediation` carries the actionable string.
    #[error(
        "required secret missing for '{item_ref}': `{env_var}` was not found in sealed vault, daemon host environment, or `.env` overlay (source: {source_kind}/{source_name})"
    )]
    RequiredSecretMissing {
        item_ref: String,
        env_var: String,
        source_kind: String,
        source_name: String,
        remediation: String,
    },
    /// Runtime launch-contract validation or its trusted preparer rejected the
    /// request before spawn. The code/classification are protocol-owned and
    /// remain generic at this layer.
    #[error("launch preparation failed ({code}/{classification}): {message}")]
    LaunchPreparationFailed {
        code: String,
        message: String,
        classification: String,
        binding: Option<String>,
        details: Box<BTreeMap<String, LaunchDiagnosticScalarWire>>,
    },
    #[error("launch policy rejected request ({code}): {message}")]
    LaunchPolicyForbidden {
        code: String,
        message: String,
        binding: Option<String>,
    },
    #[error("launch resource was not found ({code}): {message}")]
    LaunchResourceNotFound {
        code: String,
        message: String,
        binding: Option<String>,
    },
    /// A content binding refusal a caller cures itself, kept by its typed
    /// refusal so the fixed code survives to a scheduled fire's record.
    #[error("launch resource was not found ({}): {message}", refusal.code())]
    LaunchContentBindingRefused {
        refusal: crate::execution::launch_refusal::LaunchPreparationRefusal,
        message: String,
        binding: Option<String>,
    },
    #[error("ref bindings are not applicable to the resolved {class} dispatch path")]
    RefBindingNotApplicable { class: String },
    /// Project source push-first — the project has not been pushed to
    /// the daemon's CAS before execution was requested. The Display
    /// is the bare wording (e.g. `"no pushed HEAD for project '<path>' \
    /// — push first"`) so the pin in `dispatch_pin.rs::\
    /// pin_native_runtime_with_pushed_head` holds byte-identically. The
    /// HTTP layer maps this variant to 409.
    #[error("{0}")]
    ProjectSourcePushFirst(String),
    /// Project source checkout failed — the pushed HEAD snapshot
    /// could not be checked out from CAS.
    #[error("project source checkout failed: {0}")]
    ProjectSourceCheckoutFailed(String),
    // ── Method dispatch errors ─────────────────────────────────────
    /// The requested method is not declared on the kind's schema.
    #[error("unknown method '{requested}' for kind '{kind}'; declared methods: [{declared}]")]
    UnknownMethod {
        kind: String,
        requested: String,
        declared: String,
    },
    /// A required arg for the method is missing or has wrong type.
    #[error("invalid arg for method '{method}': {reason}")]
    MethodInvalidArg { method: String, reason: String },
    /// The method's runtime returned a structured failure.
    #[error("method '{method}' on kind '{kind}' failed: {reason}")]
    MethodFailed {
        kind: String,
        method: String,
        reason: String,
    },
    /// The method returned NotImplemented (phase gate).
    #[error("method '{method}' on kind '{kind}' is not implemented (phase {phase})")]
    MethodNotImplemented {
        kind: String,
        method: String,
        phase: u8,
    },
    /// Projection invariant violated during slim-payload construction.
    #[error("projection invariant violated: {reason}")]
    ProjectionInvariant { reason: String },
    /// Protocol descriptor not found in the protocol registry.
    #[error("protocol `{0}` not registered")]
    ProtocolNotRegistered(String),
    /// The protocol's declared recording depth is not one the resolved
    /// executor provides; refused before anything is spawned.
    #[error("{reason}")]
    RecordingDepthUnavailable { reason: String },
    /// An item's `recording_depths` names a protocol the item does not run
    /// under itself; refused before anything is spawned.
    #[error("{reason}")]
    RecordingDepthForeignProtocol { reason: String },
    /// Streaming protocol cannot be invoked with launch_mode=detached.
    #[error("streaming protocols cannot be invoked with launch_mode=detached")]
    StreamingNotDetachable,
    /// Invalid launch_mode value.
    #[error("invalid launch_mode: {other}")]
    InvalidLaunchMode { other: String },
    /// Caller lacks a required capability for the dispatch role.
    /// Mapped to 403 by the HTTP layer with body `{ "required_cap": "..." }`.
    #[error("missing required capability: {required}")]
    MissingCap { required: String },
    /// The requested resource was not found, or the caller is not
    /// authorised to know it exists. Maps to 404.
    #[error("not found")]
    NotFound,
    /// State conflict — the request collides with existing state the caller
    /// cannot override but is entitled to be told about (e.g. a deploy
    /// reconcile touching a schedule owned by another principal). The
    /// `Display` is the bare actionable message. Maps to 409.
    #[error("{0}")]
    Conflict(String),
    /// Exact machine-readable error supplied by a typed service handler.
    #[error("structured service error: {code}")]
    StructuredService {
        code: String,
        status: u16,
        body: serde_json::Value,
    },
    // ── Target-site forwarding errors ────────────────────────────
    /// The requested target site is not configured as a remote.
    #[error("unknown target site '{target_site_id}'; configured sites: [{known_sites}]")]
    UnknownTargetSite {
        target_site_id: String,
        known_sites: String,
    },
    /// The target-site request shape is outside unary forwarding v1.
    #[error("target site '{target_site_id}' is unsupported for this request: {reason}")]
    TargetSiteUnsupported {
        target_site_id: String,
        reason: String,
    },
    /// Target-site resolution or project binding failed before remote I/O.
    #[error("target site '{target_site_id}' resolution failed: {detail}")]
    TargetSiteResolutionFailed {
        target_site_id: String,
        detail: String,
    },
    /// Pull-back found local workspace changes since the remote push.
    #[error("target site '{target_site_id}' pull conflict: {detail}")]
    TargetSiteForwardConflict {
        target_site_id: String,
        detail: String,
    },
    /// Remote site, remote CAS, or returned remote snapshot failed.
    #[error("target site '{target_site_id}' remote failure: {detail}")]
    TargetSiteForwardBadGateway {
        target_site_id: String,
        detail: String,
    },
    /// Local forwarding orchestration failed unexpectedly.
    #[error("target site '{target_site_id}' forward failed internally: {detail}")]
    TargetSiteForwardInternal {
        target_site_id: String,
        detail: String,
    },
    /// Composed descriptor fails its `composed_value_contract`
    /// instance validation. This is a local preflight gate: a malformed
    /// descriptor must fail before any remote push, remote execute,
    /// or remote stream begins. Maps to 400 with a structured
    /// `details` envelope carrying per-field violations.
    #[error(
        "contract violation: `{canonical_ref}` ({error_count} errors, {warning_count} warnings)"
    )]
    ComposedValueContractViolation {
        canonical_ref: String,
        error_count: usize,
        warning_count: usize,
        details: ContractViolationDetails,
    },
    /// The item's parsed source value breaks its kind's source contract,
    /// before composition. Names the item and the layer it was read from;
    /// `details` carries the per-field violations.
    #[error(
        "source contract violation: `{canonical_ref}` in the {layer} layer ({error_count} errors, {warning_count} warnings)"
    )]
    SourceValueContractViolation {
        canonical_ref: String,
        layer: String,
        error_count: usize,
        warning_count: usize,
        details: ContractViolationDetails,
    },
    /// The daemon cannot prove that a previously reserved hook action is safe
    /// to issue again, or the durable identity/response record drifted. This is
    /// always fatal and non-retryable: retrying could duplicate an external
    /// side effect.
    #[error("hook dispatch integrity failure: {detail}")]
    HookDispatchIntegrity { detail: String },
    /// A recorded in-process service cannot return until its exact terminal
    /// outcome is durably confirmed.
    #[error("recording integrity failure: {detail}")]
    RecordingIntegrity { detail: String },
    /// The daemon cannot prove whether an already-reserved runtime action made
    /// child contact. The caller may recover only by replaying the same opaque
    /// operation identity; presenting this as an ordinary tool failure could
    /// cause cognition to choose a second, behaviorally equivalent action.
    #[error("runtime action '{operation_id}' outcome is unknown: {detail}")]
    RuntimeActionOutcomeUnknown {
        operation_id: String,
        detail: String,
    },
    /// The exact operation reached a known terminal child, but that child's
    /// signed digest-only retention policy intentionally left no response body
    /// to reconstruct after contact was interrupted. The same operation is
    /// settled by this stable error; callers may choose a new operation only
    /// as a new behavioral decision.
    #[error(
        "runtime action '{operation_id}' completed but its exact result is unavailable under digest-only retention"
    )]
    RuntimeActionResultUnavailable { operation_id: String },
    /// A launch failed before the first authoritative thread root could be
    /// admitted. The inner error remains the public failure; this wrapper only
    /// prevents an API fallback from manufacturing a diagnostic root under the
    /// provisional, pre-conditioning authority.
    #[error("{0}")]
    PreBirthAdmissionRefused(#[source] Box<DispatchError>),
    /// One exact error result shared by all requests waiting on the same
    /// in-flight cache fill. The wrapper delegates every public error
    /// classification to the leader's immutable result.
    #[error("{0}")]
    Shared(Arc<DispatchError>),
    /// A handler process could not be created because fork-sensitive
    /// descriptor authority stayed retained past the setup deadline. Raised
    /// only before the request was admitted, so nothing ran and the same
    /// request may be reissued after `PROCESS_CREATION_BUSY_RETRY_AFTER_MS`.
    /// The public message is generic; `detail` (holder sites) is logged only.
    #[error(
        "process creation is busy; retry after {} ms",
        PROCESS_CREATION_BUSY_RETRY_AFTER_MS
    )]
    ProcessCreationBusy { detail: String },
    #[error("internal: {0:#}")]
    Internal(#[from] anyhow::Error),
}

/// The retry hint carried by a `process_creation_busy` refusal. Fork windows
/// close for milliseconds; a held one strands or reopens within the five
/// second setup deadline.
pub const PROCESS_CREATION_BUSY_RETRY_AFTER_MS: u64 = 250;

/// The public code of the transient process-creation refusal.
pub const PROCESS_CREATION_BUSY_CODE: &str = "process_creation_busy";

/// Map a pre-admission failure whose cause chain holds the transient
/// process-creation refusal. Logs the holder detail, which never reaches the
/// caller.
pub fn process_creation_busy_from_chain(error: &anyhow::Error) -> Option<DispatchError> {
    let busy = error.chain().find_map(|cause| {
        if let Some(engine) = cause.downcast_ref::<ryeos_engine::error::EngineError>() {
            return engine
                .is_process_creation_busy()
                .then(|| engine.to_string());
        }
        if let Some(ryeos_engine::resolution::ResolutionError::StepFailed {
            class: ryeos_engine::resolution::ResolutionFailureClass::ProcessCreationBusy,
            reason,
            ..
        }) = cause.downcast_ref::<ryeos_engine::resolution::ResolutionError>()
        {
            return Some(reason.clone());
        }
        cause
            .downcast_ref::<lillux::ProcessCreationBusy>()
            .map(ToString::to_string)
    })?;
    tracing::warn!(detail = %busy, "process creation busy; request refused before admission");
    Some(DispatchError::ProcessCreationBusy { detail: busy })
}

/// Operator-actionable remediation for a missing required secret. The secret
/// resolves from any of the three sources (sealed vault, daemon host env,
/// `.env` overlay), so the remediation names all three. Shared by the dispatch
/// and resume paths so the wording cannot drift between them.
pub fn required_secret_remediation(env_var: &str) -> String {
    format!(
        "Set `{env_var}` via `ryeos vault set {env_var} <value>`, \
         a daemon/service environment variable, or a project/operator `.env`"
    )
}

impl DispatchError {
    /// A refusal to set up the config roots of a launch. A root of another
    /// space at the node-config directory is the operator's to correct, so it
    /// keeps its code; anything else is internal.
    pub(crate) fn from_config_roots(error: ryeos_engine::error::EngineError) -> Self {
        match error {
            error @ ryeos_engine::error::EngineError::ConfigRootAmbiguous { .. } => {
                Self::LaunchPreparationFailed {
                    code: "config_root_ambiguous".to_owned(),
                    message: {
                        tracing::warn!(error = %error, "node config root is ambiguous");
                        "the node-config directory is ambiguous".to_owned()
                    },
                    classification: "configuration".to_owned(),
                    binding: None,
                    details: Box::new(BTreeMap::new()),
                }
            }
            other => Self::Internal(other.into()),
        }
    }

    /// The same refusal where config roots were set up behind an `anyhow`
    /// boundary: it is carried as the coded dispatch error. Every other error
    /// is returned as it came.
    pub(crate) fn code_config_roots_refusal(error: anyhow::Error) -> anyhow::Error {
        use ryeos_engine::error::EngineError;
        if !matches!(
            error.downcast_ref::<EngineError>(),
            Some(EngineError::ConfigRootAmbiguous { .. })
        ) {
            return error;
        }
        match error.downcast::<EngineError>() {
            Ok(refusal) => anyhow::Error::new(Self::from_config_roots(refusal)),
            Err(error) => error,
        }
    }

    /// Mark a failure as occurring before authoritative root admission.
    ///
    /// The wrapper is deliberately classification-transparent: callers still
    /// observe the inner status, code, message, retryability, and structured
    /// fields. Only `permits_prebirth_diagnostic_root` changes.
    pub fn pre_birth_admission_refused(error: Self) -> Self {
        match error {
            Self::PreBirthAdmissionRefused(_) => error,
            _ => Self::PreBirthAdmissionRefused(Box::new(error)),
        }
    }

    /// Whether a failure may be persisted by creating a diagnostic root when
    /// dispatch has not created any authoritative thread row.
    pub fn permits_prebirth_diagnostic_root(&self) -> bool {
        match self {
            Self::PreBirthAdmissionRefused(_) => false,
            Self::Shared(error) => error.permits_prebirth_diagnostic_root(),
            _ => true,
        }
    }

    /// The typed failure that supplies public status and structured fields.
    /// Transparent coordination wrappers must never change the wire contract.
    pub(crate) fn public_error(&self) -> &Self {
        match self {
            Self::PreBirthAdmissionRefused(error) => error.public_error(),
            Self::Shared(error) => error.public_error(),
            _ => self,
        }
    }

    /// Map the typed variant to the HTTP status `/execute` returns.
    /// The execute response mode calls this once per error path; status
    /// is determined by variant, never by matching the message string.
    pub fn http_status(&self) -> StatusCode {
        match self {
            Self::Shared(error) => return error.http_status(),
            Self::PreBirthAdmissionRefused(error) => return error.http_status(),
            _ => {}
        }
        if let Some(refusal) = caller_refusal(self) {
            return StatusCode::from_u16(refusal.class.status())
                .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        }
        if let Some(trust) = signer_standing_refusal(self) {
            return StatusCode::from_u16(trust.signer_standing_status())
                .unwrap_or(StatusCode::FORBIDDEN);
        }
        if source_owner_trust_refusal(self).is_some() {
            return StatusCode::FORBIDDEN;
        }
        if native_headroom_refusal(self).is_some() {
            return StatusCode::SERVICE_UNAVAILABLE;
        }
        if quarantined_large_object(self).is_some()
            || refused_reference_large_object(self).is_some()
        {
            return StatusCode::NOT_FOUND;
        }
        if selected_qualification_refusal(self).is_some() {
            return StatusCode::CONFLICT;
        }
        if let Some(refusal) = qualification_refusal(self) {
            return StatusCode::from_u16(ryeos_app::handler_error::qualification_refusal_status(
                refusal,
            ))
            .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        }
        match self {
            Self::InvalidRef(..)
            | Self::AliasCycle { .. }
            | Self::AliasChainTooLong { .. }
            | Self::CapabilityRejected { .. }
            | Self::NodeRequirementRefused(_)
            | Self::SchemaMisconfigured { .. }
            | Self::RootExecutorMissing { .. }
            | Self::DirectContinuationUnsupported { .. } => StatusCode::BAD_REQUEST,
            Self::RefBindingNotApplicable { .. } => StatusCode::BAD_REQUEST,
            Self::InsufficientCaps { .. }
            | Self::ServiceCapDenied { .. }
            | Self::ServiceRefused { .. }
            | Self::MissingCap { .. }
            | Self::HandlerDirectiveRefused { .. }
            | Self::LaunchPolicyForbidden { .. } => StatusCode::FORBIDDEN,
            Self::NotFound
            | Self::ServiceNotInstalled { .. }
            | Self::LaunchResourceNotFound { .. }
            | Self::LaunchContentBindingRefused { .. } => StatusCode::NOT_FOUND,
            Self::NotRootExecutable { .. } | Self::StreamingNotImplemented => {
                StatusCode::NOT_IMPLEMENTED
            }
            Self::OwnBundles { code, .. }
                if *code == ryeos_node_runtime::own_bundle_registrations::OWN_BUNDLE_REGISTRATIONS_UNREADABLE =>
            {
                StatusCode::SERVICE_UNAVAILABLE
            }
            // State-conflict: push-first, checkout race, etc.
            Self::OwnBundles { .. }
            | Self::ProjectSource(_)
            | Self::ProjectSourcePushFirst(_)
            | Self::AmbiguousItemFormats { .. }
            | Self::ReservedNamespaceShadow { .. }
            | Self::Conflict(_)
            | Self::LaunchCancelled { .. }
            | Self::RuntimeActionResultUnavailable { .. } => StatusCode::CONFLICT,
            // Bad gateway: the daemon reached out to a subsystem
            // (service handler, runtime binary, CAS) and it was
            // missing, unavailable, or returned an error.
            Self::ServiceHandlerMissing { .. }
            | Self::ServiceUnavailable { .. }
            | Self::SubprocessExecutorMissing { .. }
            | Self::SubprocessRunFailed { .. }
            | Self::RuntimeMaterializationFailed { .. }
            | Self::RequiredSecretMissing { .. }
            | Self::ProjectSourceCheckoutFailed(_)
            | Self::MethodFailed { .. }
            | Self::MethodNotImplemented { .. } => StatusCode::BAD_GATEWAY,
            Self::UnknownMethod { .. }
            | Self::MethodInvalidArg { .. }
            | Self::ProjectionInvariant { .. }
            | Self::InvalidLaunchMode { .. }
            | Self::ComposedValueContractViolation { .. }
            | Self::SourceValueContractViolation { .. }
            | Self::UnknownTargetSite { .. }
            | Self::TargetSiteUnsupported { .. }
            | Self::TargetSiteResolutionFailed { .. } => StatusCode::BAD_REQUEST,
            Self::ExecutionNotRestartEligible { .. } => StatusCode::UNPROCESSABLE_ENTITY,
            Self::StructuredService { status, .. } => {
                StatusCode::from_u16(*status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
            }
            Self::LaunchPreparationFailed { classification, .. } if classification == "caller" => {
                StatusCode::BAD_REQUEST
            }
            Self::LaunchPreparationFailed { classification, .. }
                if classification == "configuration" =>
            {
                StatusCode::UNPROCESSABLE_ENTITY
            }
            Self::LaunchPreparationFailed { classification, .. }
                if classification == "unavailable" =>
            {
                StatusCode::SERVICE_UNAVAILABLE
            }
            Self::LaunchPreparationFailed { .. } => StatusCode::INTERNAL_SERVER_ERROR,
            Self::TargetSiteForwardConflict { .. } => StatusCode::CONFLICT,
            Self::ProtocolNotRegistered(_) | Self::TargetSiteForwardBadGateway { .. } => {
                StatusCode::BAD_GATEWAY
            }
            Self::RecordingDepthUnavailable { .. } | Self::RecordingDepthForeignProtocol { .. } => {
                StatusCode::UNPROCESSABLE_ENTITY
            }
            Self::StreamingNotDetachable => StatusCode::BAD_REQUEST,
            Self::ProcessCreationBusy { .. }
            | Self::ShuttingDown
            | Self::AuthorityUnavailable { .. } => StatusCode::SERVICE_UNAVAILABLE,
            Self::HookDispatchIntegrity { .. }
            | Self::RecordingIntegrity { .. }
            | Self::RuntimeActionOutcomeUnknown { .. }
            | Self::Internal(_)
            | Self::TargetSiteForwardInternal { .. } => StatusCode::INTERNAL_SERVER_ERROR,
            Self::Shared(_) | Self::PreBirthAdmissionRefused(_) => {
                unreachable!("transparent error wrappers return before classification")
            }
        }
    }

    /// Stable machine-readable error code for structured error surfaces.
    pub fn code(&self) -> &str {
        match self {
            Self::Shared(error) => return error.code(),
            Self::PreBirthAdmissionRefused(error) => return error.code(),
            _ => {}
        }
        if let Some(refusal) = caller_refusal(self) {
            return refusal.code;
        }
        if native_headroom_refusal(self).is_some() {
            return ryeos_app::native_headroom::NativeHeadroomInsufficient::CODE;
        }
        if quarantined_large_object(self).is_some() {
            return crate::execution::external_content::LARGE_OBJECT_QUARANTINED_CODE;
        }
        if selected_qualification_refusal(self).is_some() {
            return ryeos_app::external_content::qualification_testimony::SelectedQualificationRefused::CODE;
        }
        if let Some(refusal) = qualification_refusal(self) {
            return refusal.code();
        }
        if let Some(refused) = refused_reference_large_object(self) {
            return refused.code.as_str();
        }
        if let Some(refusal) = signer_standing_refusal(self) {
            return refusal.code();
        }
        if let Some(refusal) = source_owner_trust_refusal(self) {
            return if refusal.unsigned {
                "effective_trust_unsigned"
            } else {
                "effective_trust_refused"
            };
        }
        match self {
            Self::InvalidRef(..) => "invalid_ref",
            Self::NotRootExecutable { .. } => "not_root_executable",
            Self::AmbiguousItemFormats { .. } => "ambiguous_item_formats",
            Self::ReservedNamespaceShadow { .. } => "project_item_shadows_installed_bundle",
            Self::InsufficientCaps { .. } => "insufficient_caps",
            Self::AliasCycle { .. } => "alias_cycle",
            Self::AliasChainTooLong { .. } => "alias_chain_too_long",
            Self::SchemaMisconfigured { .. } => "schema_misconfigured",
            Self::CapabilityRejected { .. } => "capability_rejected",
            Self::HandlerDirectiveRefused { code, .. } => code.as_str(),
            Self::NodeRequirementRefused(refused) => refused.code.as_str(),
            Self::StreamingNotImplemented => "streaming_not_implemented",
            Self::ShuttingDown => "daemon_shutting_down",
            Self::ProjectSource(_) => "project_source",
            Self::OwnBundles { code, .. } => code,
            Self::ServiceHandlerMissing { .. } => "service_handler_missing",
            Self::ServiceCapDenied { .. } => "service_cap_denied",
            Self::AuthorityUnavailable { .. } => "authority_unavailable",
            Self::ServiceRefused { .. } => "service_refused",
            Self::ServiceUnavailable { .. } => "service_unavailable",
            Self::ServiceNotInstalled { .. } => "service_not_installed",
            Self::SubprocessExecutorMissing { .. } => "subprocess_executor_missing",
            Self::RootExecutorMissing { .. } => "root_executor_missing",
            Self::DirectContinuationUnsupported { .. } => "direct_continuation_unsupported",
            Self::SubprocessRunFailed { .. } => "subprocess_run_failed",
            Self::ExecutionNotRestartEligible { .. } => "execution_not_restart_eligible",
            Self::RuntimeMaterializationFailed { .. } => "runtime_materialization_failed",
            Self::LaunchCancelled { .. } => "launch_cancelled",
            Self::RequiredSecretMissing { .. } => "required_secret_missing",
            Self::LaunchPreparationFailed { code, .. } => code,
            Self::LaunchPolicyForbidden { code, .. }
            | Self::LaunchResourceNotFound { code, .. } => code,
            Self::LaunchContentBindingRefused { refusal, .. } => refusal.code(),
            Self::RefBindingNotApplicable { .. } => "ref_binding_not_applicable",
            Self::ProjectSourcePushFirst(_) => "project_source_push_first",
            Self::ProjectSourceCheckoutFailed(_) => "project_source_checkout_failed",
            Self::MissingCap { .. } => "missing_cap",
            Self::NotFound => "not_found",
            Self::Conflict(_) => "conflict",
            Self::StructuredService { code, .. } => code,
            Self::UnknownMethod { .. } => "unknown_method",
            Self::MethodInvalidArg { .. } => "method_invalid_arg",
            Self::MethodFailed { .. } => "method_failed",
            Self::MethodNotImplemented { .. } => "method_not_implemented",
            Self::ProjectionInvariant { .. } => "projection_invariant",
            Self::ProtocolNotRegistered(_) => "protocol_not_registered",
            Self::RecordingDepthUnavailable { .. } => "recording_depth_unavailable",
            Self::RecordingDepthForeignProtocol { .. } => "recording_depth_foreign_protocol",
            Self::StreamingNotDetachable => "streaming_not_detachable",
            Self::InvalidLaunchMode { .. } => "invalid_launch_mode",
            Self::ComposedValueContractViolation { .. } => "contract_violation",
            Self::SourceValueContractViolation { .. } => "source_contract_violation",
            Self::UnknownTargetSite { .. } => "unknown_target_site",
            Self::TargetSiteUnsupported { .. } => "target_site_unsupported",
            Self::TargetSiteResolutionFailed { .. } => "target_site_resolution_failed",
            Self::TargetSiteForwardConflict { .. } => "target_site_forward_conflict",
            Self::TargetSiteForwardBadGateway { .. } => "target_site_forward_bad_gateway",
            Self::TargetSiteForwardInternal { .. } => "target_site_forward_internal",
            Self::HookDispatchIntegrity { .. } => {
                ryeos_runtime::envelope::HOOK_INTEGRITY_FAILURE_CODE
            }
            Self::RecordingIntegrity { .. } => "recording_integrity",
            Self::RuntimeActionOutcomeUnknown { .. } => "runtime_action_outcome_unknown",
            Self::RuntimeActionResultUnavailable { .. } => "runtime_action_result_unavailable",
            Self::ProcessCreationBusy { .. } => PROCESS_CREATION_BUSY_CODE,
            Self::Internal(_) => "internal",
            Self::Shared(_) | Self::PreBirthAdmissionRefused(_) => {
                unreachable!("transparent error wrappers return before classification")
            }
        }
    }

    /// Whether reissuing the same dispatch may succeed without an authored or
    /// configuration change. This is an explicit allowlist: unknown and newly
    /// added failures remain non-retryable until their safety is established.
    pub fn retryable(&self) -> bool {
        match self {
            Self::Shared(error) => return error.retryable(),
            Self::PreBirthAdmissionRefused(error) => return error.retryable(),
            _ => {}
        }
        match self {
            Self::ServiceUnavailable { .. } | Self::ProcessCreationBusy { .. } => true,
            Self::LaunchPreparationFailed { classification, .. } => classification == "unavailable",
            _ => false,
        }
    }
}

/// A declared caller refusal raised below the dispatch layer travels as an
/// internal error's cause; it answers its own code and fixed text.
pub(crate) fn caller_refusal(
    error: &DispatchError,
) -> Option<&ryeos_engine::caller_refusal::CallerRefusal> {
    match error {
        DispatchError::Internal(error) => {
            ryeos_engine::caller_refusal::CallerRefusal::in_chain(error)
        }
        _ => None,
    }
}

/// A source-owner signature refusal raised below the dispatch layer travels
/// as an internal error's cause; it is still a launch-policy refusal and is
/// reported as one.
fn source_owner_trust_refusal(
    error: &DispatchError,
) -> Option<&ryeos_app::source_closure_admission::SourceOwnerTrustRefused> {
    match error {
        DispatchError::Internal(error) => error.chain().find_map(|cause| {
            cause.downcast_ref::<ryeos_app::source_closure_admission::SourceOwnerTrustRefused>()
        }),
        _ => None,
    }
}

/// A launch item signed by a key the node revoked or retired is refused by the
/// trust registry deep inside verification; it travels as an internal error's
/// cause and is still a launch-policy refusal that keeps the registry's code.
pub(crate) fn signer_standing_refusal(
    error: &DispatchError,
) -> Option<&ryeos_engine::trust::TrustError> {
    use ryeos_engine::trust::TrustError;
    let DispatchError::Internal(error) = error else {
        return None;
    };
    error.chain().find_map(|cause| {
        let trust = match cause.downcast_ref::<ryeos_engine::error::EngineError>() {
            Some(engine) => engine.trust_refusal()?,
            None => cause.downcast_ref::<TrustError>()?,
        };
        trust.is_signer_standing().then_some(trust)
    })
}

/// A launch whose content needs a large object that scrub quarantined is an
/// operator-correctable resource state wherever the store's refusal surfaced:
/// it travels as an internal error's cause and keeps its own code.
pub(crate) fn quarantined_large_object(
    error: &DispatchError,
) -> Option<&ryeos_state::LargeObjectQuarantined> {
    match error {
        DispatchError::Internal(error) => error
            .chain()
            .find_map(|cause| cause.downcast_ref::<ryeos_state::LargeObjectQuarantined>()),
        _ => None,
    }
}

/// A launch whose content needs a reference large object that is refused by
/// name travels the same way and keeps its own stable code.
pub(crate) fn refused_reference_large_object(
    error: &DispatchError,
) -> Option<&ryeos_state::LargeObjectReferenceRefused> {
    match error {
        DispatchError::Internal(error) => error
            .chain()
            .find_map(|cause| cause.downcast_ref::<ryeos_state::LargeObjectReferenceRefused>()),
        _ => None,
    }
}

/// A selection that disagrees with the remote testimony the node holds
/// travels as an internal error's cause; it is a conflict the caller cures by
/// changing the selection, not an internal failure, and keeps its own code.
pub(crate) fn selected_qualification_refusal(
    error: &DispatchError,
) -> Option<&ryeos_app::external_content::qualification_testimony::SelectedQualificationRefused> {
    match error {
        DispatchError::Internal(error) => {
            ryeos_app::external_content::qualification_testimony::SelectedQualificationRefused::find(
                error,
            )
        }
        _ => None,
    }
}

/// A qualification or testimony refused at admission, by policy or because it
/// is stale, travels as an internal error's cause and keeps its own code and
/// class status.
pub(crate) fn qualification_refusal(
    error: &DispatchError,
) -> Option<&ryeos_state::external_content::products::qualification::QualificationRefused> {
    match error {
        DispatchError::Internal(error) => {
            ryeos_state::external_content::products::qualification::QualificationRefused::find(
                error,
            )
        }
        _ => None,
    }
}

/// A fresh placement refused for this incarnation's headroom travels as an
/// internal error's cause; it is a capacity refusal with its own code and
/// fields, not an internal failure.
pub(crate) fn native_headroom_refusal(
    error: &DispatchError,
) -> Option<&ryeos_app::native_headroom::NativeHeadroomInsufficient> {
    match error {
        DispatchError::Internal(error) => {
            ryeos_app::native_headroom::NativeHeadroomInsufficient::find(error)
        }
        _ => None,
    }
}

/// A schema or resolution failure answered to the caller as the kind and the
/// step that failed. The cause (paths, engine text) goes to the node log only.
pub(crate) fn schema_misconfigured(
    kind: &str,
    step: &str,
    cause: &dyn std::fmt::Display,
) -> DispatchError {
    tracing::warn!(kind, step, error = %cause, "schema misconfigured");
    DispatchError::SchemaMisconfigured {
        kind: kind.to_owned(),
        detail: format!("{step} failed"),
    }
}

/// A capability admission failure answered with the step; the cause goes to
/// the node log only.
pub(crate) fn capability_rejected(step: &str, cause: &dyn std::fmt::Display) -> DispatchError {
    tracing::warn!(step, error = %cause, "capability rejected");
    DispatchError::CapabilityRejected {
        reason: format!("{step} failed"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::StatusCode;

    #[test]
    fn a_refused_own_bundle_launch_carries_its_code_as_a_field_with_its_status() {
        let unreadable = DispatchError::OwnBundles {
            code: "own_bundle_registrations_unreadable",
            detail: "x".to_owned(),
        };
        assert_eq!(unreadable.code(), "own_bundle_registrations_unreadable");
        assert_eq!(unreadable.http_status(), StatusCode::SERVICE_UNAVAILABLE);
        let shadowed = DispatchError::OwnBundles {
            code: "own_bundle_shadowed",
            detail: "x".to_owned(),
        };
        assert_eq!(shadowed.code(), "own_bundle_shadowed");
        assert_eq!(shadowed.http_status(), StatusCode::CONFLICT);
    }

    #[test]
    fn an_ambiguous_config_root_keeps_its_code_and_other_errors_stay_internal() {
        use ryeos_engine::error::EngineError;
        let refused = DispatchError::from_config_roots(EngineError::ConfigRootAmbiguous {
            path: "/node/.ryeos".to_owned(),
            spaces: "node, project".to_owned(),
        });
        assert_eq!(refused.code(), "config_root_ambiguous");
        assert_eq!(refused.http_status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert!(!refused.retryable());
        // The path stays in the node log; the refusal names the cause only.
        assert!(!refused.to_string().contains("/node/.ryeos"), "{refused}");

        let other = DispatchError::from_config_roots(EngineError::Internal("x".to_owned()));
        assert!(matches!(other, DispatchError::Internal(_)), "{other}");

        let carried = DispatchError::code_config_roots_refusal(anyhow::Error::new(
            EngineError::ConfigRootAmbiguous {
                path: "/node/.ryeos".to_owned(),
                spaces: "node, project".to_owned(),
            },
        ));
        assert_eq!(
            carried.downcast_ref::<DispatchError>().map(|e| e.code()),
            Some("config_root_ambiguous")
        );
        let untouched = DispatchError::code_config_roots_refusal(anyhow::Error::new(
            EngineError::Internal("x".to_owned()),
        ));
        assert!(
            untouched.downcast_ref::<EngineError>().is_some(),
            "{untouched}"
        );
    }

    #[test]
    fn selected_qualification_refusal_is_a_typed_non_retryable_conflict() {
        let refusal = anyhow::Error::new(
            ryeos_app::external_content::qualification_testimony::SelectedQualificationRefused::new(
                "remote product testimony differs from the selected qualification",
            ),
        )
        .context("admit root product selections");
        let err = DispatchError::Internal(refusal);
        assert_eq!(err.http_status(), StatusCode::CONFLICT);
        assert_eq!(err.code(), "selected_qualification_refused");
        assert!(!err.retryable());
        let payload = crate::structured_error::dispatch_error_value(&err);
        assert_eq!(payload["code"], "selected_qualification_refused");
        assert_eq!(payload["retryable"], false);
    }

    #[test]
    fn qualification_refusals_map_by_class_and_are_not_retryable() {
        use ryeos_state::external_content::products::qualification::QualificationRefused;
        for (error, code, expected) in [
            (
                QualificationRefused::policy_denied("lane not allowed"),
                "qualification_policy_denied",
                StatusCode::FORBIDDEN,
            ),
            (
                QualificationRefused::stale("policy changed since acceptance"),
                "qualification_stale",
                StatusCode::CONFLICT,
            ),
        ] {
            let err = DispatchError::Internal(error.context("admit root product selections"));
            assert_eq!(err.http_status(), expected);
            assert_eq!(err.code(), code);
            assert!(!err.retryable());
            let payload = crate::structured_error::dispatch_error_value(&err);
            assert_eq!(payload["code"], code);
            assert_eq!(payload["retryable"], false);
        }
    }

    #[test]
    fn a_stale_plan_refusal_is_a_409_whose_details_name_the_paths_and_no_value() {
        use ryeos_state::external_content::products::qualification::QualificationRefused;
        let paths = vec![
            "/nodes/0/spec/cwd".to_owned(),
            "/nodes/0/spec/env/API_TOKEN".to_owned(),
        ];
        let err = DispatchError::Internal(
            QualificationRefused::stale_with_plan_paths(
                "qualification verifier consistency failed: current.artifact_identity",
                paths.clone(),
            )
            .context("qualify the product"),
        );
        assert_eq!(err.http_status(), StatusCode::CONFLICT);
        assert_eq!(err.code(), "qualification_stale");
        assert!(!err.retryable());
        let payload = crate::structured_error::dispatch_error_value(&err);
        assert_eq!(payload["code"], "qualification_stale");
        assert_eq!(
            payload["details"],
            serde_json::json!({ "differing_plan_paths": paths })
        );

        let plain = DispatchError::Internal(QualificationRefused::stale("policy changed"));
        assert!(
            crate::structured_error::dispatch_error_value(&plain)
                .get("details")
                .is_none_or(serde_json::Value::is_null),
            "a stale refusal with no plan comparison carries no details"
        );
    }

    #[test]
    fn no_node_requirement_refusal_is_retryable() {
        use ryeos_app::node_requirement_admission::{
            NodeRequirementRefused, NodeRequirementRefusedCode as Code,
        };
        for code in [
            Code::Unmet,
            Code::ReportAbsent,
            Code::ReportInvalid,
            Code::ReportUnreadablePersistent,
            Code::CredentialKindRefused,
            Code::DeclarationInvalid,
        ] {
            let err = DispatchError::NodeRequirementRefused(NodeRequirementRefused::new(
                code,
                "launch refused",
            ));
            assert_eq!(err.code(), code.as_str());
            assert_eq!(err.http_status(), StatusCode::BAD_REQUEST);
            assert!(!err.retryable(), "{}", code.as_str());
            let payload = crate::structured_error::dispatch_error_value(&err);
            assert_eq!(payload["retryable"], false);
        }
    }

    #[test]
    fn a_genuine_internal_error_stays_500_internal() {
        let err = DispatchError::Internal(anyhow::anyhow!("disk exploded"));
        assert_eq!(err.http_status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(err.code(), "internal");
        assert!(!err.retryable());
    }

    #[test]
    fn direct_continuation_refusal_is_a_typed_client_error() {
        let err = DispatchError::DirectContinuationUnsupported {
            item_ref: "tool:test/run".to_owned(),
            previous_thread_id: "T-prior".to_owned(),
        };
        assert_eq!(err.http_status(), StatusCode::BAD_REQUEST);
        assert_eq!(err.code(), "direct_continuation_unsupported");
        let message = err.to_string();
        assert!(
            message.contains("tool:test/run") && message.contains("T-prior"),
            "{message}"
        );
    }

    #[test]
    fn required_secret_missing_names_all_three_sources() {
        let err = DispatchError::RequiredSecretMissing {
            item_ref: "work:test/x".to_string(),
            env_var: "ZEN_API_KEY".to_string(),
            source_kind: "dependency".to_string(),
            source_name: "example".to_string(),
            remediation: required_secret_remediation("ZEN_API_KEY"),
        };
        let msg = err.to_string();
        assert!(msg.contains("sealed vault"), "got: {msg}");
        assert!(msg.contains("daemon host environment"), "got: {msg}");
        assert!(msg.contains(".env"), "got: {msg}");
        assert!(
            !msg.contains("set vault entry"),
            "stale wording leaked: {msg}"
        );

        let rem = required_secret_remediation("ZEN_API_KEY");
        assert!(
            rem.contains("ryeos vault set ZEN_API_KEY <value>"),
            "got: {rem}"
        );
        assert!(rem.contains("environment variable"), "got: {rem}");
        assert!(rem.contains(".env"), "got: {rem}");
        assert!(
            !rem.contains("vault put"),
            "stale vault command leaked: {rem}"
        );
        assert!(
            !rem.contains("ryeos-core-tools"),
            "stale binary leaked: {rem}"
        );
    }

    fn sample_details() -> ContractViolationDetails {
        ContractViolationDetails {
            errors: vec![ContractViolationEntry {
                path: "launch.mode".to_string(),
                code: "enum_mismatch".to_string(),
                expected: "\"wait\" | \"detached\"".to_string(),
                found: "\"bogus\"".to_string(),
            }],
            warnings: vec![],
        }
    }

    #[test]
    fn conflict_maps_to_409_with_code() {
        let e = DispatchError::Conflict(
            "schedule 'snap-track-feed' in this project is registered by a different \
             principal; deregister it on the remote or run the sync as its owner"
                .to_string(),
        );
        assert_eq!(e.http_status(), StatusCode::CONFLICT);
        assert_eq!(e.code(), "conflict");
        assert!(e.to_string().contains("snap-track-feed"));
    }

    #[test]
    fn hook_integrity_is_internal_and_never_retryable() {
        let error = DispatchError::HookDispatchIntegrity {
            detail: "pending outcome unknown".to_string(),
        };
        assert_eq!(error.http_status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(
            error.code(),
            ryeos_runtime::envelope::HOOK_INTEGRITY_FAILURE_CODE
        );
        assert!(!error.retryable());
    }

    #[test]
    fn recording_integrity_is_internal_and_never_retryable() {
        let error = DispatchError::RecordingIntegrity {
            detail: "terminal outcome was not confirmed".to_string(),
        };
        assert_eq!(error.http_status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(error.code(), "recording_integrity");
        assert!(!error.retryable());
    }

    #[test]
    fn runtime_action_unknown_is_internal_and_never_retryable() {
        let error = DispatchError::RuntimeActionOutcomeUnknown {
            operation_id: "1".repeat(64),
            detail: "worker contact cannot be disproved".to_string(),
        };
        assert_eq!(error.http_status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(error.code(), "runtime_action_outcome_unknown");
        assert!(!error.retryable());
        assert!(error.to_string().contains(&"1".repeat(64)));
    }

    #[test]
    fn digest_only_runtime_action_result_is_a_known_nonretryable_conflict() {
        let error = DispatchError::RuntimeActionResultUnavailable {
            operation_id: "2".repeat(64),
        };
        assert_eq!(error.http_status(), StatusCode::CONFLICT);
        assert_eq!(error.code(), "runtime_action_result_unavailable");
        assert!(!error.retryable());
        assert!(error.to_string().contains(&"2".repeat(64)));
    }

    #[test]
    fn prebirth_refusal_preserves_public_classification_but_forbids_fallback_root() {
        let mut details = BTreeMap::new();
        details.insert(
            "service".to_string(),
            LaunchDiagnosticScalarWire::String("temporarily unavailable".to_string()),
        );
        let inner = DispatchError::LaunchPreparationFailed {
            code: "output_partition_unavailable".to_string(),
            message: "partition authority could not be prepared".to_string(),
            classification: "unavailable".to_string(),
            binding: Some("build".to_string()),
            details: Box::new(details),
        };
        let original_message = inner.to_string();
        let error = DispatchError::pre_birth_admission_refused(inner);

        assert_eq!(error.code(), "output_partition_unavailable");
        assert_eq!(error.http_status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(error.retryable());
        assert_eq!(error.to_string(), original_message);
        assert!(!error.permits_prebirth_diagnostic_root());
        assert!(matches!(
            error.public_error(),
            DispatchError::LaunchPreparationFailed {
                binding: Some(binding),
                details,
                ..
            } if binding == "build" && details.contains_key("service")
        ));
    }

    #[test]
    fn ordinary_dispatch_failure_still_permits_diagnostic_fallback_root() {
        let error = DispatchError::Conflict("ordinary admitted failure".to_string());
        assert!(error.permits_prebirth_diagnostic_root());
    }

    #[test]
    fn service_not_installed_maps_to_404_with_code() {
        let e = DispatchError::ServiceNotInstalled {
            service_ref: "service:scheduler/register".to_string(),
            installed_bundles: vec!["core".to_string(), "hosted-node".to_string()],
            searched_spaces: vec!["project".to_string(), "bundle".to_string()],
        };
        assert_eq!(e.http_status(), StatusCode::NOT_FOUND);
        assert_eq!(e.code(), "service_not_installed");
        let msg = e.to_string();
        assert!(
            msg.contains("service:scheduler/register"),
            "must name the ref, got: {msg}"
        );
        assert!(
            msg.contains("core, hosted-node"),
            "must list installed bundles, got: {msg}"
        );
    }

    #[test]
    fn restart_ineligible_execution_is_typed_and_non_retryable() {
        let error = DispatchError::ExecutionNotRestartEligible {
            item_ref: "tool:test/node-policy".to_string(),
            reason: "node policy is mutable".to_string(),
            remediation: "use verified content".to_string(),
        };
        assert_eq!(error.code(), "execution_not_restart_eligible");
        assert_eq!(error.http_status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert!(!error.retryable());
    }

    #[test]
    fn launch_cancellation_has_stable_conflict_contract() {
        let error = DispatchError::LaunchCancelled {
            stage: "irreversible thread handoff",
        };
        assert_eq!(error.code(), "launch_cancelled");
        assert_eq!(error.http_status(), StatusCode::CONFLICT);
        assert!(!error.retryable());
    }

    #[test]
    fn contract_violation_http_status_is_bad_request() {
        let e = DispatchError::ComposedValueContractViolation {
            canonical_ref: "work:foo/bar".to_string(),
            error_count: 1,
            warning_count: 0,
            details: sample_details(),
        };
        assert_eq!(e.http_status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn contract_violation_code_is_contract_violation() {
        let e = DispatchError::ComposedValueContractViolation {
            canonical_ref: "work:foo/bar".to_string(),
            error_count: 1,
            warning_count: 0,
            details: sample_details(),
        };
        assert_eq!(e.code(), "contract_violation");
    }

    #[test]
    fn source_contract_violation_has_its_own_code_and_a_bad_request_status() {
        let e = DispatchError::SourceValueContractViolation {
            canonical_ref: "work:foo/bar".to_string(),
            layer: "project".to_string(),
            error_count: 1,
            warning_count: 0,
            details: sample_details(),
        };
        assert_eq!(e.code(), "source_contract_violation");
        assert_eq!(e.http_status(), StatusCode::BAD_REQUEST);
        let text = e.to_string();
        assert!(
            text.contains("work:foo/bar") && text.contains("project layer"),
            "{text}"
        );
    }

    #[test]
    fn contract_violation_display_includes_ref_and_counts() {
        let e = DispatchError::ComposedValueContractViolation {
            canonical_ref: "work:foo/bar".to_string(),
            error_count: 2,
            warning_count: 1,
            details: sample_details(),
        };
        let msg = e.to_string();
        assert!(msg.contains("work:foo/bar"), "must include ref, got: {msg}");
        assert!(
            msg.contains("2 errors"),
            "must include error count, got: {msg}"
        );
        assert!(
            msg.contains("1 warning"),
            "must include warning count, got: {msg}"
        );
    }

    #[test]
    fn contract_violation_details_from_report() {
        use ryeos_engine::contracts::{
            InstanceValidationReport, InstanceViolation, InstanceViolationCode,
        };

        let report = InstanceValidationReport {
            errors: vec![InstanceViolation {
                path: "launch.mode".to_string(),
                code: InstanceViolationCode::EnumMismatch,
                expected: "\"wait\"".to_string(),
                found: "\"detached\"".to_string(),
            }],
            warnings: vec![InstanceViolation {
                path: "extra".to_string(),
                code: InstanceViolationCode::UnexpectedField,
                expected: "<none>".to_string(),
                found: "value".to_string(),
            }],
        };

        let details = ContractViolationDetails::from_report(&report);
        assert_eq!(details.errors.len(), 1);
        assert_eq!(details.warnings.len(), 1);
        assert_eq!(details.errors[0].path, "launch.mode");
        assert_eq!(details.errors[0].code, "enum_mismatch");
        assert_eq!(details.warnings[0].code, "unexpected_field");
    }

    #[test]
    fn a_source_owner_trust_refusal_is_a_launch_policy_refusal() {
        let unsigned = DispatchError::Internal(
            anyhow::Error::new(
                ryeos_app::source_closure_admission::SourceOwnerTrustRefused {
                    unsigned: true,
                    detail: "source file `x.py` is unsigned".to_owned(),
                },
            )
            .context("verify owner-signed files"),
        );
        assert_eq!(unsigned.http_status(), StatusCode::FORBIDDEN);
        assert_eq!(unsigned.code(), "effective_trust_unsigned");
        let unpinned = DispatchError::Internal(anyhow::Error::new(
            ryeos_app::source_closure_admission::SourceOwnerTrustRefused {
                unsigned: false,
                detail: "source file `x.py` has no current owner testimony".to_owned(),
            },
        ));
        assert_eq!(unpinned.code(), "effective_trust_refused");
        let other = DispatchError::Internal(anyhow::anyhow!("disk full"));
        assert_eq!(other.http_status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[test]
    fn every_signer_standing_refusal_answers_its_own_code_and_the_one_mapped_status() {
        use ryeos_engine::error::EngineError;
        for refusal in ryeos_engine::trust::TrustError::signer_standing_samples() {
            let code = refusal.code();
            let status = refusal.signer_standing_status();
            let error = DispatchError::Internal(
                anyhow::Error::new(EngineError::Trust(refusal)).context("verify the launch root"),
            );
            assert_eq!(error.code(), code);
            assert_eq!(error.http_status().as_u16(), status, "{code}");
        }
    }

    #[test]
    fn a_revoked_or_retired_signer_is_a_typed_launch_policy_refusal() {
        use ryeos_engine::error::EngineError;
        use ryeos_engine::trust::TrustError;
        let revoked = DispatchError::Internal(
            anyhow::Error::new(EngineError::Trust(TrustError::SignerRevoked {
                fingerprint: "ab".repeat(32),
                label: "former author".to_owned(),
            }))
            .context("verify the launch root"),
        );
        assert_eq!(revoked.http_status(), StatusCode::FORBIDDEN);
        assert_eq!(revoked.code(), "trust_signer_revoked");
        let shared = DispatchError::Internal(anyhow::Error::new(EngineError::Shared(
            std::sync::Arc::new(EngineError::Trust(TrustError::SignerRevoked {
                fingerprint: "ef".repeat(32),
                label: "former author".to_owned(),
            })),
        )));
        assert_eq!(shared.http_status(), StatusCode::FORBIDDEN);
        assert_eq!(shared.code(), "trust_signer_revoked");
        let retired = DispatchError::Internal(anyhow::Error::new(TrustError::SignerRetired {
            fingerprint: "cd".repeat(32),
            label: "former author".to_owned(),
            path: "directives/x.md".to_owned(),
        }));
        assert_eq!(retired.http_status(), StatusCode::FORBIDDEN);
        assert_eq!(retired.code(), "trust_signer_retired");
        // A key its principal's pinned record revoked, for an item the record
        // does not vouch for, answers its own code on the same path.
        let record_revoked = DispatchError::Internal(
            anyhow::Error::new(EngineError::Trust(TrustError::PrincipalKeyRevoked {
                fingerprint: "12".repeat(32),
                principal: format!("pid:v1:{}", "34".repeat(32)),
            }))
            .context("verify the launch root"),
        );
        assert_eq!(record_revoked.http_status(), StatusCode::FORBIDDEN);
        assert_eq!(record_revoked.code(), "principal_key_revoked");
        let body = crate::structured_error::dispatch_error_value(&record_revoked);
        assert_eq!(body["code"], "principal_key_revoked");
        let other = DispatchError::Internal(anyhow::Error::new(EngineError::Trust(
            TrustError::Unreadable {
                path: "x".into(),
                reason: "io".to_owned(),
            },
        )));
        assert_eq!(other.http_status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[test]
    fn a_quarantined_large_object_keeps_its_code_wherever_it_surfaced() {
        let quarantined = ryeos_state::LargeObjectQuarantined {
            file_sha256: "a".repeat(64),
        };
        let error = DispatchError::Internal(
            anyhow::Error::new(quarantined.clone()).context("redeem the realization"),
        );
        assert_eq!(error.http_status(), StatusCode::NOT_FOUND);
        assert_eq!(error.code(), "large_object_quarantined");
        let body = crate::structured_error::dispatch_error_value(&error);
        assert_eq!(body["code"], "large_object_quarantined");
        assert_eq!(body["error"], quarantined.to_string());
    }

    #[test]
    fn a_native_headroom_refusal_keeps_its_code_and_fields() {
        let refusal = ryeos_app::native_headroom::NativeHeadroomInsufficient {
            what: "external qualification start".to_owned(),
            dimension: ryeos_app::native_headroom::NativeHeadroomDimension::ServiceSeconds,
            declared: 3_700,
            remaining: 3_000,
        };
        let error = DispatchError::Internal(
            anyhow::Error::new(refusal.clone()).context("start the qualification"),
        );
        assert_eq!(error.http_status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(error.code(), "native_headroom_insufficient");
        assert!(!error.retryable());
        let body = crate::structured_error::dispatch_error_value(&error);
        assert_eq!(body["code"], "native_headroom_insufficient");
        assert_eq!(body["error"], refusal.to_string());
        assert_eq!(
            body["details"],
            serde_json::json!({"dimension": "service_seconds", "declared": 3700, "remaining": 3000})
        );
    }
}
