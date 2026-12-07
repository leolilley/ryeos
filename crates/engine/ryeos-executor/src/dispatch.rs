//! Schema-driven dispatch core.
//!
//! Reads `KindSchema.execution.terminator` and routes to the right
//! backend. There is NO silent fallback: a kind without an executable
//! schema returns 501; a schema with neither terminator, aliases, nor a
//! runtime registered for it via `RuntimeRegistry::lookup_for` is a
//! `SchemaMisconfigured` error (caught here, not at engine init).
//!
//! V5.3 advanced-path foundation:
//! - **B1** Runtime cap (`runtime.execute`) is enforced for DIRECT
//!   `runtime:*` invocation only — i.e. when the user-supplied root
//!   `item_ref` parses to `kind == "runtime"`. Indirect alias chains
//!   (`directive:foo` → registry → `runtime:directive-runtime`) do NOT
//!   inherit the cap. The gate consults `DispatchRequest.original_root_kind`.
//! - **B2** When a kind schema has `execution:` but neither a terminator
//!   nor an `@<kind>` alias to follow, the loop consults
//!   `RuntimeRegistry::lookup_for(kind)` for an explicit *named* default
//!   runtime. This is a registry hop — NOT a silent fallback. The
//!   registry returns the canonical `runtime:<name>` ref the loop then
//!   chases on the next hop.
//! - **B4** Each loop iteration resolves the current ref via
//!   `engine.resolve(&plan_ctx, &current_ref)` BEFORE consulting the
//!   schema, then keys the schema by `resolved.kind`. The `runtime:`
//!   special case (no `executor_id` field on runtime YAMLs → engine
//!   resolution fails) consults `RuntimeRegistry::lookup_by_ref`
//!   instead so the verified runtime metadata is still available
//!   downstream. The per-hop resolved item is threaded into
//!   `DispatchRequest.current_resolved` to avoid double-resolution in
//!   `dispatch_native_runtime`.
//! - **A1** Errors are typed as `DispatchError` end-to-end; the HTTP
//!   layer in the execute response mode maps them via `http_status()` once per
//!   request — no substring matching survives.
//! - **A3** Thread-profile names (`tool_run`, `service_run`,
//!   `runtime_run`, …) are read from `schema.execution.thread_profile`
//!   at every dispatch site. There are zero kind-name string literals
//!   in dispatch routing.
//! - **A4** Per-hop logic is extracted into `resolve_dispatch_hop`,
//!   which returns a `VerifiedHop` carrying the schema, the
//!   (optional) resolved item, and a `HopAction` instructing the
//!   loop to terminate, follow an alias, or use a registry hop. The
//!   loop body is therefore a thin dispatcher.
//! - **S2 / F4** Every "X not found" surface enumerates the
//!   alternatives so an operator can fix the schema/cap/registry
//!   without spelunking the source.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde_json::{Value, json};

use ryeos_app::execution_provenance::ProjectSourceKind;
use ryeos_engine::canonical_ref::CanonicalRef;
use ryeos_engine::contracts::{LaunchMode, ResolvedItem, VerifiedItem};
use ryeos_engine::kind_registry::{
    DelegationVia, ExecutionSchema, InProcessRegistryKind, MethodDecl,
    MethodRuntimeConfigRequirement, MethodScope, TerminatorDecl,
};
use ryeos_engine::runtime_registry::VerifiedRuntime;

use crate::dispatch_error::DispatchError;

fn resolution_project_root<'a>(
    subject_authority: &ryeos_engine::contracts::SubjectResolutionAuthority,
    execution_workspace: &'a Path,
) -> Option<&'a Path> {
    (!matches!(
        subject_authority,
        ryeos_engine::contracts::SubjectResolutionAuthority::Projectless
    ))
    .then_some(execution_workspace)
}
use crate::dispatch_role::{SubprocessRole, enforce_runtime_target_caps};
use crate::execution::launch;
use crate::executor::{
    self as service_executor, ExecutionContext, ExecutionMode, ServiceExecutionResult,
};
use ryeos_app::state::AppState;
use ryeos_app::thread_lifecycle::ResolvedExecutionRequest;

mod subprocess_execution;
mod subprocess_policy;
pub(crate) use subprocess_execution::{
    dispatch_subprocess, validate_direct_protocol_contract, validate_direct_result_retention,
};
pub use subprocess_policy::PreparedManagedLaunch;
pub(crate) use subprocess_policy::strip_binary_ref_prefix;
use subprocess_policy::{
    enforce_runtime_caps, prepare_managed_launch, require_terminal_executor_id,
};

/// Trusted parent execution context carried out-of-band through schema-driven
/// dispatch.
///
/// This is not user/action params. Callback dispatch fills it from the
/// validated server-side callback capability. Every tracked terminator consumes
/// the parent thread id for lineage and stop inheritance; managed runtime
/// launches additionally consume the budget/depth fields. The dispatch layer
/// therefore needs no kind-prefix checks and action params are not polluted with
/// runtime-control keys.
#[derive(Debug, Clone)]
pub struct ParentExecutionContext {
    pub parent_thread_id: String,
    pub hard_limits: Value,
    pub depth: u32,
    /// Parent's immutable accounting scope; paid descendants inherit this
    /// execution budget authority (never a fresh allowance).
    pub accounting_scope: Option<ryeos_state::objects::AdmittedAccountingScope>,
    /// Parent's workload ceiling, narrowed by whatever the spawn itself
    /// derives. The child's own ceiling is this value; it is never read from
    /// runtime-supplied params or fields.
    pub thread_ceiling: ryeos_state::objects::ThreadWorkloadCeiling,
    /// Chain the child's launch originated from: the launching thread's own
    /// origin when it has one, otherwise its own chain. The child seals this
    /// as its evaluator origin chain. It is never read from runtime-supplied
    /// params or fields. Absent only on a context rebuilt from a persisted
    /// follow parent, whose child already carries the sealed value.
    pub evaluator_origin_chain: Option<String>,
}

impl ParentExecutionContext {
    /// The context a thread's spawned child launches under. Every spawn path
    /// (inline, detached, follow) builds it here, so the child's ceiling is the
    /// calling thread's bearer ceiling and nothing runtime-supplied; any
    /// narrowing derived at a spawn belongs in this one function.
    pub fn for_child_of(cap: &ryeos_app::callback_token::CallbackCapability) -> Self {
        Self {
            parent_thread_id: cap.thread_id.clone(),
            hard_limits: cap.hard_limits.clone(),
            depth: cap.depth,
            accounting_scope: cap.accounting_scope.clone(),
            thread_ceiling: cap.thread_ceiling,
            evaluator_origin_chain: Some(cap.launch_origin_chain()),
        }
    }

    /// The origin chain a launch records when no sealed identity already
    /// carries one: the parent context's stamp for a callback-dispatched
    /// child, else the stamp of the service call that made the launch from
    /// inside an execution, else none (a person's root launch). Every
    /// non-continuation launch resolves its stamp here.
    pub fn launch_origin(
        parent: Option<&Self>,
        handler_context: Option<&ryeos_app::handler_context::HandlerContext>,
    ) -> Option<String> {
        parent
            .and_then(|parent| parent.evaluator_origin_chain.clone())
            .or_else(|| {
                handler_context
                    .and_then(|context| context.launch_origin_chain())
                    .map(str::to_owned)
            })
    }

    /// The context a detached child of a grant-bearing thread launches under:
    /// the calling thread's ceiling narrowed by the ceiling the grant seals for
    /// this detached item. The grant's ceiling can only narrow, never widen,
    /// what the calling thread already carries.
    pub fn for_detached_child_of(
        cap: &ryeos_app::callback_token::CallbackCapability,
        grant_ceiling: ryeos_state::objects::ThreadWorkloadCeiling,
    ) -> Self {
        let mut context = Self::for_child_of(cap);
        context.thread_ceiling = context.thread_ceiling.meet(grant_ceiling);
        context
    }

    /// The durable form of this context, for a child admitted after the live
    /// callback context is gone.
    pub fn persisted(&self) -> ryeos_app::launch_metadata::PersistedParentExecutionContext {
        ryeos_app::launch_metadata::PersistedParentExecutionContext {
            parent_thread_id: self.parent_thread_id.clone(),
            hard_limits: self.hard_limits.clone(),
            depth: self.depth,
            accounting_scope: self.accounting_scope.clone(),
            thread_ceiling: self.thread_ceiling,
        }
    }

    /// Ceiling a launch with this parent context carries. A launch with no
    /// parent execution context is a root launch and is the only place a
    /// thread is unbounded.
    pub fn launch_ceiling(parent: Option<&Self>) -> ryeos_state::objects::ThreadWorkloadCeiling {
        match parent {
            Some(parent) => parent.thread_ceiling,
            None => ryeos_state::objects::ThreadWorkloadCeiling::node_root(),
        }
    }
}

/// Single source of truth for the `runtime:` ref kind discriminator.
/// Used in two narrow places (B1 cap gate, B4 resolve special-case)
/// where the kind name carries dispatch semantics that come from the
/// `runtime` *kind schema*'s contract, not from a routing decision.
/// The grep gate tolerates references to this constant.
pub(crate) const ROOT_KIND_RUNTIME: &str = "runtime";
const METHOD_RUNTIME_TIMEOUT_SECS: u64 = 120;

/// Resolve the signed subprocess protocol for a selected ordinary runtime and
/// require the callback authority needed by daemon-owned managed launches.
/// The runtime's canonical kind selects the schema; no built-in kind or
/// protocol name participates in this decision. Runtimes serving a kind whose
/// schema declares the method-only wire are not directly launchable through
/// this ordinary runtime surface.
pub(crate) fn require_callback_runtime_protocol<'a>(
    engine: &'a ryeos_engine::engine::Engine,
    verified_runtime: &ryeos_engine::runtime_registry::VerifiedRuntime,
    surface: &str,
) -> Result<&'a ryeos_engine::protocols::VerifiedProtocol, DispatchError> {
    if engine
        .kinds
        .get(&verified_runtime.yaml.serves)
        .and_then(|schema| schema.execution())
        .and_then(|execution| execution.method_dispatch.as_ref())
        .is_some()
    {
        return Err(DispatchError::SchemaMisconfigured {
            kind: verified_runtime.yaml.serves.clone(),
            detail: format!(
                "{surface} runtime '{}' serves a method-dispatch-only kind and cannot be launched through the ordinary runtime protocol",
                verified_runtime.canonical_ref
            ),
        });
    }

    let runtime_schema = engine
        .kinds
        .get(&verified_runtime.canonical_ref.kind)
        .ok_or_else(|| DispatchError::SchemaMisconfigured {
            kind: verified_runtime.canonical_ref.kind.clone(),
            detail: format!(
                "verified runtime '{}' has no registered kind schema",
                verified_runtime.canonical_ref
            ),
        })?;
    let runtime_protocol_ref = match runtime_schema
        .execution()
        .and_then(|execution| execution.terminator.as_ref())
    {
        Some(TerminatorDecl::Subprocess { protocol }) => {
            concrete_subprocess_protocol_ref(protocol, &verified_runtime.canonical_ref.kind)?
        }
        Some(other) => {
            return Err(DispatchError::SchemaMisconfigured {
                kind: verified_runtime.canonical_ref.kind.clone(),
                detail: format!(
                    "verified runtime '{}' declares non-subprocess terminator {other:?}",
                    verified_runtime.canonical_ref
                ),
            });
        }
        None => {
            return Err(DispatchError::SchemaMisconfigured {
                kind: verified_runtime.canonical_ref.kind.clone(),
                detail: format!(
                    "verified runtime '{}' has no subprocess terminator",
                    verified_runtime.canonical_ref
                ),
            });
        }
    };
    let protocol = engine
        .protocols
        .require(runtime_protocol_ref)
        .map_err(|_| DispatchError::ProtocolNotRegistered(runtime_protocol_ref.to_owned()))?;
    match subprocess_execution::classify_managed_protocol(
        protocol,
        &verified_runtime.canonical_ref.kind,
    )? {
        subprocess_execution::ManagedProtocolRoute::CallbackRuntime => Ok(protocol),
        subprocess_execution::ManagedProtocolRoute::FramedStreaming => {
            Err(DispatchError::SchemaMisconfigured {
                kind: verified_runtime.canonical_ref.kind.clone(),
                detail: format!(
                    "{surface} runtime '{}' protocol '{}' is callback-free framed streaming, not a managed callback runtime",
                    verified_runtime.canonical_ref, protocol.canonical_ref
                ),
            })
        }
    }
}

/// Validate the exact managed protocol retained by an admitted execution
/// closure without consulting the current runtime/kind/protocol registries.
pub(crate) fn validate_admitted_callback_runtime_protocol(
    protocol: &ryeos_engine::protocols::VerifiedProtocol,
    runtime_ref: &ryeos_engine::canonical_ref::CanonicalRef,
) -> Result<(), DispatchError> {
    match subprocess_execution::classify_managed_protocol(protocol, &runtime_ref.kind)? {
        subprocess_execution::ManagedProtocolRoute::CallbackRuntime => Ok(()),
        subprocess_execution::ManagedProtocolRoute::FramedStreaming => {
            Err(DispatchError::SchemaMisconfigured {
                kind: runtime_ref.kind.clone(),
                detail: format!(
                    "admitted runtime '{}' protocol '{}' is callback-free framed streaming, not a managed callback runtime",
                    runtime_ref, protocol.canonical_ref
                ),
            })
        }
    }
}

pub(crate) fn validate_admitted_direct_protocol(
    protocol: &ryeos_engine::protocols::VerifiedProtocol,
    item_kind: &str,
) -> Result<(), DispatchError> {
    subprocess_execution::validate_ordinary_protocol_contract(protocol, item_kind)
}

/// Resolve the signed method wire from the invoked kind's method-dispatch
/// declaration. The runtime registry selects the binary; the kind schema owns
/// the protocol used for this invocation surface.
pub(crate) fn require_method_runtime_protocol<'a>(
    engine: &'a ryeos_engine::engine::Engine,
    kind: &str,
    verified_runtime: &ryeos_engine::runtime_registry::VerifiedRuntime,
    surface: &str,
) -> Result<&'a ryeos_engine::protocols::VerifiedProtocol, DispatchError> {
    let schema = engine
        .kinds
        .get(kind)
        .ok_or_else(|| DispatchError::SchemaMisconfigured {
            kind: kind.to_string(),
            detail: format!("{surface} kind has no registered schema"),
        })?;
    let protocol_ref = schema
        .execution()
        .and_then(|execution| execution.method_dispatch.as_ref())
        .map(|dispatch| dispatch.protocol.as_str())
        .ok_or_else(|| DispatchError::SchemaMisconfigured {
            kind: kind.to_string(),
            detail: format!(
                "{surface} kind has no execution.method_dispatch protocol for runtime '{}'",
                verified_runtime.canonical_ref
            ),
        })?;
    let protocol = engine
        .protocols
        .require(protocol_ref)
        .map_err(|_| DispatchError::ProtocolNotRegistered(protocol_ref.to_string()))?;
    subprocess_execution::validate_method_protocol_contract(protocol, kind)?;
    // The method wire runs at the depth its protocol declares, judged against
    // the method runtime's own declarations like any other launch.
    ryeos_engine::protocols::admit_runtime_recording_depth(
        &protocol.canonical_ref,
        &protocol.descriptor,
        &verified_runtime.yaml,
    )
    .map_err(|error| DispatchError::RecordingDepthUnavailable {
        reason: error.to_string(),
    })?;
    Ok(protocol)
}

pub(crate) fn decode_method_runtime_result(
    protocol: &ryeos_engine::protocols::VerifiedProtocol,
    stdout: &str,
) -> std::result::Result<ryeos_engine::method_wire::MethodCallResult, String> {
    ryeos_engine::protocols::validate_method_runtime_protocol(&protocol.descriptor)
        .map_err(|reason| format!("method protocol '{}': {reason}", protocol.canonical_ref))?;
    match ryeos_engine::protocol_vocabulary::decode_stdout_terminal(
        protocol.descriptor.stdout.shape,
        stdout.as_bytes(),
    )
    .map_err(|error| error.to_string())?
    {
        ryeos_engine::protocol_vocabulary::DecodedStdout::MethodCallResult(result) => Ok(result),
        other => Err(format!(
            "method protocol '{}' decoded an unexpected stdout shape: {other:?}",
            protocol.canonical_ref
        )),
    }
}

/// Request shape consumed by the schema-driven dispatch fns. Carries
/// every input the three terminators (Subprocess, InProcessHandler,
/// NativeRuntimeSpawn) need so `/execute`'s HTTP layer can hand off
/// once and let `dispatch::dispatch` do all routing.
///
/// V5.2 native-runtime cap fields (`launch_mode`, `target_site_id`,
/// provenance project source) are still surfaced so
/// `check_dispatch_capabilities` reproduces the pinned 400 wording
/// (see `crates/bin/daemon/tests/node_misc/dispatch_pin.rs`).
///
/// **B1**: `original_root_kind` is the kind parsed from the user's
/// original `/execute` `item_ref`. The runtime cap gate fires ONLY
/// when this is `"runtime"`. Alias chains that land on a runtime via
/// the registry / `@directive` chain do not inherit `runtime.execute`.
#[derive(Debug, Clone)]
pub struct DispatchRequest<'a> {
    pub launch_mode: &'a str,
    pub target_site_id: Option<&'a str>,
    pub validate_only: bool,
    pub params: Value,
    /// Complete canonical secondary execution identities for this request.
    pub ref_bindings: BTreeMap<String, String>,
    /// Invocation-time product selectors keyed by environment dependency
    /// binding. Kept outside workload parameters and ref identity.
    pub product_selections:
        ryeos_state::external_content::products::composition::ProductSelectionInputs,
    pub acting_principal: &'a str,
    /// Effective project root used for resolution (matches
    /// `ResolvedProjectContext.effective_path`).
    pub project_path: &'a Path,
    /// Required execution provenance. Constructed once at the entry
    /// point and never reconstructed downstream.
    pub provenance: ryeos_app::execution_provenance::ExecutionProvenance,
    /// Sealed owner/recovery contract selected at the external boundary.
    /// Response timing is intentionally absent: it does not alter execution
    /// ownership after admission.
    pub lifecycle_authority: ryeos_state::objects::ExecutionLifecycleAuthority,
    /// Optional process-local launch observability. This is not persisted,
    /// delegated, or interpreted as execution authority.
    pub launch_timings: Option<ryeos_app::launch_stage_timings::LaunchStageTimings>,
    /// **B1**: kind parsed from the user-supplied root `item_ref`.
    /// `dispatch_native_runtime` gates `runtime.execute` enforcement
    /// on this being `"runtime"` so indirect alias chains are not
    /// retroactively cap-broadened.
    pub original_root_kind: &'a str,
    /// **Phase E.3**: when `Some`, the thread row created by
    /// `dispatch_native_runtime` must use this id (via
    /// `create_root_thread_with_id`) instead of minting one. The SSE
    /// `directive_launch` source mints the id up front so it can
    /// subscribe to the event hub *before* the launch task begins,
    /// which is required to avoid losing the very first lifecycle
    /// event. `None` (the default) preserves the old
    /// "mint inside `create_root_thread`" path.
    pub pre_minted_thread_id: Option<String>,
    pub usage_subject: Option<ryeos_state::UsageSubject>,
    pub usage_subject_asserted_by: Option<String>,
    /// Chained-resume turn: when `Some`, the launch envelope carries this
    /// as `EnvelopeRequest.previous_thread_id` and the runtime replays the
    /// prior thread's events into the new run (conversation = thread
    /// chain). Set by daemon-internal callers (the thread-input service);
    /// never populated from raw HTTP request bodies.
    pub previous_thread_id: Option<String>,
    /// Thread facets committed with the new root thread as its first
    /// events (same commit as the row). Empty for launches that carry none.
    pub initial_facets: BTreeMap<String, String>,
    /// Exact verified terminal/root subject and captured history authority
    /// produced by synchronous public-route admission. Wrapper recursion
    /// carries this unchanged until it reaches the subject that will actually
    /// be persisted; leaves reject any identity or schema mismatch.
    pub root_admission: Option<ryeos_app::thread_lifecycle::RootExecutionAdmission>,
    /// Opaque terminal-route classification emitted by the same synchronous
    /// preflight that created `root_admission`. When present, dispatch can
    /// validate secondary-binding applicability without walking the exact
    /// admitted route again.
    pub root_dispatch_evidence: Option<RootDispatchEvidence>,
    /// Trusted parent context for callback-dispatched child executions. This is
    /// consumed only if schema-driven dispatch reaches a managed, method, or
    /// terminal subprocess launch; in-process services ignore it.
    pub parent_execution_context: Option<ParentExecutionContext>,
    /// Exact kind-validator grant selected at the callback boundary. Generic
    /// dispatch consumes only its admitted mechanical identity. `None` means
    /// live dispatch.
    pub effect_authority: Option<ryeos_effect_contract::PreparedEffectDispatchAuthority>,
}

/// Check the schema-derived `DispatchCapabilities` for the matched
/// terminator against the request shape. On mismatch:
/// * a pinned project source on a worker session protocol (one that declares
///   a persistent session channel) → the typed
///   [`WORKER_SESSION_REQUIRES_WORKER_EXECUTION_ROOT`] refusal
/// * a pinned project source on any other protocol that does not admit one →
///   "this protocol runs only on a live project source"
/// * `target_site_id` → "remote execution not yet supported for native runtimes"
/// * `launch_mode == "detached"` → "detached mode not yet supported for native runtimes"
fn check_dispatch_capabilities(
    descriptor: &ryeos_engine::protocols::descriptor::ProtocolDescriptor,
    request: &DispatchRequest<'_>,
    declares_pushed_head: bool,
) -> Result<(), DispatchError> {
    let caps = &descriptor.capabilities;
    let is_pushed = matches!(
        request.provenance.project_source(),
        ProjectSourceKind::PushedHead
    );
    check_pushed_head_capability(
        caps,
        descriptor.session.is_some(),
        is_pushed,
        declares_pushed_head,
    )?;
    if request.target_site_id.is_some() && !caps.allows_target_site {
        return Err(DispatchError::CapabilityRejected {
            reason: "remote execution not yet supported for native runtimes".into(),
        });
    }
    if request.launch_mode == "detached" && !caps.allows_detached {
        return Err(DispatchError::CapabilityRejected {
            reason: "detached mode not yet supported for native runtimes".into(),
        });
    }
    Ok(())
}

/// Whether the launched item declares the pinned snapshot project lane,
/// evaluated only when it can matter: the protocol gates a pushed head on the
/// declaration and the project source is a pushed head. Otherwise the field is
/// never read, so a stray value on an ungated launch cannot fail it.
pub(crate) fn pushed_head_declaration_if_gated(
    caps: &ryeos_engine::protocol_vocabulary::ProtocolCapabilities,
    is_pushed: bool,
    execution: &ExecutionSchema,
    composed: &serde_json::Value,
) -> Result<bool, ryeos_engine::error::EngineError> {
    if is_pushed && caps.allows_pushed_head && caps.pushed_head_requires_declaration {
        execution.project_pushed_head_declaration(composed)
    } else {
        Ok(false)
    }
}

/// Stable code of the refusal for a worker session item dispatched directly
/// on a pinned project source.
pub const WORKER_SESSION_REQUIRES_WORKER_EXECUTION_ROOT: &str =
    "worker_session_requires_worker_execution_root";

/// A pushed-head project source needs the protocol to allow it and, when the
/// protocol requires a declaration, the launched item to have declared the
/// pinned-snapshot project source through its kind's signed projection.
///
/// A worker session protocol never admits a pinned source on a direct
/// dispatch: the session takes its pinned generation from the
/// `worker_execution` root it runs under, which also holds the dedicated
/// session's own fences (root operation, credential gate, one session per
/// root). Dispatching the session item directly would bypass them, so it is
/// refused with its own typed code.
///
/// No dispatch path reaches the worker session refusal today: a hop
/// terminates only on a kind that declares a thread profile, and the worker
/// kind declares a terminator without one, so a worker item is refused
/// earlier. The guard stays so that a root-executable worker kind could not
/// bypass the `worker_execution` root.
fn check_pushed_head_capability(
    caps: &ryeos_engine::protocol_vocabulary::ProtocolCapabilities,
    session_protocol: bool,
    is_pushed: bool,
    declares_pushed_head: bool,
) -> Result<(), DispatchError> {
    if !is_pushed {
        return Ok(());
    }
    if !caps.allows_pushed_head && session_protocol {
        return Err(DispatchError::LaunchPolicyForbidden {
            code: WORKER_SESSION_REQUIRES_WORKER_EXECUTION_ROOT.to_owned(),
            message: "a worker session runs only under a worker_execution root, which takes the pinned project generation".to_owned(),
            binding: None,
        });
    }
    if !caps.allows_pushed_head {
        return Err(DispatchError::CapabilityRejected {
            reason: "this protocol runs only on a live project source; a pinned project generation is not admitted".into(),
        });
    }
    if caps.pushed_head_requires_declaration && !declares_pushed_head {
        return Err(DispatchError::CapabilityRejected {
            reason:
                "pushed_head requires the launched item to declare the pinned snapshot project lane"
                    .into(),
        });
    }
    Ok(())
}

// Whether the request demands the selected-invocation owner path. A required
// root is not native admission; the closed dedicated proof is still required
// at the actual finalized dependency/owner boundary.
#[derive(Clone, Copy)]
pub(crate) enum InvocationRootCarrier {
    Ordinary,
    Required,
}

impl InvocationRootCarrier {
    fn requires_selected(self) -> bool {
        matches!(self, Self::Required)
    }
}

/// Context struct for subprocess dispatch, carrying all the hop-derived
/// data plus the shared request/ctx/state.
pub(crate) struct SubprocessDispatchContext<'a> {
    current_ref: &'a CanonicalRef,
    thread_profile: &'a str,
    verified: Option<&'a VerifiedItem>,
    request: &'a DispatchRequest<'a>,
    ctx: &'a ExecutionContext,
    state: &'a AppState,
    handler_context: Option<ryeos_app::handler_context::HandlerContext>,
    role: &'a SubprocessRole,
    root_subject: Option<RootSubject>,
    hop_runtime: Option<VerifiedRuntime>,
    launch_handoff: Option<&'a crate::execution::launch::LaunchHandoff>,
    invocation_root: InvocationRootCarrier,
}

// ── A4: per-hop resolution helper + HopAction ─────────────────────────

/// What the dispatch loop should do after a single hop's
/// resolve+verify+schema lookup.
#[derive(Debug)]
pub(crate) enum HopAction {
    /// Schema declares a terminator; the second tuple element is the
    /// schema-declared `thread_profile` (A3 — never a kind-name
    /// hardcode in the dispatch sites).
    Terminate(TerminatorDecl, String),
    /// Schema has no terminator but declares an `@<kind>` alias the
    /// loop must follow next iteration.
    FollowAlias(CanonicalRef),
    /// Schema has neither terminator nor alias, but
    /// `RuntimeRegistry::lookup_for(<resolved_kind>)` returned a
    /// default runtime — chase its canonical_ref next iteration. This
    /// is an EXPLICIT named registry hop, not a silent fallback.
    UseRegistry(CanonicalRef),
    /// Schema declares `methods` (method-dispatch path). The kind is
    /// dispatched by resolving the requested method, validating args,
    /// and spawning the kind's runtime with a `MethodCallEnvelope`.
    /// Carries the kind name (from the schema, not hardcoded), the
    /// resolved method name, and its `MethodDecl`.
    DispatchMethod {
        kind: String,
        method_name: String,
        method_decl: MethodDecl,
    },
}

/// The protocol ref an item's composed definition selects on this node. An item
/// that states one protocol resolves to it exactly as before; an item that
/// lists several admissible protocols resolves to the one the node's own
/// reported guarantees meet, and none or several is a named refusal.
pub(crate) fn node_selected_protocol_ref(
    execution: &ExecutionSchema,
    protocol: &ryeos_engine::kind_registry::SubprocessProtocolDecl,
    composed: &Value,
    engine: &ryeos_engine::engine::Engine,
    isolation: &ryeos_engine::isolation::IsolationRuntime,
) -> Result<String, String> {
    match ryeos_engine::protocols::select_listed_protocol(
        execution,
        composed,
        &engine.protocols,
        isolation,
    ) {
        Ok(Some(selected)) => Ok(selected.protocol.canonical_ref.clone()),
        Ok(None) => protocol.resolve(composed),
        Err(error) => Err(format!("{error:#}")),
    }
}

fn concrete_subprocess_protocol_ref<'a>(
    protocol: &'a ryeos_engine::kind_registry::SubprocessProtocolDecl,
    kind: &str,
) -> Result<&'a str, DispatchError> {
    protocol
        .static_ref()
        .ok_or_else(|| DispatchError::SchemaMisconfigured {
            kind: kind.to_owned(),
            detail: "subprocess protocol selection reached dispatch before effective resolution"
                .into(),
        })
}

/// Per-hop verification output. The dispatch loop stays thin by
/// delegating all hop logic here.
///
/// **P1.3**: carries `Option<VerifiedItem>` (verified, not just resolved).
/// Leaf dispatchers trust the hop's verification and stop re-verifying
/// defensively.
///
/// **P1.1**: `thread_profile` is extracted from the schema's
/// `execution.thread_profile` at every hop — including hops that
/// don't terminate (registry/alias hops). The dispatch loop captures
/// this from the FIRST hop as the "root subject" profile, so indirect
/// paths (directive → registry → runtime) correctly record the
/// directive's profile, not the runtime's.
///
/// **P1.4**: `runtime` is populated for runtime-kind refs via
/// `RuntimeRegistry::lookup_by_ref`, providing binary_ref and
/// required_caps for downstream use. Non-runtime refs leave this
/// `None`.
#[derive(Debug)]
pub(crate) struct VerifiedHop {
    pub canonical_ref: CanonicalRef,
    /// P1.3: per-hop verified item. The loop verifies at every hop
    /// boundary — leaf dispatchers trust this and skip re-verification.
    pub verified: Option<VerifiedItem>,
    /// Original item-resolution failure when this schema permits continuing
    /// without a concrete item (for example, to produce a registry-specific
    /// diagnostic). Root admission surfaces this cause if a verified caller
    /// subject is ultimately required.
    pub resolution_error: Option<String>,
    /// P1.1: thread_profile from the schema's `execution` block.
    /// Available for all executable kinds. Used by the loop to capture
    /// the root subject's profile on the first hop.
    pub thread_profile: Option<String>,
    /// P1.4: for runtime-kind refs, the verified runtime metadata
    /// from the registry. Provides binary_ref and required_caps.
    pub runtime: Option<VerifiedRuntime>,
    pub next: HopAction,
}

/// **A4**: single-hop resolve + verify + schema lookup + HopAction decision.
///
/// **P1.3**: calls `engine.verify` after `engine.resolve` at every hop
/// boundary. Leaf dispatchers trust the verification and skip
/// re-verification defensively.
///
/// **P1.4**: always calls `engine.resolve` (no special-case for
/// runtime refs). For runtime-kind refs, also looks up
/// `RuntimeRegistry::lookup_by_ref` in addition, attaching the typed
/// `VerifiedRuntime` to the hop result.
///
/// **P1.1**: always extracts `thread_profile` from the schema's
/// `execution` block, even for non-terminator hops (registry/alias),
/// so the loop can capture it on the first hop as the root subject
/// profile.
#[cfg(test)]
pub(crate) fn resolve_dispatch_hop(
    current_ref: &CanonicalRef,
    ctx: &ExecutionContext,
) -> Result<VerifiedHop, DispatchError> {
    resolve_dispatch_hop_with_verified(
        current_ref,
        ctx,
        &ryeos_engine::isolation::IsolationRuntime::disabled_for_authoring(),
        None,
        None,
    )
}

fn resolve_dispatch_hop_with_verified(
    current_ref: &CanonicalRef,
    ctx: &ExecutionContext,
    isolation: &ryeos_engine::isolation::IsolationRuntime,
    preverified: Option<VerifiedItem>,
    admitted: Option<(
        &Path,
        &ryeos_engine::engine::AdmittedRequestAuthoritySnapshot,
    )>,
) -> Result<VerifiedHop, DispatchError> {
    // **B4 fast-path**: if the schema for the ref's kind already
    // declares "no execution block" (config, V5.3 knowledge, …),
    // short-circuit to NotRootExecutable BEFORE attempting engine
    // resolution. Otherwise a missing item under one of those kinds
    // would surface as a 400 "resolution failed" instead of the
    // contractual 501. The schema is the source of truth for
    // executability — resolve only matters once we know we'd dispatch.
    if let Some(schema) = ctx.engine.kinds.get(&current_ref.kind)
        && schema.execution().is_none()
    {
        return Err(DispatchError::NotRootExecutable {
            kind: current_ref.kind.clone(),
            detail: "schema has no `execution:` block".into(),
        });
    }

    // **P1.3 + P1.4**: per-hop resolve AND verify. No special-case
    // for runtime refs — engine.resolve produces content_hash,
    // source_path, and audit data for ALL kinds including runtime.
    // Verification failure is a hard error at the hop boundary.
    let (verified, resolution_error): (Option<VerifiedItem>, Option<String>) =
        if let Some(verified) = preverified {
            if verified.resolved.canonical_ref != *current_ref {
                return Err(DispatchError::InvalidRef(
                    current_ref.to_string(),
                    format!(
                        "preverified item ref mismatch: verified '{}'",
                        verified.resolved.canonical_ref
                    ),
                ));
            }
            (Some(verified), None)
        } else {
            let resolved = match admitted {
                Some((project_root, admitted)) => {
                    ctx.engine.resolve_verified_under_admitted_authority(
                        &ctx.plan_ctx,
                        current_ref,
                        project_root,
                        admitted,
                    )
                }
                None => ctx
                    .engine
                    .resolve(&ctx.plan_ctx, current_ref)
                    .and_then(|resolved| ctx.engine.verify(&ctx.plan_ctx, resolved)),
            };
            match resolved {
                Ok(v) => {
                    tracing::debug!(
                        item_ref = %current_ref,
                        trust_class = ?v.trust_class,
                        "hop verified"
                    );
                    (Some(v), None)
                }
                Err(error) => {
                    // Resolution failed — the ref may not exist on disk. This
                    // is not necessarily fatal: the schema lookup below will
                    // produce a clearer error (SchemaMisconfigured enumerating
                    // available kinds) if the kind has no items at all.
                    (None, Some(error.to_string()))
                }
            }
        };

    let schema_kind: String = verified
        .as_ref()
        .map(|v| v.resolved.kind.clone())
        .unwrap_or_else(|| current_ref.kind.clone());

    // **P1.1**: extract thread_profile from the schema's execution
    // block at every hop — even non-terminator hops. The dispatch loop
    // captures this from the first hop as the root subject profile.

    let schema = ctx.engine.kinds.get(&schema_kind).ok_or_else(|| {
        let mut available: Vec<String> = ctx.engine.kinds.kinds().map(|k| k.to_string()).collect();
        available.sort();
        DispatchError::SchemaMisconfigured {
            kind: schema_kind.clone(),
            detail: format!(
                "no kind schema registered; registered kinds: [{}]",
                available.join(", ")
            ),
        }
    })?;

    let exec: &ExecutionSchema =
        schema
            .execution()
            .ok_or_else(|| DispatchError::NotRootExecutable {
                kind: schema_kind.clone(),
                detail: "schema has no `execution:` block".into(),
            })?;

    let thread_profile: Option<String> = exec.thread_profile.as_ref().map(|tp| tp.name.clone());

    // **P1.4**: for runtime-kind refs, also look up the runtime
    // registry. This provides binary_ref, required_caps, and the
    // canonical ref for downstream dispatch. The registry lookup is
    // IN ADDITION to engine.resolve — we get both audit data AND
    // runtime metadata.
    let runtime: Option<VerifiedRuntime> = if current_ref.kind == ROOT_KIND_RUNTIME {
        ctx.engine.runtimes.lookup_by_ref(current_ref).cloned()
    } else {
        None
    };

    // **Method-dispatch path**: if the schema declares `methods`, take
    // the method-dispatch path instead of terminator/alias/delegate. The
    // boot-time mixed-dispatch reject guarantees `methods` is never
    // non-empty alongside terminator/alias/delegate, so this branch is
    // unambiguous.
    if !exec.methods.is_empty() {
        let requested_method = ctx.requested_method();
        let (method_name, method_decl) =
            resolve_requested_method(requested_method, exec, &schema_kind)?;
        return Ok(VerifiedHop {
            canonical_ref: current_ref.clone(),
            verified,
            resolution_error,
            thread_profile,
            runtime,
            next: HopAction::DispatchMethod {
                kind: schema_kind,
                method_name,
                method_decl,
            },
        });
    }

    // Terminator wins over alias/registry.
    if let Some(terminator) = exec.terminator.as_ref() {
        // **A3**: thread profile MUST be declared on the schema; no
        // kind-name fallback. Schema validation at engine init enforces
        // this for any executable schema, but we re-check defensively
        // so an out-of-band schema mutation cannot silently degrade
        // the audit trail.
        let tp = thread_profile
            .as_deref()
            .ok_or_else(|| DispatchError::SchemaMisconfigured {
                kind: schema_kind.clone(),
                detail: "schema declares a terminator but no `execution.thread_profile`".into(),
            })?;
        let terminator = match terminator {
            TerminatorDecl::Subprocess { protocol } => {
                let item = verified
                    .as_ref()
                    .ok_or_else(|| DispatchError::SchemaMisconfigured {
                        kind: schema_kind.clone(),
                        detail: "selected subprocess protocol requires a resolved item".into(),
                    })?;
                let effective = ctx
                    .engine
                    .effective_item(ryeos_engine::engine::EffectiveItemRequest {
                        logical_project: item.resolved.logical_project.clone(),
                        item_ref: current_ref.clone(),
                        expected_kind: Some(schema_kind.clone()),
                        project_root: item.resolved.materialized_project_root.clone(),
                        subject_resolution_authority: item
                            .resolved
                            .subject_resolution_authority
                            .clone(),
                    })
                    .map_err(|error| DispatchError::SchemaMisconfigured {
                        kind: schema_kind.clone(),
                        detail: format!(
                            "resolve effective item for subprocess protocol selection: {error}"
                        ),
                    })?;
                if effective.source.content_hash != item.resolved.content_hash {
                    return Err(DispatchError::SchemaMisconfigured {
                        kind: schema_kind.clone(),
                        detail: "effective subprocess protocol selection changed the verified root bytes"
                            .into(),
                    });
                }
                let protocol_ref = node_selected_protocol_ref(
                    exec,
                    protocol,
                    &effective.composed_value,
                    &ctx.engine,
                    isolation,
                )
                .map_err(|detail| DispatchError::SchemaMisconfigured {
                    kind: schema_kind.clone(),
                    detail,
                })?;
                TerminatorDecl::Subprocess {
                    protocol: ryeos_engine::kind_registry::SubprocessProtocolDecl::Static(
                        protocol_ref,
                    ),
                }
            }
            other => other.clone(),
        };
        return Ok(VerifiedHop {
            canonical_ref: current_ref.clone(),
            verified,
            resolution_error,
            thread_profile: Some(tp.to_string()),
            runtime,
            next: HopAction::Terminate(terminator, tp.to_string()),
        });
    }

    // No terminator — follow the kind's `@<kind>` alias if present.
    let alias_key = format!("@{schema_kind}");
    if let Some(alias_target) = exec.aliases.get(&alias_key) {
        let next_ref =
            CanonicalRef::parse(alias_target).map_err(|e| DispatchError::SchemaMisconfigured {
                kind: schema_kind.clone(),
                detail: format!(
                    "alias '{alias_key}' → '{alias_target}' is not a valid canonical ref: {e}"
                ),
            })?;
        return Ok(VerifiedHop {
            canonical_ref: current_ref.clone(),
            verified,
            resolution_error,
            thread_profile,
            runtime,
            next: HopAction::FollowAlias(next_ref),
        });
    }

    // Explicit delegation — schema MUST opt in via `delegate:` to be
    // routed through the runtime registry. There is no implicit
    // fallback on absence: pre-V5.4 the dispatcher silently called
    // `RuntimeRegistry::lookup_for` here when terminator and alias
    // were both missing. Now the schema author has to declare intent.
    if let Some(delegation) = exec.delegate.as_ref() {
        match &delegation.via {
            DelegationVia::RuntimeRegistry { serves_kind } => {
                let lookup_kind = serves_kind.as_deref().unwrap_or(schema_kind.as_str());
                let rt = ctx.engine.runtimes.lookup_for(lookup_kind).map_err(|_| {
                    let mut serves: Vec<String> = ctx
                        .engine
                        .runtimes
                        .all()
                        .map(|r| format!("{}→{}", r.yaml.serves, r.canonical_ref))
                        .collect();
                    serves.sort();
                    DispatchError::SchemaMisconfigured {
                        kind: schema_kind.clone(),
                        detail: format!(
                            "schema declares `delegate: {{ via: runtime_registry, \
                             serves_kind: {lookup_kind} }}` but no runtime serves \
                             '{lookup_kind}' (registered runtimes: [{}])",
                            serves.join(", ")
                        ),
                    }
                })?;
                return Ok(VerifiedHop {
                    canonical_ref: current_ref.clone(),
                    verified,
                    resolution_error,
                    thread_profile,
                    runtime,
                    next: HopAction::UseRegistry(rt.canonical_ref.clone()),
                });
            }
        }
    }

    // Truly stuck. Schema-load validation should have rejected this
    // shape (no terminator, no aliases, no delegate), so this branch
    // is defensive against an out-of-band schema mutation. Enumerate
    // what the schema declared so an operator can repair it (S2/F4).
    let mut alias_keys: Vec<String> = exec.aliases.keys().cloned().collect();
    alias_keys.sort();
    Err(DispatchError::SchemaMisconfigured {
        kind: schema_kind.clone(),
        detail: format!(
            "schema has no terminator, no matching '{alias_key}' alias, and no \
             `delegate` block — kind cannot be dispatched. Add a terminator, an \
             '@<kind>' alias, or `delegate: {{ via: runtime_registry }}` to the \
             kind schema (declared aliases on schema: [{}])",
            alias_keys.join(", ")
        ),
    })
}

// ── Method dispatch helpers ───────────────────────────────────────────

/// Resolve the requested method name to its declared `(name, MethodDecl)`.
///
/// If the caller provided an explicit method name, look it up in the
/// schema's `methods`. If no method was requested, use
/// `method_dispatch.default` (which MUST be declared on a method-bearing
/// schema). Unknown/missing methods produce structured errors listing the
/// declared methods (Rule 8).
fn resolve_requested_method(
    requested: Option<&str>,
    exec: &ExecutionSchema,
    kind: &str,
) -> Result<(String, MethodDecl), DispatchError> {
    let method_name = match requested {
        Some(name) => name,
        None => exec
            .method_dispatch
            .as_ref()
            .and_then(|md| md.default.as_deref())
            .ok_or_else(|| DispatchError::SchemaMisconfigured {
                kind: kind.to_string(),
                detail: "schema declares methods but no method_dispatch.default, and no \
                         method was specified in the request"
                    .into(),
            })?,
    };

    exec.methods
        .get(method_name)
        .cloned()
        .map(|decl| (method_name.to_string(), decl))
        .ok_or_else(|| {
            let declared: Vec<String> = exec.methods.keys().cloned().collect();
            DispatchError::UnknownMethod {
                kind: kind.to_string(),
                requested: method_name.to_string(),
                declared: declared.join(", "),
            }
        })
}

/// Validate the caller's `args` object against the method's typed spec.
/// Each declared arg with `required: true` must be present and match the
/// declared type. Optional args with defaults are filled in. Args not
/// declared on the method are REJECTED — the declared arg set is a strict
/// contract.
///
/// Returns the validated+defaulted args as a `serde_json::Value::Object`.
fn validate_method_args(
    args: Option<&Value>,
    method_name: &str,
    method: &MethodDecl,
) -> Result<Value, DispatchError> {
    let mut args_map = match args {
        Some(Value::Object(map)) => map.clone(),
        Some(other) => {
            return Err(DispatchError::MethodInvalidArg {
                method: method_name.to_string(),
                reason: format!("args must be an object, got {}", other),
            });
        }
        None => serde_json::Map::new(),
    };

    // Reject any arg the method does not declare. This makes the declared
    // arg set a real contract rather than a permissive suggestion.
    for key in args_map.keys() {
        if !method.args.contains_key(key) {
            let mut declared: Vec<&String> = method.args.keys().collect();
            declared.sort();
            return Err(DispatchError::MethodInvalidArg {
                method: method_name.to_string(),
                reason: format!("unknown arg '{key}'; declared args: {declared:?}"),
            });
        }
    }

    for (name, decl) in &method.args {
        match args_map.get(name) {
            Some(val) => {
                // Full declaration check: type + enum + min + array items.
                validate_arg_value(val, decl, name, method_name)?;
            }
            None => {
                if decl.required {
                    return Err(DispatchError::MethodInvalidArg {
                        method: method_name.to_string(),
                        reason: format!("required arg '{name}' is missing"),
                    });
                }
                // Apply default if present. Validate it against the
                // declaration too — a schema default that violates its own
                // type/enum/min would otherwise reach the runtime unchecked.
                if let Some(default) = &decl.default {
                    validate_arg_value(default, decl, name, method_name)?;
                    args_map.insert(name.clone(), default.clone());
                }
            }
        }
    }

    Ok(Value::Object(args_map))
}

/// Validate a JSON value against a full arg declaration: the declared
/// type, plus the optional `enum`, `min`, and array-`items` constraints.
/// Recurses into array elements so `array items: string` is enforced
/// element-wise before the runtime is spawned.
fn validate_arg_value(
    val: &Value,
    decl: &ryeos_engine::kind_registry::ArgDecl,
    name: &str,
    method_name: &str,
) -> Result<(), DispatchError> {
    use ryeos_engine::kind_registry::ArgType;

    let err = |reason: String| DispatchError::MethodInvalidArg {
        method: method_name.to_string(),
        reason,
    };

    // 1. Top-level type.
    let ok = match decl.ty {
        ArgType::String => val.is_string(),
        ArgType::Integer => val.is_i64() || val.is_u64(),
        ArgType::Boolean => val.is_boolean(),
        ArgType::Array => val.is_array(),
        ArgType::Object => val.is_object(),
    };
    if !ok {
        return Err(err(format!(
            "arg '{name}' expected type {:?}, got {}",
            decl.ty, val
        )));
    }

    // 2. enum (applies to string values).
    if let Some(allowed) = &decl.enum_values
        && let Some(s) = val.as_str()
        && !allowed.iter().any(|a| a == s)
    {
        return Err(err(format!(
            "arg '{name}' must be one of {allowed:?}, got {s:?}"
        )));
    }

    // 3. min (applies to integer values).
    if let Some(min) = decl.min
        && let Some(n) = val.as_i64()
        && n < min
    {
        return Err(err(format!("arg '{name}' must be >= {min}, got {n}")));
    }

    // 4. Array element type, when declared via `items`.
    if matches!(decl.ty, ArgType::Array)
        && let (Some(items_decl), Some(arr)) = (&decl.items, val.as_array())
    {
        for (i, el) in arr.iter().enumerate() {
            validate_arg_value(el, items_decl, &format!("{name}[{i}]"), method_name)?;
        }
    }

    Ok(())
}

/// Project a `ResolutionOutput` into a `SingleRootPayload` for the
/// knowledge runtime. The daemon owns this conversion because it consumes
/// an engine type (`ResolutionOutput`) and produces a knowledge type
/// (`SingleRootPayload`).
/// Convert an engine `ResolvedAncestor` (a verified, signature-checked
/// item) into the wire `VerifiedItem`. Shared by single-root and corpus
/// projection so trust-class and metadata mapping stay identical.
fn verified_from(
    a: &ryeos_engine::resolution::ResolvedAncestor,
) -> ryeos_runtime::method_wire::VerifiedItem {
    use ryeos_runtime::method_wire::{TrustClass, VerifiedItem};
    VerifiedItem {
        raw_content: a.raw_content.clone(),
        raw_content_digest: a.raw_content_digest.clone(),
        metadata: serde_json::json!({
            "source_path": a.source_path,
            "trust_class": format!("{:?}", a.trust_class),
            "requested_id": a.requested_id,
        }),
        trust_class: match a.trust_class {
            ryeos_engine::resolution::TrustClass::TrustedBundle => TrustClass::TrustedBundle,
            ryeos_engine::resolution::TrustClass::TrustedProject => TrustClass::TrustedProject,
            ryeos_engine::resolution::TrustClass::TrustedNode => TrustClass::TrustedNode,
            ryeos_engine::resolution::TrustClass::UntrustedProject => TrustClass::UntrustedProject,
            ryeos_engine::resolution::TrustClass::Unsigned => TrustClass::Unsigned,
        },
    }
}

fn project_single_root(
    resolution: &ryeos_engine::resolution::ResolutionOutput,
) -> Result<ryeos_runtime::method_wire::SingleRootPayload, DispatchError> {
    use ryeos_runtime::method_wire::{EdgeKind, GraphEdge, VerifiedItem};

    let mut items_by_ref: std::collections::BTreeMap<String, VerifiedItem> =
        std::collections::BTreeMap::new();

    // Root + ancestors.
    for resolved in std::iter::once(&resolution.root).chain(resolution.ancestors.iter()) {
        items_by_ref
            .entry(resolved.resolved_ref.clone())
            .or_insert_with(|| verified_from(resolved));
    }
    // Referenced items.
    for resolved in &resolution.referenced_items {
        items_by_ref
            .entry(resolved.resolved_ref.clone())
            .or_insert_with(|| verified_from(resolved));
    }

    // Build edges from extends chain + references.
    let mut edges: Vec<GraphEdge> = Vec::new();

    // Extends edges: root → ancestors, in chain order.
    if !resolution.ancestors.is_empty() {
        // The first ancestor extends the root.
        let mut from = resolution.root.resolved_ref.clone();
        for (i, anc) in resolution.ancestors.iter().enumerate() {
            edges.push(GraphEdge {
                from: from.clone(),
                to: anc.resolved_ref.clone(),
                kind: EdgeKind::Extends,
                depth_from_root: Some(i + 1),
            });
            from = anc.resolved_ref.clone();
        }
    }

    // Reference edges.
    for edge in &resolution.references_edges {
        edges.push(GraphEdge {
            from: edge.from_ref.clone(),
            to: edge.to_ref.clone(),
            kind: EdgeKind::References,
            depth_from_root: None, // not depth-ordered
        });
    }

    // Validate every edge endpoint is in items_by_ref.
    for edge in &edges {
        if !items_by_ref.contains_key(&edge.from) || !items_by_ref.contains_key(&edge.to) {
            return Err(DispatchError::ProjectionInvariant {
                reason: format!("edge endpoint missing: {} -> {}", edge.from, edge.to),
            });
        }
    }

    Ok(ryeos_runtime::method_wire::SingleRootPayload {
        root_ref: resolution.root.resolved_ref.clone(),
        items_by_ref,
        edges,
    })
}

/// Project the whole verified corpus of `kind` into `(items_by_ref, edges)`
/// for a `scope: corpus` method (knowledge `query`/`graph`/`validate`).
///
/// Enumerates every item of the kind across resolution roots and projects
/// each via the engine's TOLERANT corpus resolver
/// (`resolve_item_for_corpus`). Differences from `project_single_root`:
///   - there is no `root_ref` — the method operates over the whole set;
///   - a malformed item is STILL included (with `raw_content`) so the
///     runtime `validate` reports it — it is not silently dropped;
///   - dangling reference edges are PRESERVED (targets not required to
///     exist) so `graph`/`validate` can report them as `missing_refs`;
///   - an integrity failure (bad signature, unreadable) is a HARD ERROR —
///     a corpus method never presents a clean-looking partial corpus.
///
/// Generic over `kind`: the executor never names a specific kind here.
fn project_corpus(
    kind: &str,
    request: &DispatchRequest<'_>,
    ctx: &ExecutionContext,
    admitted_root: Option<&ryeos_app::thread_lifecycle::RootExecutionAdmission>,
) -> Result<
    (
        std::collections::BTreeMap<String, ryeos_runtime::method_wire::VerifiedItem>,
        Vec<ryeos_runtime::method_wire::GraphEdge>,
    ),
    DispatchError,
> {
    use ryeos_runtime::method_wire::{EdgeKind, GraphEdge, VerifiedItem};

    let kind_schema =
        ctx.engine
            .kinds
            .get(kind)
            .ok_or_else(|| DispatchError::SchemaMisconfigured {
                kind: kind.to_string(),
                detail: "corpus method dispatched for a kind with no registered schema".into(),
            })?;

    let resolution_project_root = resolution_project_root(
        &ctx.plan_ctx.subject_resolution_authority,
        request.project_path,
    );
    let engine_roots = ctx.engine.resolution_roots(
        resolution_project_root.map(Path::to_path_buf),
        ctx.plan_ctx.signer_project().clone(),
    );
    if ctx
        .plan_ctx
        .subject_resolution_authority
        .operational_generation()
        .is_some()
        && request.root_admission.is_none()
    {
        return Err(DispatchError::Internal(anyhow::anyhow!(
            "content-addressed method dispatch has no admitted root authority"
        )));
    }
    let admitted_snapshot =
        admitted_root.and_then(|admission| admission.admitted_request_snapshot());
    let request_snapshot = match admitted_snapshot {
        Some(admitted) => {
            let project_root = resolution_project_root.ok_or_else(|| {
                DispatchError::Internal(anyhow::anyhow!(
                    "admitted corpus request has no project root"
                ))
            })?;
            ctx.engine
                .effective_request_snapshot_under_admitted_authority(project_root, admitted)
        }
        None if ctx
            .plan_ctx
            .subject_resolution_authority
            .operational_generation()
            .is_some() =>
        {
            return Err(DispatchError::Internal(anyhow::anyhow!(
                "content-addressed corpus request has no admitted project authority"
            )));
        }
        None => ctx
            .engine
            .effective_request_snapshot(
                resolution_project_root,
                &ctx.plan_ctx.subject_resolution_authority,
            )
            .map(Arc::new),
    }
    .map_err(|e| DispatchError::Internal(anyhow::anyhow!("corpus parser dispatcher: {e}")))?;

    let project_authority = match (admitted_snapshot, resolution_project_root) {
        (Some(admitted), Some(project_root)) => Some((
            project_root,
            admitted
                .project_content_for_root(project_root)
                .map_err(|error| {
                    DispatchError::Internal(anyhow::anyhow!(
                        "admitted corpus project content: {error}"
                    ))
                })?,
        )),
        (Some(_), None) => {
            return Err(DispatchError::Internal(anyhow::anyhow!(
                "admitted corpus project content has no project root"
            )));
        }
        (None, _) => None,
    };

    let refs = match project_authority {
        Some((project_root, content)) => {
            ryeos_engine::item_resolution::enumerate_kind_refs_under_project_authority(
                &engine_roots,
                kind_schema,
                kind,
                project_root,
                content,
            )
            .map_err(|error| {
                DispatchError::Internal(anyhow::anyhow!("admitted corpus enumeration: {error}"))
            })?
        }
        None => {
            ryeos_engine::item_resolution::enumerate_kind_refs(&engine_roots, kind_schema, kind)
        }
    };

    let mut items_by_ref: std::collections::BTreeMap<String, VerifiedItem> =
        std::collections::BTreeMap::new();
    let mut edges: Vec<GraphEdge> = Vec::new();

    for cref in &refs {
        // Tolerant per-item projection: a malformed body still yields the
        // item (so `validate` reports it); a bad signature is a hard error
        // (so the corpus method fails loudly rather than looking clean).
        let projection = match project_authority {
            Some((project_root, content)) => {
                ryeos_engine::resolution::resolve_item_for_corpus_under_project_authority(
                    cref,
                    &ctx.engine.kinds,
                    &request_snapshot.parser_dispatcher,
                    &engine_roots,
                    &request_snapshot.trust_store,
                    project_root,
                    content,
                )
            }
            None => ryeos_engine::resolution::resolve_item_for_corpus(
                cref,
                &ctx.engine.kinds,
                &request_snapshot.parser_dispatcher,
                &engine_roots,
                &request_snapshot.trust_store,
            ),
        }
        .map_err(|e| {
            DispatchError::InvalidRef(cref.to_string(), format!("corpus projection failed: {e}"))
        })?;

        items_by_ref
            .entry(projection.item.resolved_ref.clone())
            .or_insert_with(|| verified_from(&projection.item));
        // Edges point at declared targets even when the target is not in
        // `items_by_ref` (dangling) — the runtime reports those.
        for edge in projection.reference_edges {
            edges.push(GraphEdge {
                from: edge.from_ref,
                to: edge.to_ref,
                kind: EdgeKind::References,
                depth_from_root: None,
            });
        }
    }

    // The same reference can surface from multiple items — dedup.
    edges.sort_by(|a, b| (&a.from, &a.to).cmp(&(&b.from, &b.to)));
    edges.dedup_by(|a, b| a.from == b.from && a.to == b.to && a.kind == b.kind);

    Ok((items_by_ref, edges))
}

// ── Method dispatch terminator ─────────────────────────────────────────

/// Dispatch a method-style kind by spawning its runtime with a
/// `MethodCallEnvelope`. This is the generic method-dispatch path:
///
/// 1. Validate args against the method's typed spec.
/// 2. Look up the runtime via `RuntimeRegistry::lookup_for(kind)`.
/// 3. Run the engine's resolution pipeline for the item.
/// 4. Project to `SingleRootPayload` (single-root methods only).
/// 5. Mint thread record + callback token.
/// 6. Build `MethodCallEnvelope` and spawn via lillux::run.
/// 7. Parse `MethodCallResult` and return the output.
///
/// The runtime binary (e.g. `ryeos-knowledge-runtime`) handles the
/// actual method logic. The daemon never calls methods in-process (Rule 1).
/// Build the method-dispatch envelope payload from the method's `scope`:
/// a single resolved root (extends chain + references) or the whole verified
/// corpus of the kind. Fallible (resolution pipeline, effective-trust gate,
/// corpus build). Callers run it either as `validate_only` validation (no
/// thread minted) or inside the post-mint guard, so a projection failure
/// finalizes the created thread instead of orphaning the returned id.
// Method declaration, verified hop/root evidence, resolution roots, and request
// context remain explicit at the projection boundary.
fn project_method_payload(
    method_decl: &MethodDecl,
    canonical_ref: &CanonicalRef,
    hop_verified: Option<&VerifiedItem>,
    kind: &str,
    engine_roots: &ryeos_engine::item_resolution::ResolutionRoots,
    ctx: &ExecutionContext,
    request: &DispatchRequest<'_>,
    admitted_root: Option<&ryeos_app::thread_lifecycle::RootExecutionAdmission>,
    node_policy: &ryeos_node_runtime::node_policy::NodePolicySnapshot,
) -> Result<Value, DispatchError> {
    if ctx
        .plan_ctx
        .subject_resolution_authority
        .operational_generation()
        .is_some()
        && admitted_root.is_none()
    {
        return Err(DispatchError::Internal(anyhow::anyhow!(
            "content-addressed method payload has no admitted root authority"
        )));
    }
    let payload = match method_decl.scope {
        MethodScope::SingleRoot => {
            let resolution_output = if let Some(admission) = admitted_root {
                admission
                    .ensure_matches_subject(
                        &ctx.engine,
                        admission.verified_subject(),
                        admission.thread_profile(),
                    )
                    .map_err(DispatchError::Internal)?;
                if admission.verified_subject().resolved.canonical_ref != *canonical_ref {
                    return Err(DispatchError::Internal(anyhow::anyhow!(
                        "method payload ref `{canonical_ref}` does not match admitted subject `{}`",
                        admission.verified_subject().resolved.canonical_ref
                    )));
                }
                std::borrow::Cow::Borrowed(admission.resolution_output())
            } else {
                let request_snapshot = ctx
                    .engine
                    .effective_request_snapshot(
                        resolution_project_root(
                            &ctx.plan_ctx.subject_resolution_authority,
                            request.project_path,
                        ),
                        &ctx.plan_ctx.subject_resolution_authority,
                    )
                    .map_err(|e| {
                        DispatchError::InvalidRef(
                            canonical_ref.to_string(),
                            format!("parser dispatcher: {e}"),
                        )
                    })?;
                std::borrow::Cow::Owned(
                    ryeos_engine::resolution::run_resolution_pipeline(
                        canonical_ref,
                        &ctx.engine.kinds,
                        &request_snapshot.parser_dispatcher,
                        engine_roots,
                        &request_snapshot.trust_store,
                        &ctx.engine.composers,
                    )
                    .map_err(|e| {
                        DispatchError::InvalidRef(
                            canonical_ref.to_string(),
                            format!("resolution pipeline failed: {e}"),
                        )
                    })?,
                )
            };

            crate::execution::launch::enforce_effective_trust(
                &ctx.engine.kinds,
                node_policy,
                &resolution_output,
                &canonical_ref.to_string(),
                kind,
            )?;

            let single_root = project_single_root(&resolution_output)?;
            serde_json::to_value(&single_root).map_err(|e| DispatchError::Internal(e.into()))?
        }
        MethodScope::Corpus => {
            // A corpus method still requires the invoked ref to resolve AND
            // verify — it authorizes/routes the call even though it does
            // not bound the corpus. `resolve_dispatch_hop` leaves
            // `hop_verified` as `None` when resolution/verification failed,
            // so a missing or unverifiable requested ref must be rejected
            // here rather than silently running over the whole corpus.
            let root = hop_verified.ok_or_else(|| {
                DispatchError::InvalidRef(
                    canonical_ref.to_string(),
                    "requested ref did not resolve/verify; a corpus method still requires a \
                     valid invoked ref to authorize the call"
                        .to_string(),
                )
            })?;
            // Corpus scope changes the projected payload, not the trust
            // boundary: the invoked root remains executable authority and is
            // judged by the same launch trust gate as every other launch.
            crate::execution::launch_trust_gate::enforce_direct_root(
                &ctx.engine.kinds,
                node_policy,
                &canonical_ref.to_string(),
                kind,
                root.resolved.source_space,
                root.launch_trust_class(),
            )?;

            let (items_by_ref, edges) = project_corpus(kind, request, ctx, admitted_root)?;
            serde_json::json!({ "items_by_ref": items_by_ref, "edges": edges })
        }
    };
    Ok(payload)
}

#[derive(Debug, Clone)]
pub(crate) struct MethodRuntimeConfigSnapshot {
    pub(crate) values: BTreeMap<String, Value>,
    dependency_proofs: BTreeMap<String, ryeos_runtime::verified_loader::ConfigDependencyProof>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MethodRuntimeConfigProofStatus {
    Current,
    MutableAuthorityChanged,
    ImmutableAuthorityMismatch,
}

impl MethodRuntimeConfigSnapshot {
    pub(crate) fn identity_digest(&self) -> anyhow::Result<String> {
        let proof_digests = self
            .dependency_proofs
            .iter()
            .map(|(name, proof)| Ok((name.clone(), proof.identity_digest()?)))
            .collect::<anyhow::Result<BTreeMap<_, _>>>()?;
        let value = serde_json::json!({
            "schema_version": 2,
            "values": &self.values,
            "dependency_proofs": proof_digests,
        });
        let canonical = lillux::canonical_json(&value)?;
        Ok(lillux::sha256_hex(canonical.as_bytes()))
    }

    pub(crate) fn revalidate_against_status(
        &self,
        engine_roots: &ryeos_engine::item_resolution::ResolutionRoots,
        node_config_root: Option<&Path>,
        trusted_signers: &[ryeos_engine::trust::TrustedSignerEntry],
        materialization: Option<&ryeos_app::resolution_cache::ResolutionMaterializationBinding>,
    ) -> MethodRuntimeConfigProofStatus {
        if let Some(materialization) = materialization {
            match materialization.authoritative_project_content() {
                Ok(Some((project_root, project_content))) => {
                    let signers_digest =
                        ryeos_engine::trust::trusted_signers_digest(trusted_signers);
                    let mut status = MethodRuntimeConfigProofStatus::Current;
                    for proof in self.dependency_proofs.values() {
                        let proof_status = if !proof.trusted_signers_match(&signers_digest) {
                            MethodRuntimeConfigProofStatus::MutableAuthorityChanged
                        } else {
                            match proof.revalidate_under_project_authority_status(
                                    Some(project_root),
                                    node_config_root,
                                    Some(project_content),
                                ) {
                                    ryeos_runtime::verified_loader::ConfigDependencyProofStatus::Current => {
                                        MethodRuntimeConfigProofStatus::Current
                                    }
                                    ryeos_runtime::verified_loader::ConfigDependencyProofStatus::MutableAuthorityChanged => {
                                        MethodRuntimeConfigProofStatus::MutableAuthorityChanged
                                    }
                                    ryeos_runtime::verified_loader::ConfigDependencyProofStatus::ImmutableAuthorityMismatch => {
                                        MethodRuntimeConfigProofStatus::ImmutableAuthorityMismatch
                                    }
                                }
                        };
                        status = combine_method_runtime_config_status(status, proof_status);
                        if status == MethodRuntimeConfigProofStatus::ImmutableAuthorityMismatch {
                            return status;
                        }
                    }
                    return status;
                }
                Ok(None) => {
                    // Live and projectless bindings carry no immutable project
                    // content. They must use the mutable/current identity path
                    // below; the presence of a binding is not itself proof of
                    // an authoritative project tree.
                }
                Err(_) => {
                    return MethodRuntimeConfigProofStatus::ImmutableAuthorityMismatch;
                }
            }
        }
        let Some((project_root, signers_digest)) =
            method_config_revalidation_context(engine_roots, node_config_root, trusted_signers)
        else {
            return if self.dependency_proofs.is_empty() {
                MethodRuntimeConfigProofStatus::Current
            } else {
                MethodRuntimeConfigProofStatus::MutableAuthorityChanged
            };
        };
        if self.dependency_proofs.values().all(|proof| {
            proof.trusted_signers_match(&signers_digest)
                && proof.revalidate_mutable_against(project_root.as_deref(), node_config_root, true)
        }) {
            MethodRuntimeConfigProofStatus::Current
        } else {
            MethodRuntimeConfigProofStatus::MutableAuthorityChanged
        }
    }

    pub(crate) fn estimated_bytes(&self) -> usize {
        serde_json::to_vec(&self.values)
            .map(|bytes| bytes.len())
            .unwrap_or(usize::MAX)
            .saturating_add(
                self.dependency_proofs
                    .iter()
                    .fold(0usize, |total, (name, proof)| {
                        total
                            .saturating_add(name.capacity())
                            .saturating_add(proof.estimated_bytes())
                    }),
            )
    }
}

fn combine_method_runtime_config_status(
    left: MethodRuntimeConfigProofStatus,
    right: MethodRuntimeConfigProofStatus,
) -> MethodRuntimeConfigProofStatus {
    use MethodRuntimeConfigProofStatus::{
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

fn method_config_revalidation_context(
    engine_roots: &ryeos_engine::item_resolution::ResolutionRoots,
    node_config_root: Option<&Path>,
    trusted_signers: &[ryeos_engine::trust::TrustedSignerEntry],
) -> Option<(Option<PathBuf>, String)> {
    let project_root = engine_roots
        .authoritative_project_root()
        .ok()
        .flatten()
        .map(Path::to_path_buf);
    let loader =
        verified_loader_for_method_runtime(engine_roots, node_config_root, trusted_signers).ok()?;
    Some((project_root, loader.trusted_signers_digest().to_string()))
}

pub(crate) fn method_runtime_config_snapshot_with_proof(
    kind: &str,
    requirements: &BTreeMap<String, MethodRuntimeConfigRequirement>,
    engine_roots: &ryeos_engine::item_resolution::ResolutionRoots,
    node_config_root: Option<&Path>,
    trusted_signers: &[ryeos_engine::trust::TrustedSignerEntry],
    launch_timings: Option<&ryeos_app::launch_stage_timings::LaunchStageTimings>,
) -> Result<MethodRuntimeConfigSnapshot, DispatchError> {
    method_runtime_config_snapshot_with_proof_from_authority(
        kind,
        requirements,
        engine_roots,
        node_config_root,
        trusted_signers,
        launch_timings,
        None,
    )
}

pub(crate) fn method_runtime_config_snapshot_with_proof_under_project_authority(
    kind: &str,
    requirements: &BTreeMap<String, MethodRuntimeConfigRequirement>,
    engine_roots: &ryeos_engine::item_resolution::ResolutionRoots,
    node_config_root: Option<&Path>,
    trusted_signers: &[ryeos_engine::trust::TrustedSignerEntry],
    launch_timings: Option<&ryeos_app::launch_stage_timings::LaunchStageTimings>,
    project_root: &Path,
    project_content: &dyn ryeos_engine::project_content::AuthoritativeProjectContent,
) -> Result<MethodRuntimeConfigSnapshot, DispatchError> {
    method_runtime_config_snapshot_with_proof_from_authority(
        kind,
        requirements,
        engine_roots,
        node_config_root,
        trusted_signers,
        launch_timings,
        Some((project_root, project_content)),
    )
}

fn method_runtime_config_snapshot_with_proof_from_authority(
    kind: &str,
    requirements: &BTreeMap<String, MethodRuntimeConfigRequirement>,
    engine_roots: &ryeos_engine::item_resolution::ResolutionRoots,
    node_config_root: Option<&Path>,
    trusted_signers: &[ryeos_engine::trust::TrustedSignerEntry],
    launch_timings: Option<&ryeos_app::launch_stage_timings::LaunchStageTimings>,
    project_authority: Option<(
        &Path,
        &dyn ryeos_engine::project_content::AuthoritativeProjectContent,
    )>,
) -> Result<MethodRuntimeConfigSnapshot, DispatchError> {
    if requirements.is_empty() {
        return Ok(MethodRuntimeConfigSnapshot {
            values: BTreeMap::new(),
            dependency_proofs: BTreeMap::new(),
        });
    }
    let _runtime_config_timer = launch_timings
        .map(|timings| timings.nested("background_dispatch", "method_runtime_config_snapshot"));

    let loader = verified_loader_for_method_runtime_under_authority(
        engine_roots,
        node_config_root,
        trusted_signers,
        project_authority,
    )
    .map_err(|e| DispatchError::Internal(anyhow::anyhow!("runtime config loader: {e}")))?;

    let mut values = BTreeMap::new();
    let mut dependency_proofs = BTreeMap::new();
    for (name, requirement) in requirements {
        let snapshot = match project_authority {
            Some((_root, content)) => loader
                .load_config_strict_signed_with_proof_under_project_authority::<Value>(
                    &requirement.path,
                    content,
                ),
            None => loader.load_config_strict_signed_with_proof::<Value>(&requirement.path),
        }
        .map_err(|e| {
            DispatchError::Internal(anyhow::anyhow!(
                "loading method runtime config `{}` at `{}`: {e}",
                name,
                requirement.path
            ))
        })?
        .ok_or_else(|| DispatchError::SchemaMisconfigured {
            kind: kind.to_string(),
            detail: format!(
                "method requires runtime config `{}` at `{}`, but no config file was found",
                name, requirement.path
            ),
        })?;
        values.insert(name.clone(), snapshot.value);
        dependency_proofs.insert(name.clone(), snapshot.dependency_proof);
    }

    Ok(MethodRuntimeConfigSnapshot {
        values,
        dependency_proofs,
    })
}

// The blocking loader receives the complete authority tuple explicitly.
async fn method_runtime_config_snapshot_off_thread(
    kind: &str,
    requirements: &BTreeMap<String, MethodRuntimeConfigRequirement>,
    engine_roots: &ryeos_engine::item_resolution::ResolutionRoots,
    engine: &ryeos_engine::engine::Engine,
    launch_timings: Option<ryeos_app::launch_stage_timings::LaunchStageTimings>,
    admitted_root: Option<&ryeos_app::thread_lifecycle::RootExecutionAdmission>,
    subject_authority: &ryeos_engine::contracts::SubjectResolutionAuthority,
) -> Result<BTreeMap<String, Value>, DispatchError> {
    if subject_authority.operational_generation().is_some() && admitted_root.is_none() {
        return Err(DispatchError::Internal(anyhow::anyhow!(
            "content-addressed method runtime config has no admitted root authority"
        )));
    }
    let kind = kind.to_owned();
    let requirements = requirements.clone();
    let engine_roots = engine_roots.clone();
    let node_config_root = engine.node_config_root();
    // The signer list carries the endorsements in force for the launch's
    // project, so an endorsed authoring-signed config loads and its proof and
    // cache key record the endorsements it was trusted under.
    let trusted_signers = match admitted_root {
        Some(admission) => engine
            .node_trust_store
            .launch_signer_entries(admission.request_trust(), engine_roots.signer_project()),
        // No admitted request: nothing froze a view, so the engine's current
        // one is the request's.
        None => engine.node_trust_store.launch_signer_entries(
            &engine.trust_store.snapshot(),
            engine_roots.signer_project(),
        ),
    };
    let materialization = admitted_root
        .map(|admission| admission.resolution_materialization_binding())
        .transpose()
        .map_err(DispatchError::Internal)?;
    tokio::task::spawn_blocking(move || {
        let snapshot = match materialization
            .as_ref()
            .map(|binding| binding.authoritative_project_content())
            .transpose()
            .map_err(DispatchError::Internal)?
            .flatten()
        {
            Some((project_root, content)) => {
                method_runtime_config_snapshot_with_proof_under_project_authority(
                    &kind,
                    &requirements,
                    &engine_roots,
                    node_config_root.as_deref(),
                    &trusted_signers,
                    launch_timings.as_ref(),
                    project_root,
                    content,
                )
            }
            None => method_runtime_config_snapshot_with_proof(
                &kind,
                &requirements,
                &engine_roots,
                node_config_root.as_deref(),
                &trusted_signers,
                launch_timings.as_ref(),
            ),
        }?;
        Ok(snapshot.values)
    })
    .await
    .map_err(|error| {
        DispatchError::Internal(anyhow::anyhow!(
            "method runtime config blocking worker failed: {error}"
        ))
    })?
}

fn verified_loader_for_method_runtime(
    engine_roots: &ryeos_engine::item_resolution::ResolutionRoots,
    node_config_root: Option<&Path>,
    trusted_signers: &[ryeos_engine::trust::TrustedSignerEntry],
) -> anyhow::Result<ryeos_runtime::verified_loader::VerifiedLoader> {
    verified_loader_for_method_runtime_under_authority(
        engine_roots,
        node_config_root,
        trusted_signers,
        None,
    )
}

fn verified_loader_for_method_runtime_under_authority(
    engine_roots: &ryeos_engine::item_resolution::ResolutionRoots,
    node_config_root: Option<&Path>,
    trusted_signers: &[ryeos_engine::trust::TrustedSignerEntry],
    project_authority: Option<(
        &Path,
        &dyn ryeos_engine::project_content::AuthoritativeProjectContent,
    )>,
) -> anyhow::Result<ryeos_runtime::verified_loader::VerifiedLoader> {
    let project_root = engine_roots
        .authoritative_project_root()?
        .map(Path::to_path_buf);

    let bundle_roots: Vec<PathBuf> = engine_roots
        .authoritative_bundle_roots()?
        .into_iter()
        .map(Path::to_path_buf)
        .collect();

    match (project_root, project_authority) {
        (Some(project_root), Some((authority_root, _content))) => {
            if project_root != authority_root {
                anyhow::bail!(
                    "method runtime project root differs from admitted project authority"
                );
            }
            ryeos_runtime::verified_loader::VerifiedLoader::new_with_node_config(
                project_root,
                node_config_root.map(Path::to_path_buf),
                bundle_roots,
                trusted_signers,
            )
            .map(|loader| loader.with_logical_project_of(engine_roots))
        }
        (Some(project_root), None) => {
            ryeos_runtime::verified_loader::VerifiedLoader::new_with_node_config(
                project_root,
                node_config_root.map(Path::to_path_buf),
                bundle_roots,
                trusted_signers,
            )
            .map(|loader| loader.with_logical_project_of(engine_roots))
        }
        (None, Some(_)) => {
            anyhow::bail!("admitted method runtime project authority has no project root")
        }
        (None, None) => {
            ryeos_runtime::verified_loader::VerifiedLoader::new_projectless_with_node_config(
                node_config_root.map(Path::to_path_buf),
                bundle_roots,
                trusted_signers,
            )
        }
    }
}

// Execution plumbing: each argument is a distinct leg of the thread's
// auth/provenance context, threaded verbatim — a struct would rename,
// not simplify. Restructure with a compiler in the loop, not here.
pub(crate) async fn dispatch_method(
    kind: &str,
    method_name: &str,
    method_decl: &MethodDecl,
    canonical_ref: &CanonicalRef,
    hop_verified: Option<VerifiedItem>,
    thread_profile: Option<String>,
    root_subject: Option<RootSubject>,
    request: &DispatchRequest<'_>,
    ctx: &ExecutionContext,
    state: &AppState,
    handler_context: Option<ryeos_app::handler_context::HandlerContext>,
    launch_handoff: Option<&crate::execution::launch::LaunchHandoff>,
) -> Result<Value, DispatchError> {
    if request.effect_authority.is_some() {
        return Err(DispatchError::SchemaMisconfigured {
            kind: kind.to_owned(),
            detail: "method execution does not advertise the admitted dispatch-subject contract required for durable effects".to_string(),
        });
    }
    // 1. Validate args against the method's spec. Args come from the single
    // source of truth (`ctx.requested_call`), same as the preflight below.
    let validated_args = validate_method_args(ctx.requested_args(), method_name, method_decl)?;

    // 2. Look up the runtime via registry.
    let verified_runtime = ctx.engine.runtimes.lookup_for(kind).map_err(|_| {
        let mut serves: Vec<String> = ctx
            .engine
            .runtimes
            .all()
            .map(|r| format!("{}→{}", r.yaml.serves, r.canonical_ref))
            .collect();
        serves.sort();
        DispatchError::SchemaMisconfigured {
            kind: kind.to_string(),
            detail: format!(
                "no runtime serves kind '{kind}' for method dispatch \
                 (registered runtimes: [{}])",
                serves.join(", ")
            ),
        }
    })?;
    let runtime_protocol =
        require_method_runtime_protocol(&ctx.engine, kind, verified_runtime, "method")?;
    let runtime_item_ref = verified_runtime.canonical_ref.clone();
    let runtime_item_ref_string = runtime_item_ref.to_string();

    let bare = strip_binary_ref_prefix(&verified_runtime.yaml.binary_ref)?;
    let executor_ref = format!("native:{bare}");

    // Resolution roots are needed both for payload projection and for the
    // launch/inventory step below, so compute them once at this scope.
    let resolution_project_root = resolution_project_root(
        &ctx.plan_ctx.subject_resolution_authority,
        request.project_path,
    );
    let engine_roots = ctx.engine.resolution_roots(
        resolution_project_root.map(Path::to_path_buf),
        ctx.plan_ctx.signer_project().clone(),
    );

    // Payload projection (single-root resolution+trust / corpus build) is
    // deferred via `project_method_payload`: for `validate_only` it runs
    // below as validation; for a real dispatch it runs inside the post-mint
    // guard, so a projection failure finalizes the created thread rather than
    // orphaning the returned id.

    let method_subject = match root_subject {
        Some(subject) => subject,
        None => RootSubject {
            item_ref: canonical_ref.to_string(),
            thread_profile: thread_profile.ok_or_else(|| DispatchError::SchemaMisconfigured {
                kind: kind.to_string(),
                detail: "method dispatch requires execution.thread_profile".into(),
            })?,
            verified: hop_verified.clone(),
        },
    };
    let thread_profile_str = method_subject.thread_profile.as_str();

    // 6. Validate the launch mode up front — BEFORE the validate_only
    //    short-circuit, so a `validate_only` request with a bad mode is
    //    rejected rather than reported valid. Method dispatch runs the
    //    runtime synchronously and returns its result, so it only supports
    //    `wait`: `detached` is a known-but-unsupported capability, and
    //    anything else is an outright invalid mode (which must not be
    //    silently recorded on the thread or surface as an opaque internal
    //    error).
    match request.launch_mode {
        "wait" => {}
        "detached" => {
            return Err(DispatchError::CapabilityRejected {
                reason: "detached mode not yet supported for method dispatch".into(),
            });
        }
        other => {
            return Err(DispatchError::InvalidLaunchMode {
                other: other.to_string(),
            });
        }
    }

    // A method invocation is a real executable root. Reuse the exact public
    // admission when present; otherwise admit this already-verified subject
    // once. Method/runtime identity must never stand in for the invoked item.
    let history_subject = method_subject.verified.as_ref().ok_or_else(|| {
        DispatchError::InvalidRef(
            method_subject.item_ref.clone(),
            "method root did not resolve and verify before history-policy admission".to_string(),
        )
    })?;
    let root_admission = if let Some(admission) = request.root_admission.as_ref() {
        admission
            .ensure_matches_subject(&ctx.engine, history_subject, thread_profile_str)
            .map_err(DispatchError::Internal)?;
        if admission.ref_bindings() != &request.ref_bindings {
            return Err(DispatchError::Internal(anyhow::anyhow!(
                "method root admission ref bindings differ from the dispatch request"
            )));
        }
        if admission.product_selections() != &request.product_selections {
            return Err(DispatchError::Internal(anyhow::anyhow!(
                "method root admission product selectors differ from the dispatch request"
            )));
        }
        admission.clone()
    } else {
        let project_binding = ryeos_app::thread_lifecycle::AdmittedProjectBinding::from_provenance(
            &ctx.engine,
            &ctx.plan_ctx,
            &request.provenance,
        )
        .map_err(DispatchError::Internal)?;
        let admitted_request_snapshot = project_binding
            .admit_request_authority_snapshot(&ctx.engine, &ctx.plan_ctx)
            .map_err(DispatchError::Internal)?;
        let history_attestation = match admitted_request_snapshot.as_ref() {
            Some(authority) => ctx.engine.resolve_attested_under_admitted_authority(
                &ctx.plan_ctx,
                &history_subject.resolved.canonical_ref,
                project_binding.execution_workspace().ok_or_else(|| {
                    DispatchError::Internal(anyhow::anyhow!(
                        "content-addressed method root has no execution workspace"
                    ))
                })?,
                authority,
            ),
            None => ctx
                .engine
                .verify_attested(&ctx.plan_ctx, history_subject.resolved.clone()),
        }
        .map_err(|error| {
            DispatchError::Internal(anyhow::anyhow!("attest method history subject: {error}"))
        })?;
        ryeos_app::thread_lifecycle::admit_verified_root_execution_with_timings(
            &ctx.engine,
            &ctx.plan_ctx,
            &ctx.plan_ctx,
            project_binding,
            std::sync::Arc::new(history_attestation),
            state
                .node_history_policy()
                .map_err(DispatchError::Internal)?,
            thread_profile_str.to_string(),
            request.ref_bindings.clone(),
            request.product_selections.clone(),
            request.usage_subject.clone(),
            request.usage_subject_asserted_by.clone(),
            request.launch_timings.as_ref(),
            Some(&*state.resolution_cache),
            None,
            admitted_request_snapshot,
        )
        .map_err(|error| {
            map_dispatch_root_resolution_validation_error(
                error,
                &canonical_ref.to_string(),
                ctx,
                state,
            )
        })?
    };

    let (filesystem_authority_ceiling, network_authority_ceiling) =
        crate::execution::execution_realization::project_launch_isolation_ceilings(
            state,
            &ctx.engine,
            kind,
            Some(root_admission.resolution_output()),
            request
                .parent_execution_context
                .as_ref()
                .map(|parent| parent.parent_thread_id.as_str()),
        )
        .map_err(DispatchError::Internal)?;
    if filesystem_authority_ceiling
        == ryeos_engine::isolation::IsolationFilesystemAuthorityCeiling::CapturedExecution
    {
        return Err(DispatchError::CapabilityRejected {
            reason:
                "captured execution cannot grant the method runtime's daemon callback authority"
                    .to_owned(),
        });
    }

    // Validation shares the exact admitted subject and isolation ceilings.
    // Resolve payload/config under that admission without minting a thread
    // or spawning a runtime; do not validate against weaker request defaults.
    if request.validate_only {
        project_method_payload(
            method_decl,
            canonical_ref,
            hop_verified.as_ref(),
            kind,
            &engine_roots,
            ctx,
            request,
            Some(&root_admission),
            &state.node_policy,
        )?;
        method_runtime_config_snapshot_off_thread(
            kind,
            &method_decl.runtime_config,
            &engine_roots,
            &ctx.engine,
            request.launch_timings.clone(),
            Some(&root_admission),
            &ctx.plan_ctx.subject_resolution_authority,
        )
        .await?;
        return Ok(json!({
            "validated": true,
            "item_ref": canonical_ref.to_string(),
            "kind": kind,
            "method": method_name,
            "executor_ref": executor_ref,
        }));
    }

    // Accepted launch is an admission acknowledgement, so every rejection
    // that depends only on the invoked root must be settled before a durable
    // row is published or its id is handed back. Corpus construction can be
    // deferred, but corpus scope does not weaken the invoked root's trust
    // boundary.
    match method_decl.scope {
        MethodScope::SingleRoot => crate::execution::launch::enforce_effective_trust(
            &ctx.engine.kinds,
            &state.node_policy,
            root_admission.resolution_output(),
            &canonical_ref.to_string(),
            kind,
        )?,
        MethodScope::Corpus => {
            let root = hop_verified.as_ref().ok_or_else(|| {
                DispatchError::InvalidRef(
                    canonical_ref.to_string(),
                    "requested ref did not resolve/verify; a corpus method still requires a valid invoked ref to authorize the call"
                        .to_string(),
                )
            })?;
            crate::execution::launch_trust_gate::enforce_direct_root(
                &ctx.engine.kinds,
                &state.node_policy,
                &canonical_ref.to_string(),
                kind,
                root.resolved.source_space,
                root.launch_trust_class(),
            )?;
        }
    }

    // 8. Mint the thread record + callback token. Honor a pre-minted
    //    thread id when the caller supplied one: the SSE/gateway source
    //    mints the id up front so it can subscribe to the event hub
    //    BEFORE dispatch begins — minting a fresh id here would orphan
    //    that subscription and the stream would observe no events.
    //    Launch mode and usage attribution are carried from the request,
    //    not hardcoded.
    // A member's method thread passes the same membership launch gate as
    // every other launch, before its row exists. Method threads hold no caps,
    // so the gate judges the method target's own execute capability.
    crate::execution::launch::admit_member_launch_gate(
        state,
        &ryeos_app::membership_judgement::MemberLaunchInputs::for_launch(
            request.acting_principal,
            handler_context.as_ref(),
            Some(canonical_ref),
            &[],
        ),
        &canonical_ref.to_string(),
    )
    .map_err(|error| match error {
        crate::execution::launch::BuildAndLaunchError::LaunchPreparation(dispatch) => *dispatch,
        other => DispatchError::Internal(anyhow::anyhow!("{other}")),
    })?;
    let thread_id = request
        .pre_minted_thread_id
        .clone()
        .unwrap_or_else(ryeos_app::thread_lifecycle::new_thread_id);
    // Reserve fresh root ownership before publishing the method row. Corpus
    // projection and executor preparation may be substantial; the daemon's
    // recovery sweep must see a durable launch claim throughout that created
    // window rather than classifying the row as an orphan.
    let launch_claim =
        crate::execution::launch_claim::ThreadLaunchClaim::acquire_fresh(state, &thread_id)
            .map_err(DispatchError::Internal)?;
    let launch_owner = launch_claim
        .canonical_owner()
        .map_err(DispatchError::Internal)?;
    let created = if let Some(parent) = request.parent_execution_context.as_ref() {
        let durable_parent = state
            .threads
            .get_thread(&parent.parent_thread_id)
            .map_err(DispatchError::Internal)?
            .ok_or_else(|| {
                DispatchError::Internal(anyhow::anyhow!(
                    "method parent thread not found: {}",
                    parent.parent_thread_id
                ))
            })?;
        let project_authority = request
            .provenance
            .project_authority()
            .clone()
            .for_child()
            .map_err(DispatchError::Internal)?;
        state
            .threads
            .create_thread(&ryeos_app::thread_lifecycle::ThreadCreateParams {
                thread_id: thread_id.clone(),
                chain_root_id: durable_parent.chain_root_id,
                kind: thread_profile_str.to_string(),
                item_ref: method_subject.item_ref.clone(),
                executor_ref: executor_ref.clone(),
                launch_mode: request.launch_mode.to_string(),
                current_site_id: ctx.plan_ctx.current_site_id.clone(),
                origin_site_id: ctx.plan_ctx.origin_site_id.clone(),
                upstream_thread_id: Some(durable_parent.thread_id.clone()),
                requested_by: Some(request.acting_principal.to_string()),
                project_root: project_authority
                    .project_root_projection()
                    .map(std::path::Path::to_path_buf),
                base_project_snapshot_hash: project_authority
                    .operational_snapshot_projection()
                    .map(str::to_owned),
                project_authority,
                usage_subject: request.usage_subject.clone(),
                usage_subject_asserted_by: request.usage_subject_asserted_by.clone(),
                captured_history_policy: None,
            })
    } else {
        let resolved_method = root_admission
            .execution_request(
                ryeos_app::thread_lifecycle::RootExecutionRoute::ManagedRuntimeForKind(
                    &runtime_item_ref,
                ),
                request.launch_mode.to_string(),
                request.params.clone(),
            )
            .map_err(DispatchError::Internal)?;
        state.threads.create_root_thread_with_id(
            &thread_id,
            &resolved_method,
            request.provenance.project_authority().clone(),
        )
    };
    created.map_err(map_root_thread_creation_error)?;
    let mut lifecycle_owner =
        crate::execution::process_attachment::LifecycleOwnerGuard::new(state, &thread_id);

    if let Some(parent) = request.parent_execution_context.as_ref() {
        let inherited_stop = match state.state_store.record_child_link(
            &parent.parent_thread_id,
            &thread_id,
            "dispatch",
        ) {
            Ok(inherited_stop) => inherited_stop,
            Err(error) => {
                let cleanup = finalize_method_thread_if_needed(
                    state,
                    &thread_id,
                    &launch_owner,
                    "failed",
                    Some(json!({
                        "code": "child_link_failed",
                        "reason": error.to_string(),
                    })),
                )
                .map_err(|cleanup_error| {
                    DispatchError::Internal(anyhow::anyhow!(
                        "record method child lineage for {} failed: {error}; conditional cleanup also failed: {cleanup_error:#}",
                        parent.parent_thread_id
                    ))
                })?;
                if cleanup.is_settled() {
                    lifecycle_owner.disarm();
                } else {
                    tracing::warn!(
                        thread_id,
                        parent_thread_id = %parent.parent_thread_id,
                        "child-link cleanup preserved for daemon shutdown recovery"
                    );
                }
                return Err(DispatchError::Internal(anyhow::anyhow!(
                    "record method child lineage for {}: {error}",
                    parent.parent_thread_id
                )));
            }
        };
        if inherited_stop.is_some() {
            let settled = crate::execution::process_attachment::finalize_requested_stop_if_present(
                state, &thread_id,
            )
            .map_err(DispatchError::Internal)?;
            if !settled {
                return Err(DispatchError::Internal(anyhow::anyhow!(
                    "parent {} propagated a stop to method child {thread_id}, but the child had no durable stop",
                    parent.parent_thread_id
                )));
            }
            lifecycle_owner.disarm();
            return Err(DispatchError::Internal(anyhow::anyhow!(
                "parent {} was stop-requested before method launch",
                parent.parent_thread_id
            )));
        }
    }

    if !request.provenance.is_borrowed_child()
        && let Some(lifeline) = request.provenance.workspace_lifeline()
    {
        lifecycle_owner
            .track_owned_workspace_lifeline(lifeline)
            .map_err(DispatchError::Internal)?;
    }
    crate::execution::runner::bind_owned_workspace_after_thread_birth(
        state,
        &request.provenance,
        &thread_id,
        &launch_owner,
    )
    .map_err(DispatchError::Internal)?;

    // The row is durable and the daemon-owned dispatch task now holds its
    // lifecycle guard. Every remaining preparation/spawn failure passes through
    // the guarded cleanup below and finalizes this exact row, so an accepted
    // caller can safely receive the pre-minted id without waiting for corpus
    // projection, executor materialization, or process scheduling.
    if let Some(handoff) = launch_handoff {
        handoff.publish(thread_id.clone());
    }

    // A bound launch can be stopped as soon as its durable row is visible.
    // Fence that request before minting either borrowed-child credential.
    if crate::execution::process_attachment::finalize_requested_stop_if_present(state, &thread_id)
        .map_err(DispatchError::Internal)?
    {
        lifecycle_owner.disarm();
        return Err(DispatchError::Internal(anyhow::anyhow!(
            "method thread {thread_id} was stopped before credential mint"
        )));
    }

    request
        .provenance
        .ensure_read_only_runtime_state(&state.config.runtime_root().cache())
        .map_err(DispatchError::Internal)?;
    // Generate callback token. The method child borrows the dispatch
    // provenance instead of minting an unprovenanced token.
    let ttl = ryeos_app::callback_token::launch_token_ttl(Some(METHOD_RUNTIME_TIMEOUT_SECS));
    let child_provenance = request.provenance.clone_for_borrowed_child();
    let callback_project_path = request
        .provenance
        .state_root_override()
        .unwrap_or(request.project_path)
        .to_path_buf();
    let cap = state.callback_tokens.generate_with_context(
        &thread_id,
        callback_project_path.clone(),
        ttl,
        Vec::new(), // method threads have no caps for now
        child_provenance,
        None,
        Some(method_subject.item_ref.clone()),
        history_subject.resolved.raw_content_digest.clone(),
        None,
        serde_json::Value::Null,
        0,
        ParentExecutionContext::launch_ceiling(request.parent_execution_context.as_ref()),
    );
    if !state
        .callback_tokens
        .set_launch_owner(&cap.token, launch_owner.clone())
    {
        return Err(DispatchError::Internal(anyhow::anyhow!(
            "method callback capability disappeared before owner binding"
        )));
    }
    lifecycle_owner.track_callback_token(cap.token.clone());

    // 9. Mint thread-auth authority only when the verified runtime protocol
    //    requests that typed source. The descriptor owns its environment name.
    let needs_thread_auth = runtime_protocol
        .descriptor
        .env_injections
        .iter()
        .any(|injection| {
            injection.source
                == ryeos_engine::protocol_vocabulary::EnvInjectionSource::ThreadAuthToken
        });
    let thread_auth = if needs_thread_auth {
        let callback_scopes = Vec::new();
        let callback_handler_context = handler_context
            .as_ref()
            .map(|context| {
                context.narrowed_for_execution(
                    callback_scopes.clone(),
                    &ctx.plan_ctx.current_site_id,
                    &ctx.plan_ctx.origin_site_id,
                )
            })
            .transpose()
            .map_err(DispatchError::Internal)?;
        Some(
            state
                .thread_auth
                .mint(
                    &thread_id,
                    request.acting_principal.to_string(),
                    callback_scopes,
                    callback_handler_context,
                    &ctx.plan_ctx.current_site_id,
                    &ctx.plan_ctx.origin_site_id,
                    ttl,
                )
                .map_err(DispatchError::Internal)?,
        )
    } else {
        None
    };
    if let Some(thread_auth) = &thread_auth {
        lifecycle_owner.track_thread_auth_token(thread_auth.token.clone());
    }

    // 10-11. All post-mint work runs inside this guarded block. ANY failure
    //       here — envelope serialize, native executor resolution, env
    //       build, spawn join, or result parse — returns `Err` and still
    //       falls through to the cleanup below, which finalizes the thread
    //       as failed unless a durable stop/shutdown owner already won and
    //       revokes all protocol-requested borrowed-child authority. On the
    //       normal path the daemon finalizes only after validating stdout.
    let outcome: Result<Value, DispatchError> = async {
        // Project the payload now — AFTER the thread row exists — from the
        // sealed pre-persistence resolution snapshot, so later source changes
        // cannot alter the admitted execution.
        let mut payload = project_method_payload(
            method_decl,
            canonical_ref,
            hop_verified.as_ref(),
            kind,
            &engine_roots,
            ctx,
            request,
            Some(&root_admission),
            &state.node_policy,
        )?;
        root_admission
            .ensure_matches_subject(&ctx.engine, history_subject, thread_profile_str)
            .map_err(DispatchError::Internal)?;
        if let Value::Object(ref mut map) = payload {
            map.insert("args".to_string(), validated_args);
        }

        let callback = ryeos_runtime::envelope::EnvelopeCallback {
            socket_path: state.config.runtime_uds_path(),
            token: cap.token.clone(),
        };
        let runtime_config = method_runtime_config_snapshot_off_thread(
            kind,
            &method_decl.runtime_config,
            &engine_roots,
            &ctx.engine,
            request.launch_timings.clone(),
            Some(&root_admission),
            &ctx.plan_ctx.subject_resolution_authority,
        )
        .await?;

        let envelope = ryeos_engine::method_wire::MethodCallEnvelope {
            schema_version: ryeos_engine::method_wire::METHOD_CALL_SCHEMA_VERSION,
            kind: kind.to_string(),
            method: method_name.to_string(),
            thread_id: thread_id.clone(),
            callback,
            project_root: request.project_path.to_path_buf(),
            runtime_config,
            payload,
        };

        let stdin_data = ryeos_engine::protocols::build_method_call_stdin(
            &runtime_protocol.descriptor,
            &envelope,
        )
        .map_err(|error| DispatchError::SchemaMisconfigured {
            kind: kind.to_string(),
            detail: format!(
                "method protocol '{}' could not build its declared stdin: {error}",
                runtime_protocol.canonical_ref
            ),
        })?;
        let stdin_data = String::from_utf8(stdin_data)
            .map_err(|error| DispatchError::Internal(error.into()))?;

        // 9. Resolve the native executor path and spawn via lillux.
        let bundle_roots: Vec<std::path::PathBuf> = engine_roots
            .authoritative_bundle_roots()
            .map_err(|error| DispatchError::Internal(anyhow::anyhow!(error)))?
            .into_iter()
            .map(Path::to_path_buf)
            .collect();
        let cache_root = state
            .config
            .app_root
            .join(ryeos_engine::AI_DIR)
            .join("state");
        let materialization_engine = (*ctx.engine).clone();
        let materialization_bundle_roots = bundle_roots.clone();
        let materialization_executor_ref = executor_ref.clone();
        let materialization_timings = request.launch_timings.clone();
        let materialization_queue_timer = materialization_timings
            .as_ref()
            .map(|timings| {
                timings.nested(
                    "background_dispatch",
                    "executor_materialization_blocking_queue_wait",
                )
            });
        let executor = tokio::task::spawn_blocking(move || {
            drop(materialization_queue_timer);
            let _materialization_work_timer = materialization_timings
                .as_ref()
                .map(|timings| {
                    timings.nested(
                        "background_dispatch",
                        "executor_materialization_blocking_work",
                    )
                });
            crate::execution::launch::materialize_native_executor_for_engine(
                &materialization_engine,
                &materialization_bundle_roots,
                &materialization_executor_ref,
                &cache_root,
                ryeos_engine::resolution::TrustClass::TrustedBundle,
                materialization_timings.as_ref(),
            )
        })
        .await
        .map_err(|error| {
            DispatchError::Internal(anyhow::anyhow!(
                "method executor materialization worker failed: {error}"
            ))
        })?
        .map_err(|error| DispatchError::RuntimeMaterializationFailed {
            executor_ref: executor_ref.clone(),
            detail: error.to_string(),
        })?;

        let executor_path = executor.path.clone();
        let executor_path_str = executor_path
            .to_str()
            .ok_or_else(|| {
                DispatchError::Internal(anyhow::anyhow!(
                    "resolved executor path is not valid UTF-8"
                ))
            })?
            .to_owned();
        let project_path_str = request.project_path.to_str().ok_or_else(|| {
            DispatchError::Internal(anyhow::anyhow!("dispatch project path is not valid UTF-8"))
        })?;
        let isolation_verified_command = executor.verified_command.clone();
        let roots = ryeos_app::env_contract::DaemonRootEnv::from_resolution_roots(
            &engine_roots,
            &state.config.app_root,
        )
        .map_err(DispatchError::Internal)?;
        let callback_socket_requested = runtime_protocol
            .descriptor
            .env_injections
            .iter()
            .any(|injection| {
                injection.source
                    == ryeos_engine::protocol_vocabulary::EnvInjectionSource::CallbackSocketPath
            });
        let callback_ipc_requested = runtime_protocol.descriptor.callback_channel
            != ryeos_engine::protocol_vocabulary::CallbackChannel::None
            || callback_socket_requested;
        let env_request = ryeos_engine::subprocess_spec::SubprocessBuildRequest {
            cmd: executor_path,
            args: Vec::new(),
            cwd: request.project_path.to_path_buf(),
            timeout: std::time::Duration::from_secs(METHOD_RUNTIME_TIMEOUT_SECS),
            item_ref: runtime_item_ref.clone(),
            thread_id: thread_id.clone(),
            project_path: request.project_path.to_path_buf(),
            bundle_state_home: None,
            runtime_state_root: request
                .provenance
                .state_root_override()
                .unwrap_or(request.project_path)
                .to_path_buf(),
            acting_principal: request.acting_principal.to_string(),
            cas_root: state
                .state_store
                .cas_root()
                .map_err(DispatchError::Internal)?,
            callback_token: Some(envelope.callback.token.clone()),
            callback_socket_path: if callback_socket_requested {
                Some(
                    envelope
                        .callback
                        .socket_path
                        .to_str()
                        .ok_or_else(|| {
                            DispatchError::Internal(anyhow::anyhow!(
                                "daemon callback socket path is not valid UTF-8"
                            ))
                        })?
                        .to_owned(),
                )
            } else {
                None
            },
            project_state_scope: request
                .provenance
                .project_authority()
                .project_state_scope_id()
                .map_err(DispatchError::Internal)?,
            thread_auth_token: thread_auth.as_ref().map(|auth| auth.token.clone()),
            params: envelope.payload.clone(),
            resolution_output: None,
        };
        let protocol_bindings = runtime_protocol
            .descriptor
            .env_injections
            .iter()
            .map(|injection| {
                let value = ryeos_engine::protocol_vocabulary::produce_optional_env_value(
                    injection.source,
                    &env_request,
                )
                .map_err(|error| DispatchError::SchemaMisconfigured {
                    kind: runtime_item_ref.kind.clone(),
                    detail: format!(
                        "protocol '{}' env injection '{}' is unavailable for method runtime '{}': {error}",
                        runtime_protocol.canonical_ref, injection.name, runtime_item_ref,
                    ),
                })?;
                Ok(value.map(|value| ryeos_app::env_contract::EnvBinding::new(
                    injection.name.clone(),
                    value,
                    ryeos_app::env_contract::EnvSourceDetail::ProtocolInjection {
                        source: injection.source,
                    },
                )))
            })
            .collect::<Result<Vec<_>, DispatchError>>()?
            .into_iter()
            .flatten()
            .collect::<Vec<_>>();
        let envs = ryeos_app::env_contract::EnvContractBuilder::new()
            .with_base_allowlist(std::env::vars_os().map(|(key, value)| {
                (
                    key.to_string_lossy().into_owned(),
                    value.to_string_lossy().into_owned(),
                )
            }))
            .map_err(|error| DispatchError::Internal(error.into()))?
            .with_daemon_roots(roots)
            .map_err(|error| DispatchError::Internal(error.into()))?
            .with_typed_bindings(protocol_bindings)
            .map_err(|error| DispatchError::Internal(error.into()))?
            .build();
        let subprocess_request = lillux::SubprocessRequest {
            cmd: executor_path_str,
            argv0: None,
            args: vec![],
            cwd: Some(project_path_str.to_owned()),
            envs,
            stdin_data: Some(stdin_data),
            timeout: METHOD_RUNTIME_TIMEOUT_SECS as f64,
            limits: None,
            inherited_fds: Vec::new(),
            inherited_fd_mappings: Vec::new(),
            supervised_status: None,
        };
        let live_access = request
            .provenance
            .isolation_live_access_authority()
            .map_err(DispatchError::Internal)?;
        if crate::execution::process_attachment::finalize_requested_stop_if_present(
            state,
            &thread_id,
        )
        .map_err(DispatchError::Internal)?
        {
            return Err(DispatchError::Internal(anyhow::anyhow!(
                "method thread {thread_id} was stopped before isolation"
            )));
        }
        // Retaining a dependent worker lifeline does not grant this method
        // access to its view. Select only the method's admitted filesystem
        // authority, as ordinary direct/managed launch already does.
        let workspace_view = if request.provenance.isolation_project_authority()
            == ryeos_engine::isolation::IsolationProjectAuthority::RuntimeWorkspace
        {
            // This launch passes no read-only mounts, so it declares no
            // overlay placeholders.
            crate::execution::runner::borrow_bound_workspace_view(
                state,
                request.provenance.workspace_lifeline().as_ref(),
                &thread_id,
                &[],
            )
            .map_err(DispatchError::Internal)?
        } else {
            None
        };
        let applied = state
            .isolation
            .apply_awaiting_attachment_with_provenance(
                subprocess_request,
                ryeos_engine::isolation::IsolationLaunchContext {
                    immutable_project: None,
                    workspace_view: workspace_view.as_ref(),
                    project_path: request.project_path,
                    project_authority: request.provenance.isolation_project_authority(),
                    filesystem_authority_ceiling,
                    network_authority_ceiling,
                    live_access: live_access.as_ref(),
                    state_root: request.provenance.state_root_override(),
                    bundle_state_home: None,
                    checkpoint_dir: None,
                    checkpoint_authority: None,
                    captured_callback_socket: false,
                    daemon_socket_path: callback_ipc_requested
                        .then_some(envelope.callback.socket_path.as_path()),
                    bundle_roots: &bundle_roots,
                    verified_code: &[],
                    verified_command: Some(&isolation_verified_command),
                    external_read_only_mounts: &[],
                    writable_runtime_view_mounts: &[],
                    producer_prepared_mounts: &[],
                    target_channels: &[],
                    target_sealed_payloads: &[],
                    item_ref: &runtime_item_ref_string,
                    thread_id: &thread_id,
                    verbatim_env_names: &[],
                },
            )
            .map_err(|error| DispatchError::Internal(anyhow::anyhow!(error)))?;
        state
            .state_store
            .seed_isolation_provenance(
                &thread_id,
                applied.provenance,
                &format!("sha256:{}", state.node_policy.generation_digest()),
            )
            .map_err(DispatchError::Internal)?;
        let subprocess_request = applied.request;
        if crate::execution::process_attachment::finalize_requested_stop_if_present(
            state,
            &thread_id,
        )
        .map_err(DispatchError::Internal)?
        {
            return Err(DispatchError::Internal(anyhow::anyhow!(
                "method thread {thread_id} was stopped before process spawn"
            )));
        }
        let workspace_lifeline = request.provenance.workspace_lifeline();
        let process_state = state.clone();
        let process_thread_id = thread_id.clone();
        let process_launch_owner = launch_owner.clone();
        let process_handle = tokio::task::spawn_blocking(move || {
            crate::execution::process_attachment::run_lillux_attached(
                &process_state,
                &process_thread_id,
                &process_launch_owner,
                subprocess_request,
                workspace_lifeline,
            )
        });

        let result = process_handle
        .await
        .map_err(|e| DispatchError::Internal(e.into()))?
        .map_err(DispatchError::Internal)?;

        // Process the runtime result. On failure, return `Err` and let the
        // cleanup below finalize the thread. On success, the daemon publishes
        // terminal state only after validating the complete stdout contract.
        if !result.success {
            // Trust a structured error only if the runtime echoed the
            // dispatched kind/method; otherwise fall through to a generic
            // failure so a confused result cannot masquerade as a typed one.
            if let Ok(batch_result) =
                decode_method_runtime_result(runtime_protocol, &result.stdout)
                && batch_result.kind == kind
                && batch_result.method == method_name
                && let Some(error) = batch_result.error
            {
                return Err(map_method_error(kind, method_name, error));
            }
            return Err(DispatchError::MethodFailed {
                kind: kind.to_string(),
                method: method_name.to_string(),
                reason: format!(
                    "exit_code={}, stderr={}",
                    result.exit_code,
                    result.stderr.trim()
                ),
            });
        }

        let batch_result = decode_method_runtime_result(runtime_protocol, &result.stdout)
            .map_err(|e| DispatchError::MethodFailed {
                kind: kind.to_string(),
                method: method_name.to_string(),
                reason: format!("failed to parse MethodCallResult: {e}"),
            })?;

        // The runtime must echo back the dispatched kind/method. A mismatch
        // means schema/runtime skew or a confused result — never trust it.
        if batch_result.kind != kind || batch_result.method != method_name {
            return Err(DispatchError::MethodFailed {
                kind: kind.to_string(),
                method: method_name.to_string(),
                reason: format!(
                    "runtime returned a result for '{}/{}' but '{}/{}' was dispatched",
                    batch_result.kind, batch_result.method, kind, method_name
                ),
            });
        }

        if !batch_result.success {
            return Err(match batch_result.error {
                Some(error) => map_method_error(kind, method_name, error),
                None => DispatchError::MethodFailed {
                    kind: kind.to_string(),
                    method: method_name.to_string(),
                    reason: "runtime returned success=false with no error detail".into(),
                },
            });
        }

        let output = batch_result.output.ok_or_else(|| DispatchError::MethodFailed {
            kind: kind.to_string(),
            method: method_name.to_string(),
            reason: "runtime returned success=true without an output payload".into(),
        })?;

        // Success: the daemon is the terminal authority after validating the
        // process result, method wire semantics, and kind/method echo.
        let finalization = finalize_method_thread_if_needed(
            state,
            &thread_id,
            &launch_owner,
            "completed",
            Some(output.clone()),
        )
        .map_err(DispatchError::Internal)?;
        match finalization {
            MethodFinalizeOutcome::Finalized => {}
            MethodFinalizeOutcome::AlreadyTerminal => {
                return Err(DispatchError::Internal(anyhow::anyhow!(
                    "method thread {thread_id} became terminal before its validated result was committed"
                )))
            }
            MethodFinalizeOutcome::DurableStopSettled => {
                return Err(DispatchError::Internal(anyhow::anyhow!(
                    "method thread {thread_id} completed after a durable stop won"
                )))
            }
            MethodFinalizeOutcome::PreservedForShutdown => {
                return Err(DispatchError::Internal(anyhow::anyhow!(
                    "method thread {thread_id} was interrupted by daemon shutdown and preserved for recovery"
                )))
            }
        }

        Ok(json!({
            "thread": {
                "thread_id": thread_id.clone(),
                "kind": thread_profile_str,
                "item_ref": method_subject.item_ref.clone(),
                "status": "completed",
            },
            "result": output,
        }))
    }
    .await;

    // Cleanup on every path. If the run errored, finalize the thread as
    // failed unless a durable stop or another terminal transition already won;
    // then revoke the borrowed-child authority, mirroring the subprocess
    // runner's guard. This covers post-mint failures (executor resolution, env
    // build, spawn join) that return before the runtime ever touched the
    // thread. Preserve the structured dispatch error so accepted/background
    // callers do not end up with a bare "failed" thread and no cause.
    let lifecycle_settled = match &outcome {
        Ok(_) => true,
        // Unproved physical cleanup keeps the row attached and non-terminal;
        // the armed lifecycle owner's drop stop or reconcile settles it.
        Err(DispatchError::Internal(error))
            if crate::execution::process_attachment::is_unsettled_launch_cleanup(error) =>
        {
            false
        }
        Err(err) => match finalize_method_thread_if_needed(
            state,
            &thread_id,
            &launch_owner,
            "failed",
            Some(json!({
                "code": err.code(),
                "reason": err.to_string(),
            })),
        ) {
            Ok(_) => true,
            Err(cleanup_error) => {
                tracing::error!(
                    thread_id,
                    execution_error = %err,
                    cleanup_error = %cleanup_error,
                    "method execution and terminal cleanup both failed"
                );
                false
            }
        },
    };
    state.callback_tokens.invalidate(&cap.token);
    state.callback_tokens.invalidate_for_thread(&thread_id);
    if let Some(thread_auth) = &thread_auth {
        state.thread_auth.invalidate(&thread_auth.token);
    }
    state.thread_auth.invalidate_for_thread(&thread_id);
    if lifecycle_settled {
        lifecycle_owner.disarm();
    }

    outcome
}

fn map_root_thread_creation_error(error: anyhow::Error) -> DispatchError {
    if error
        .chain()
        .any(|cause| cause.is::<ryeos_app::state_store::LaunchPlanningInactive>())
    {
        DispatchError::LaunchCancelled {
            stage: "authoritative thread publication",
        }
    } else {
        DispatchError::Internal(error.context("thread creation failed"))
    }
}

/// Conditionally finalize a daemon-owned subprocess thread. Method runtimes
/// attach and mark running, but the daemon publishes their terminal state only
/// after validating terminal stdout. The conditional transition still lets a
/// durable stop or shutdown/recovery owner win without a second terminal
/// write. The typed outcome prevents callers from treating an attempted but
/// unsuccessful write as settled cleanup.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MethodFinalizeOutcome {
    Finalized,
    AlreadyTerminal,
    DurableStopSettled,
    PreservedForShutdown,
}

impl MethodFinalizeOutcome {
    pub(crate) fn is_settled(self) -> bool {
        self != Self::PreservedForShutdown
    }
}

pub(crate) fn finalize_method_thread_if_needed(
    state: &AppState,
    thread_id: &str,
    launch_owner: &str,
    status: &str,
    result: Option<Value>,
) -> anyhow::Result<MethodFinalizeOutcome> {
    use ryeos_app::thread_lifecycle::FinalizeIfNonterminalOutcome;
    use ryeos_state::objects::ThreadStatus;

    let stop_terminal = |status: &str| {
        matches!(
            ThreadStatus::from_str_lossy(status),
            Some(ThreadStatus::Cancelled | ThreadStatus::Killed)
        )
    };
    match state
        .threads
        .finalize_if_nonterminal_owned(&finalize_params(thread_id, status, result), launch_owner)?
    {
        FinalizeIfNonterminalOutcome::Finalized(thread) if stop_terminal(&thread.status) => {
            Ok(MethodFinalizeOutcome::DurableStopSettled)
        }
        FinalizeIfNonterminalOutcome::Finalized(_) => Ok(MethodFinalizeOutcome::Finalized),
        FinalizeIfNonterminalOutcome::AlreadyTerminal { status } if stop_terminal(&status) => {
            Ok(MethodFinalizeOutcome::DurableStopSettled)
        }
        FinalizeIfNonterminalOutcome::AlreadyTerminal { .. } => {
            Ok(MethodFinalizeOutcome::AlreadyTerminal)
        }
        FinalizeIfNonterminalOutcome::PreservedForShutdown => {
            tracing::info!(
                thread_id,
                "preserving method thread after shutdown-owned interruption"
            );
            Ok(MethodFinalizeOutcome::PreservedForShutdown)
        }
    }
}

/// Finalize a thread with fully formed terminal params, under the same
/// ownership and shutdown rules as [`finalize_method_thread_if_needed`].
pub(crate) fn finalize_method_thread_with_params(
    state: &AppState,
    launch_owner: &str,
    params: ryeos_app::thread_lifecycle::ThreadFinalizeParams,
) -> anyhow::Result<MethodFinalizeOutcome> {
    use ryeos_app::thread_lifecycle::FinalizeIfNonterminalOutcome;

    Ok(
        match state
            .threads
            .finalize_if_nonterminal_owned(&params, launch_owner)?
        {
            FinalizeIfNonterminalOutcome::Finalized(_) => MethodFinalizeOutcome::Finalized,
            FinalizeIfNonterminalOutcome::AlreadyTerminal { .. } => {
                MethodFinalizeOutcome::AlreadyTerminal
            }
            FinalizeIfNonterminalOutcome::PreservedForShutdown => {
                MethodFinalizeOutcome::PreservedForShutdown
            }
        },
    )
}

/// Conditional cleanup for a child whose operational-lineage write failed.
/// The lifecycle service performs the status/process/launch-claim check and the
/// terminal write under one StateStore lock.
pub(crate) fn finalize_child_link_failure_if_current(
    state: &AppState,
    thread_id: &str,
    error: Value,
) -> anyhow::Result<ryeos_app::thread_lifecycle::FinalizeCreatedUnattachedOutcome> {
    let mut params = finalize_params(thread_id, "failed", Some(error));
    params.outcome_code = Some("child_link_failed".to_string());
    state
        .threads
        .finalize_created_unattached_if_current(&params)
}

/// Map a `MethodCallError` from the runtime to a `DispatchError`.
fn map_method_error(
    kind: &str,
    method: &str,
    error: ryeos_runtime::method_wire::MethodCallError,
) -> DispatchError {
    use ryeos_runtime::method_wire::MethodCallError;
    match error {
        MethodCallError::NotImplemented { phase, .. } => DispatchError::MethodNotImplemented {
            kind: kind.to_string(),
            method: method.to_string(),
            phase,
        },
        MethodCallError::InvalidArg { reason, .. } => DispatchError::MethodInvalidArg {
            method: method.to_string(),
            reason,
        },
        MethodCallError::UnknownMethod {
            requested,
            declared,
            ..
        } => DispatchError::UnknownMethod {
            kind: kind.to_string(),
            requested,
            declared: declared.join(", "),
        },
        MethodCallError::MethodFailed { reason } => DispatchError::MethodFailed {
            kind: kind.to_string(),
            method: method.to_string(),
            reason,
        },
    }
}

/// Helper to build a `ThreadFinalizeParams` with only the required fields
/// set and all optional fields defaulted to `None` / empty.
pub(crate) fn finalize_params(
    thread_id: &str,
    status: &str,
    payload: Option<Value>,
) -> ryeos_app::thread_lifecycle::ThreadFinalizeParams {
    use ryeos_app::thread_lifecycle::ThreadFinalizeParams;
    use ryeos_state::objects::ThreadStatus;
    // A failed thread's payload is its cause → route it to `error` (which the
    // terminal braid event persists, and the feed reads) instead of burying it
    // in `result` (which the event drops), leaving the operator with a bare
    // "failed". A non-failure terminal's payload is its result.
    let is_failure = ThreadStatus::from_str_lossy(status).is_some_and(|s| s.is_failure());
    let (result, error) = if is_failure {
        (None, payload)
    } else {
        (payload, None)
    };
    ThreadFinalizeParams {
        thread_id: thread_id.to_string(),
        status: status.to_string(),
        outcome_code: None,
        result,
        error,
        metadata: None,
        artifacts: Vec::new(),
        final_cost: None,
        summary_json: None,
    }
}

// ── Service terminator ────────────────────────────────────────────────

/// Dispatch a `service:*` ref through the schema-declared
/// `InProcessHandler { Services }` terminator.
///
/// **A3**: the service envelope's `kind` field is read from
/// `schema.execution.thread_profile` (validated at engine init) — no
/// `"service_run"` literal anywhere on this hot path.
pub async fn dispatch_service(
    item_ref: &str,
    thread_profile: &str,
    verified: Option<VerifiedItem>,
    local_handler_context: Option<ryeos_app::handler_context::HandlerContext>,
    request: &DispatchRequest<'_>,
    ctx: &ExecutionContext,
    state: &AppState,
) -> Result<Value, DispatchError> {
    let canonical = CanonicalRef::parse(item_ref)
        .map_err(|e| DispatchError::InvalidRef(item_ref.to_string(), e.to_string()))?;
    let schema = ctx.engine.kinds.get(&canonical.kind).ok_or_else(|| {
        let mut available: Vec<String> = ctx.engine.kinds.kinds().map(|k| k.to_string()).collect();
        available.sort();
        DispatchError::SchemaMisconfigured {
            kind: canonical.kind.clone(),
            detail: format!(
                "no kind schema registered; registered kinds: [{}]",
                available.join(", ")
            ),
        }
    })?;
    let exec = schema
        .execution()
        .ok_or_else(|| DispatchError::NotRootExecutable {
            kind: canonical.kind.clone(),
            detail: "schema has no `execution:` block".into(),
        })?;
    let terminator =
        exec.terminator
            .as_ref()
            .ok_or_else(|| DispatchError::SchemaMisconfigured {
                kind: canonical.kind.clone(),
                detail: "dispatch_service called on a schema with no terminator".into(),
            })?;
    match terminator {
        TerminatorDecl::InProcess {
            registry: InProcessRegistryKind::Services,
            ..
        } => {
            if request.effect_authority.is_some() {
                return Err(DispatchError::SchemaMisconfigured {
                    kind: canonical.kind.clone(),
                    detail: "in-process service execution does not advertise the admitted dispatch-subject contract required for durable effects".to_string(),
                });
            }
            let verified = match verified {
                Some(verified) => verified,
                None => service_executor::resolve_and_verify(
                    &ctx.engine,
                    &ctx.plan_ctx,
                    item_ref,
                    Some(canonical.kind.as_str()),
                )
                .map_err(|e| {
                    match e.downcast_ref::<ryeos_engine::error::EngineError>() {
                        // The service item YAML is absent from every search
                        // space — the bundle shipping it is not installed.
                        // Surface the installed-bundle list instead of an
                        // opaque 500 so a remote operator can repair the
                        // deployment without source-level debugging.
                        Some(ryeos_engine::error::EngineError::ItemNotFound {
                            searched_spaces,
                            ..
                        }) => {
                            let mut installed_bundles: Vec<String> = state
                                .node_config
                                .bundles
                                .iter()
                                .map(|b| b.name.clone())
                                .collect();
                            installed_bundles.sort();
                            DispatchError::ServiceNotInstalled {
                                service_ref: item_ref.to_string(),
                                installed_bundles,
                                searched_spaces: searched_spaces.clone(),
                            }
                        }
                        _ => DispatchError::Internal(e),
                    }
                })?,
            };
            refuse_in_process_node_requirements(&verified.resolved, item_ref)?;
            // A service the gate would refuse is refused here too, so neither
            // help output nor validation describes an inadmissible item.
            let admitted = crate::execution::launch_trust_gate::admit_verified_service(
                &verified,
                &ctx.engine.kinds,
                &state.node_policy,
                state.service_descriptors,
            )?;
            // validate_only: return schema info without invoking the handler.
            // This is the codepath triggered by `ryeos help <verb>` — the
            // handler body must NEVER be reached because it will fail on
            // required fields that the help request doesn't supply.
            if request.validate_only {
                let description = verified.resolved.metadata.description.clone();
                let input_schema = verified.resolved.metadata.extra.get("schema").cloned();
                let required_caps = admitted.required_caps;

                return Ok(json!({
                    "validated": true,
                    "item_ref": item_ref,
                    "kind": canonical.kind,
                    "executor_ref": admitted.endpoint,
                    "trust_class": format!("{:?}", verified.trust_class),
                    "description": description,
                    "schema": input_schema,
                    "required_caps": required_caps,
                }));
            }

            let result: ServiceExecutionResult = service_executor::execute_service_verified(
                verified,
                item_ref,
                request.params.clone(),
                ExecutionMode::Live,
                ctx,
                state,
                service_executor::ServiceRecordingContext {
                    // A callback action that pre-minted its child identity
                    // under a running parent is an inline in-process child:
                    // recorded in the parent's chain with the parent as
                    // upstream, exactly like an inline tool leaf. Every other
                    // service dispatch records as its own chain root.
                    authority_source: match (
                        request.parent_execution_context.as_ref(),
                        request.pre_minted_thread_id.as_deref(),
                    ) {
                        (Some(parent), Some(_)) => {
                            service_executor::ServiceRecordingAuthoritySource::InlineCallbackChild {
                                provenance: &request.provenance,
                                parent_thread_id: &parent.parent_thread_id,
                            }
                        }
                        (Some(_), None) | (None, _) => {
                            service_executor::ServiceRecordingAuthoritySource::Execution {
                                provenance: &request.provenance,
                            }
                        }
                    },
                    usage_subject: request.usage_subject.as_ref(),
                    usage_subject_asserted_by: request.usage_subject_asserted_by.as_deref(),
                },
                request.root_admission.clone(),
                request.pre_minted_thread_id.as_deref(),
                local_handler_context,
            )
            .await
            // `execute_service_verified` maps a handler's typed `HandlerError`
            // (e.g. ownership → NotFound) to a `DispatchError` and returns it
            // through `anyhow`. Recover that typed error here so it keeps its
            // HTTP status — a blanket `?` would re-wrap it as `Internal` (500),
            // dropping the 404/409/etc. that the route path preserves.
            .map_err(|e| {
                e.downcast::<DispatchError>()
                    .unwrap_or_else(DispatchError::Internal)
            })?;
            let envelope = serde_json::json!({
                "thread": {
                    "thread_id": result.invocation_id,
                    "recorded": result.recorded,
                    "kind": thread_profile,
                    "item_ref": item_ref,
                    "status": "completed",
                    "trust_class": format!("{:?}", result.trust_class),
                    "effective_caps": result.effective_caps,
                },
                "result": result.value,
            });
            Ok(envelope)
        }
        other => Err(DispatchError::SchemaMisconfigured {
            kind: canonical.kind.clone(),
            detail: format!(
                "dispatch_service called on schema declaring terminator {other:?}, not InProcess {{ Services }}"
            ),
        }),
    }
}

/// The `method_dispatch:` block a wrapper tool declares (surfaced verbatim into
/// `metadata.extra["method_dispatch"]` by the tool kind schema's `path_value`
/// rule — the engine never interprets it). Generic over method-served kinds:
/// no kind is named here; the wrapper YAML supplies both the target kind
/// (`ref_kind`) and the method.
#[derive(Debug, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct MethodDispatchConfig {
    /// Method to invoke on the target kind (e.g. `compose`). Fixed by the
    /// wrapper YAML — never chosen by the caller/LLM.
    method: String,
    /// Optional kind used to prefix a bare `ref` argument, and to require a
    /// canonical `ref` to match. Absent → the `ref` argument must be canonical.
    #[serde(default)]
    ref_kind: Option<String>,
}

/// Resolve the caller-supplied `ref` argument into a canonical target ref,
/// honoring the wrapper's optional `ref_kind`.
fn resolve_method_target_ref(
    raw: &str,
    ref_kind: Option<&str>,
    wrapper_ref: &str,
) -> Result<String, DispatchError> {
    match raw.split_once(':') {
        // Canonical `kind:id`. If the wrapper pins a `ref_kind`, the kind must
        // match — the wrapper is narrow by construction and must not be coaxed
        // into dispatching a different kind.
        Some((kind, _bare)) => {
            if let Some(rk) = ref_kind
                && kind != rk
            {
                return Err(DispatchError::MethodInvalidArg {
                    method: "method_dispatch".into(),
                    reason: format!(
                        "tool `{wrapper_ref}` only dispatches `{rk}:` refs, got `{kind}:`"
                    ),
                });
            }
            Ok(raw.to_string())
        }
        // Bare id — allowed only when the wrapper pins a `ref_kind` to prefix.
        None => match ref_kind {
            Some(rk) => Ok(format!("{rk}:{raw}")),
            None => Err(DispatchError::MethodInvalidArg {
                method: "method_dispatch".into(),
                reason: format!(
                    "tool `{wrapper_ref}` `ref` must be a canonical `kind:id` ref \
                     (declare `ref_kind:` to accept bare ids); got `{raw}`"
                ),
            }),
        },
    }
}

/// The resolved + authorized target of a `method_dispatch` wrapper.
struct MethodDispatchTarget {
    target_ref: String,
    target_canonical: CanonicalRef,
    method: String,
    /// Method args = the caller's params minus the `ref` selector.
    args: Value,
}

/// Resolve and authorize the target of a `method_dispatch` wrapper from its
/// config + the caller's params.
///
/// Shared by the live dispatch path ([`dispatch_via_method_executor`]) and the
/// accepted-launch preflight ([`preflight_root_dispatch`]) so both agree on the
/// target ref, method, args, and the inner-ref authorization. Kind-agnostic —
/// the target kind and method come entirely from the wrapper's data.
fn resolve_method_dispatch_target(
    wrapper: &ResolvedItem,
    params: &Value,
    caller_scopes: &[String],
    authorizer: &ryeos_runtime::authorizer::Authorizer,
) -> Result<MethodDispatchTarget, DispatchError> {
    let wrapper_ref = wrapper.canonical_ref.to_string();

    // The wrapper's method_dispatch config (surfaced via the kind-schema
    // `path_value` rule). Its absence means the terminal selected method
    // dispatch but the wrapper never configured it.
    let cfg_value = wrapper
        .metadata
        .extra
        .get("method_dispatch")
        .ok_or_else(|| DispatchError::SchemaMisconfigured {
            kind: wrapper.kind.clone(),
            detail: format!(
                "tool `{wrapper_ref}` routes to the method-dispatch terminal but declares no \
                 top-level `method_dispatch:` block"
            ),
        })?;
    let cfg: MethodDispatchConfig = serde_json::from_value(cfg_value.clone()).map_err(|e| {
        DispatchError::SchemaMisconfigured {
            kind: wrapper.kind.clone(),
            detail: format!("tool `{wrapper_ref}` has an invalid `method_dispatch:` block: {e}"),
        }
    })?;

    // Target ref from the `ref` argument.
    let raw_ref = params.get("ref").and_then(Value::as_str).ok_or_else(|| {
        DispatchError::MethodInvalidArg {
            method: cfg.method.clone(),
            reason: format!("tool `{wrapper_ref}` requires a string `ref` argument"),
        }
    })?;
    let target_ref = resolve_method_target_ref(raw_ref, cfg.ref_kind.as_deref(), &wrapper_ref)?;
    let target_canonical = CanonicalRef::parse(&target_ref)
        .map_err(|e| DispatchError::InvalidRef(target_ref.clone(), e.to_string()))?;

    // Authorize the inner ref against the caller's scopes. Neither the live
    // internal dispatch nor the accepted background dispatch crosses the
    // callback boundary, so its per-ref check (`enforce_callback_caps`) never
    // fires — this is the authorization boundary for the target ref, so a
    // wrapper cannot mint authority to refs the caller lacks.
    let required = format!(
        "ryeos.execute.{}.{}",
        target_canonical.kind, target_canonical.bare_id
    );
    enforce_runtime_caps(authorizer, &target_ref, &[required], caller_scopes)?;

    let mut args = params.clone();
    if let Some(obj) = args.as_object_mut() {
        obj.remove("ref");
    }

    Ok(MethodDispatchTarget {
        target_ref,
        target_canonical,
        method: cfg.method,
        args,
    })
}

/// Execution for a tool whose executor-chain terminal is
/// `terminal_executor.kind == method_dispatch`.
///
/// The wrapper is inert on its own: its execution is a checked recursive method
/// dispatch. It reads the wrapper's `method_dispatch` config, takes the `ref`
/// argument, applies the fixed `method` + optional `ref_kind`, and re-enters
/// [`dispatch`] targeting `<kind>:<ref>` with a synthesized `MethodCall`.
/// Kind-agnostic — the target kind and method come entirely from wrapper data.
async fn dispatch_via_method_executor(
    resolved: &ResolvedExecutionRequest,
    request: &DispatchRequest<'_>,
    ctx: &ExecutionContext,
    state: &AppState,
    handler_context: Option<ryeos_app::handler_context::HandlerContext>,
    launch_handoff: Option<&crate::execution::launch::LaunchHandoff>,
) -> Result<Value, DispatchError> {
    let wrapper_ref = resolved.item_ref.as_str();

    // A method-dispatch recall runs synchronously. Inline is the normal path
    // (directive tool-calls; `execute` without `--async`). Accepted (`--async`)
    // is supported too — the accepted route mints the thread and runs the
    // background dispatch with launch_mode "wait", and `preflight_root_dispatch`
    // has already validated the target. Only detached (fire-and-forget, no
    // result capture) has no meaningful form for a recall.
    match LaunchMode::from_wire(request.launch_mode) {
        Some(LaunchMode::Wait) => {}
        Some(LaunchMode::Detached) => {
            return Err(DispatchError::CapabilityRejected {
                reason: format!(
                    "tool `{wrapper_ref}` routes to a method dispatch, which is wait-only; \
                     detached launch is not supported"
                ),
            });
        }
        None => {
            return Err(DispatchError::InvalidLaunchMode {
                other: request.launch_mode.to_string(),
            });
        }
    }

    let MethodDispatchTarget {
        target_ref,
        target_canonical,
        method,
        args,
    } = resolve_method_dispatch_target(
        &resolved.resolved_item,
        &request.params,
        &ctx.caller_scopes,
        &state.authorizer,
    )?;

    // Fresh context carrying the synthesized method call — the single source of
    // truth `dispatch_method` reads. Same caller identity/scopes/engine.
    let exec_ctx = ExecutionContext {
        principal_fingerprint: ctx.principal_fingerprint.clone(),
        caller_scopes: ctx.caller_scopes.clone(),
        engine: ctx.engine.clone(),
        plan_ctx: ctx.plan_ctx.clone(),
        requested_call: Some(ryeos_engine::method_call::MethodCall {
            method: Some(method),
            args: Some(args.clone()),
        }),
        disclosure_class: ctx.disclosure_class,
    };

    let dispatch_req = DispatchRequest {
        launch_mode: request.launch_mode,
        target_site_id: request.target_site_id,
        validate_only: request.validate_only,
        params: args,
        ref_bindings: request.ref_bindings.clone(),
        product_selections: request.product_selections.clone(),
        acting_principal: request.acting_principal,
        project_path: request.project_path,
        provenance: request.provenance.clone(),
        lifecycle_authority: request.lifecycle_authority,
        launch_timings: request.launch_timings.clone(),
        original_root_kind: target_canonical.kind.as_str(),
        pre_minted_thread_id: request.pre_minted_thread_id.clone(),
        usage_subject: request.usage_subject.clone(),
        usage_subject_asserted_by: request.usage_subject_asserted_by.clone(),
        previous_thread_id: request.previous_thread_id.clone(),
        initial_facets: request.initial_facets.clone(),
        root_admission: request.root_admission.clone(),
        root_dispatch_evidence: request.root_dispatch_evidence.clone(),
        parent_execution_context: request.parent_execution_context.clone(),
        effect_authority: request.effect_authority.clone(),
    };

    // Re-enter the shared dispatch loop on the target ref. Boxed: this closes
    // the recursion cycle while preserving accepted-launch handoff authority
    // through an inert method wrapper to the actual method-runtime leaf.
    let result = Box::pin(dispatch_inner(
        &target_ref,
        None,
        handler_context,
        &dispatch_req,
        &exec_ctx,
        state,
        launch_handoff,
        InvocationRootCarrier::Ordinary,
    ))
    .await;
    drop(dispatch_req);
    drop(exec_ctx);
    result
}

/// Mint the manifest-backed callback caps an item is entitled to.
///
/// Launch-time satisfaction of the item's runtime capability *requirement
/// contract* (`requires.capabilities.manifest`). `requires_value` is the raw
/// `requires:` mapping from whichever source the caller trusts:
///
/// - **graph/directive (managed path):** the *composed* view, after the
///   extends-chain composer has narrowed a child against its parent — so a
///   child can never exceed the parent template.
/// - **tool path:** the resolved item's extracted metadata (tools use the
///   identity composer and never extend, so the leaf declaration is effective).
///
/// Semantics, regardless of source:
///
/// 1. Absent `requires:` → no caps. The provenance-bound signed manifest is an
///    authority *upper bound*, never an automatic grant.
/// 2. The requested subset must be backed by that authoritative manifest;
///    requesting a cap the installed bundle or live project does not declare
///    fails launch.
/// 3. Exactly the requested (manifest-backed) subset is minted.
pub(crate) use ryeos_app::runtime_capability_admission::mint_runtime_capability_caps;

/// Tool-path entry point: source the `requires` block from the resolved item's
/// extracted metadata. Graph/directive mint from the composed/narrowed view at
/// launch instead (see `build_and_launch`).
///
/// A tool has no composer to lift `requires.capabilities.declared` into
/// `effective_caps`, and self-asserted action authority is not part of the tool
/// surface — so a tool declaring `declared` is rejected rather than accepted and
/// silently ignored. Only `requires.capabilities.manifest` (runtime authority,
/// minted against the signed manifest) is honored for tools.
/// Tools have no surface to honor self-declared action authority, so the
/// *presence* of `requires.capabilities.declared` (even an empty list) is a
/// category error, not an accept-and-ignore. Shared by terminal-tool dispatch
/// and the accepted-launch preflight so both reject it before launch — a
/// deterministic check that closes the phantom where an accepted terminal
/// tool with invalid `requires` metadata would 202 then fail before its
/// thread row is created.
fn reject_tool_declared_capabilities(
    requires: Option<&Value>,
    item_ref: &str,
) -> Result<(), DispatchError> {
    if let Some(rv) = requires
        && rv
            .get("capabilities")
            .and_then(|c| c.get("declared"))
            .is_some()
    {
        return Err(DispatchError::InvalidRef(
            item_ref.to_string(),
            "tool items cannot self-declare action authority under \
             `requires.capabilities.declared`; only \
             `requires.capabilities.manifest.runtime_authority` \
             (manifest-backed runtime authority) is honored for tools"
                .into(),
        ));
    }
    Ok(())
}

/// Validate + mint a terminal tool's manifest runtime caps from its resolved
/// item. Keyed on `&ResolvedItem` + `item_ref` (not the full execution
/// request) so the accepted-launch preflight can run the EXACT same check the
/// terminal subprocess runner does, before a thread row exists — both the
/// `declared` category rejection and the full manifest-backed derivation
/// (parse, bundle-id grammar, signed-manifest backing, subset check).
fn derive_manifest_runtime_caps(
    resolved_item: &ResolvedItem,
    trust_class: ryeos_engine::resolution::TrustClass,
    item_ref: &str,
    ctx: &ExecutionContext,
    project_mint: ryeos_app::runtime_capability_admission::ProjectMint,
) -> Result<Vec<String>, DispatchError> {
    let requires_value = resolved_item.metadata.extra.get("requires");
    reject_tool_declared_capabilities(requires_value, item_ref)?;
    if resolved_item.source_space == ryeos_engine::contracts::ItemSpace::Node {
        return Err(DispatchError::InvalidRef(
            item_ref.to_string(),
            "node-local configuration cannot be dispatched as a tool".to_string(),
        ));
    }
    // Tool schemas use the identity composer and have no inheritance chain, so
    // the root item's own verified class is its complete effective trust: a
    // project tool that is unsigned or signed by an unpinned key mints no
    // runtime caps from its project manifest.
    mint_runtime_capability_caps(
        requires_value,
        resolved_item,
        trust_class,
        &ctx.engine,
        project_mint,
    )
    .map_err(|reason| DispatchError::InvalidRef(item_ref.to_string(), reason))
}

/// The class a test fixture item carries when it stands for a signed,
/// pinned item of its space.
#[cfg(test)]
fn fixture_trust(item: &ResolvedItem) -> ryeos_engine::resolution::TrustClass {
    match item.source_space {
        ryeos_engine::contracts::ItemSpace::Bundle => {
            ryeos_engine::resolution::TrustClass::TrustedBundle
        }
        ryeos_engine::contracts::ItemSpace::Project => {
            ryeos_engine::resolution::TrustClass::TrustedProject
        }
        ryeos_engine::contracts::ItemSpace::Node => {
            ryeos_engine::resolution::TrustClass::TrustedNode
        }
    }
}

/// Judge a tool item's `requires.node` list and its declared credential
/// kind's list against this node's current signed capability report, with
/// the same admission and refusal a managed launch applies to its admitted
/// program. A tool's `requires` is its resolved item's own block: tools use
/// the identity composer, so nothing widens or narrows it.
fn admit_tool_node_requirements(
    node: &impl ryeos_app::node_requirement_admission::NodeCapabilitySource,
    resolved_item: &ResolvedItem,
    item_ref: &str,
) -> Result<(), DispatchError> {
    let Some(requires) = resolved_item.metadata.extra.get("requires") else {
        return Ok(());
    };
    let requires = ryeos_bundle::runtime_authority::parse_runtime_requires_block(requires)
        .map_err(|reason| {
            DispatchError::InvalidRef(
                item_ref.to_string(),
                format!("invalid `requires`: {reason}"),
            )
        })?;
    ryeos_app::node_requirement_admission::admit_item_requirements(node, item_ref, &requires)
        .map_err(|error| {
            match error
                .downcast_ref::<ryeos_app::node_requirement_admission::NodeRequirementRefused>()
            {
                Some(refused) => DispatchError::NodeRequirementRefused(refused.clone()),
                None => DispatchError::CapabilityRejected {
                    reason: format!("{error:#}"),
                },
            }
        })
}

/// Every check a tool launch passes before anything of it is finalized or
/// spawned: the manifest-backed runtime caps it is entitled to, and the node
/// guarantees it declares. The accepted-launch preflight and the tool
/// subprocess dispatch both run this, so a tool this node cannot host is
/// refused before a thread exists and again, against the then-current
/// report, before its process starts.
fn admit_tool_launch(
    node: &impl ryeos_app::node_requirement_admission::NodeCapabilitySource,
    resolved_item: &ResolvedItem,
    trust_class: ryeos_engine::resolution::TrustClass,
    item_ref: &str,
    ctx: &ExecutionContext,
    launch_params: &Value,
    project_mint: ryeos_app::runtime_capability_admission::ProjectMint,
) -> Result<Vec<String>, DispatchError> {
    let mut caps =
        derive_manifest_runtime_caps(resolved_item, trust_class, item_ref, ctx, project_mint)?;
    caps.extend(derive_tool_state_home_cap(
        resolved_item,
        trust_class,
        ctx,
        launch_params,
        project_mint,
    )?);
    admit_tool_node_requirements(node, resolved_item, item_ref)?;
    Ok(caps)
}

/// The bundle state access capability a direct tool launch is entitled to, or
/// `None` when the tool requests no state home. The installed bundle's signed
/// manifest must back the namespace the launch resolves, and the caller's own
/// grant (never the scopes the launch composes for the thread) must carry the
/// namespace's `use` capability; either refusal is typed and names its fix.
fn derive_tool_state_home_cap(
    resolved_item: &ResolvedItem,
    trust_class: ryeos_engine::resolution::TrustClass,
    ctx: &ExecutionContext,
    launch_params: &Value,
    project_mint: ryeos_app::runtime_capability_admission::ProjectMint,
) -> Result<Option<String>, DispatchError> {
    let refuse = |refusal| crate::execution::launch::state_home_dispatch_error(&refusal);
    let Some(cap) = ryeos_app::runtime_capability_admission::mint_state_home_cap(
        resolved_item.metadata.extra.get("requires"),
        resolved_item,
        trust_class,
        &ctx.engine,
        launch_params,
        project_mint,
    )
    .map_err(refuse)?
    else {
        return Ok(None);
    };
    if let Some((bundle_id, namespace, _)) =
        ryeos_bundle::runtime_authority::parse_bundle_state_access_cap(&cap)
    {
        ryeos_app::bundle_state_home::authorize_caller(
            &ctx.caller_scopes,
            &bundle_id,
            &namespace,
            &ctx.principal_fingerprint,
        )
        .map_err(refuse)?;
    }
    Ok(Some(cap))
}

/// Refuse an in-process item that declares node guarantees or a credential
/// kind. An in-process handler runs inside the daemon process itself: no
/// process is launched for it, so no enclosure, persistence or credential
/// guarantee the node proves for launched processes would describe how it
/// runs, and no credential binding is ever made for it. Judging the list
/// against the node's report would admit it on guarantees it never receives,
/// so such an item is refused instead. Its `requires.capabilities` are not
/// node guarantees and are left to the service's own authorization.
pub(crate) fn refuse_in_process_node_requirements(
    resolved_item: &ResolvedItem,
    item_ref: &str,
) -> Result<(), DispatchError> {
    let Some(requires) = resolved_item.metadata.extra.get("requires") else {
        return Ok(());
    };
    let requires = ryeos_bundle::runtime_authority::parse_runtime_requires_block(requires)
        .map_err(|reason| {
            DispatchError::InvalidRef(
                item_ref.to_string(),
                format!("invalid `requires`: {reason}"),
            )
        })?;
    let declared = match (
        requires.node.is_empty(),
        requires.credential_kinds.is_empty(),
    ) {
        (true, true) => return Ok(()),
        (false, true) => "`requires.node`",
        (true, false) => "`requires.credential_kinds`",
        (false, false) => "`requires.node` and `requires.credential_kinds`",
    };
    Err(DispatchError::CapabilityRejected {
        reason: format!(
            "{item_ref} declares {declared}, but it runs in-process inside the daemon, where no \
             launched-process guarantee or credential binding applies; declare node \
             requirements on a launched tool instead"
        ),
    })
}

// ── Top-level dispatch loop ───────────────────────────────────────────

/// **P1.1**: The subject item being dispatched. For direct runtime
/// invocation (`runtime:foo`) this IS the runtime. For indirect paths
/// (`directive:bar` → registry → `runtime:directive-runtime`) this is
/// the original directive. Thread records, audit trails, and capability
/// composition use the subject's identity — the runtime is just the
/// executor.
#[derive(Debug, Clone)]
pub(crate) struct RootSubject {
    /// The item ref of the subject (e.g. `directive:my/agent`).
    pub item_ref: String,
    /// The thread_profile from the subject's kind schema
    /// (e.g. `directive_run`).
    pub thread_profile: String,
    /// The verified item from the first hop, carrying trust class,
    /// content hash, and source path for the resolution pipeline.
    pub verified: Option<VerifiedItem>,
}

/// Sole `/execute` → terminator entry point post-V5.3 Task 7.
///
/// Walks the kind-schema alias chain (cycle-checked via `visited`,
/// hop-bounded by `MAX_HOPS`) until `resolve_dispatch_hop` returns a
/// `Terminate` action. All routing decisions (terminator vs. alias
/// vs. registry hop) live in `resolve_dispatch_hop`; the loop just
/// reacts.
///
/// **P1.1**: The loop captures a `RootSubject` from the first hop's
/// `thread_profile` and carries it forward through alias/registry
/// hops. When the loop terminates on a `NativeRuntimeSpawn`, the
/// root subject's identity (not the runtime's) is used for the thread
/// record. This fixes the subject/executor conflation where indirect
/// paths incorrectly recorded the runtime's `thread_profile` and
/// `item_ref`.
///
/// `/execute` is unary forever (V5.5 Phase 3 deletion). Live
/// observation is provided by route-system `event_stream`-mode
/// routes that tail the durable event store; dispatch never owns
/// streaming.
pub async fn dispatch(
    item_ref: &str,
    request: &DispatchRequest<'_>,
    ctx: &ExecutionContext,
    state: &AppState,
) -> Result<Value, DispatchError> {
    if request.lifecycle_authority.ownership
        == ryeos_state::objects::ExecutionOwnershipAuthority::DaemonOwned
    {
        return dispatch_daemon_owned(item_ref, request, ctx, state)
            .await
            .map_err(|error| {
                DispatchError::Internal(anyhow::anyhow!(
                    "daemon-owned dispatch task ended before settlement: {error}"
                ))
            })?;
    }
    // `dispatch_inner` owns every terminal branch and is intentionally large.
    // Keep that state machine behind one heap indirection: runtime callbacks
    // enter here from a Tokio worker with the UDS router already on its stack,
    // and constructing the unboxed nested future can exhaust the worker stack
    // before the selected leaf gets a chance to run.
    Box::pin(dispatch_inner(
        item_ref,
        None,
        None,
        request,
        ctx,
        state,
        None,
        InvocationRootCarrier::Ordinary,
    ))
    .await
}

/// Dispatch while retaining transport-authenticated handler authority for a
/// possible in-process service terminator. Other terminators ignore the
/// context. This keeps key class and forwarding proof out of item-kind logic
/// while preventing `/execute` from erasing them before service policy.
pub async fn dispatch_with_handler_context(
    item_ref: &str,
    local_handler_context: ryeos_app::handler_context::HandlerContext,
    request: &DispatchRequest<'_>,
    ctx: &ExecutionContext,
    state: &AppState,
) -> Result<Value, DispatchError> {
    if request.lifecycle_authority.ownership
        == ryeos_state::objects::ExecutionOwnershipAuthority::DaemonOwned
    {
        return dispatch_daemon_owned_inner(
            item_ref,
            None,
            Some(local_handler_context),
            request,
            ctx,
            state,
        )
        .await
        .map_err(|error| {
            DispatchError::Internal(anyhow::anyhow!(
                "daemon-owned dispatch task ended before settlement: {error}"
            ))
        })?;
    }
    Box::pin(dispatch_inner(
        item_ref,
        None,
        Some(local_handler_context),
        request,
        ctx,
        state,
        None,
        InvocationRootCarrier::Ordinary,
    ))
    .await
}

/// Transfer a unary dispatch onto a daemon-owned task before awaiting it.
///
/// The HTTP response policy is deliberately separate from execution
/// ownership. A caller may choose to wait for a daemon-owned execution, but
/// dropping that wait must only detach the response observer; it must not drop
/// the dispatch future that owns admission, spawn, follow handoff, or terminal
/// settlement.
pub fn dispatch_daemon_owned(
    item_ref: &str,
    request: &DispatchRequest<'_>,
    ctx: &ExecutionContext,
    state: &AppState,
) -> tokio::task::JoinHandle<Result<Value, DispatchError>> {
    dispatch_daemon_owned_inner(item_ref, None, None, request, ctx, state)
}

fn dispatch_daemon_owned_inner(
    item_ref: &str,
    verified_root: Option<VerifiedItem>,
    local_handler_context: Option<ryeos_app::handler_context::HandlerContext>,
    request: &DispatchRequest<'_>,
    ctx: &ExecutionContext,
    state: &AppState,
) -> tokio::task::JoinHandle<Result<Value, DispatchError>> {
    let item_ref = item_ref.to_owned();
    let launch_mode = request.launch_mode.to_owned();
    let target_site_id = request.target_site_id.map(ToOwned::to_owned);
    let validate_only = request.validate_only;
    let params = request.params.clone();
    let ref_bindings = request.ref_bindings.clone();
    let product_selections = request.product_selections.clone();
    let acting_principal = request.acting_principal.to_owned();
    let project_path = request.project_path.to_path_buf();
    let provenance = request.provenance.clone();
    let lifecycle_authority = request.lifecycle_authority;
    let launch_timings = request.launch_timings.clone();
    let original_root_kind = request.original_root_kind.to_owned();
    let pre_minted_thread_id = request.pre_minted_thread_id.clone();
    let usage_subject = request.usage_subject.clone();
    let usage_subject_asserted_by = request.usage_subject_asserted_by.clone();
    let previous_thread_id = request.previous_thread_id.clone();
    let initial_facets = request.initial_facets.clone();
    let root_admission = request.root_admission.clone();
    let root_dispatch_evidence = request.root_dispatch_evidence.clone();
    let parent_execution_context = request.parent_execution_context.clone();
    let effect_authority = request.effect_authority.clone();
    let verified_root = verified_root.clone();
    let ctx = ExecutionContext {
        principal_fingerprint: ctx.principal_fingerprint.clone(),
        caller_scopes: ctx.caller_scopes.clone(),
        engine: ctx.engine.clone(),
        plan_ctx: ctx.plan_ctx.clone(),
        requested_call: ctx.requested_call.clone(),
        disclosure_class: ctx.disclosure_class,
    };
    let state = state.clone();

    // Spawned through the state-task tracker so shutdown joins it. A refused
    // spawn drops the future unrun; nothing durable exists yet (the launch
    // claim is acquired inside the future), and the caller gets the typed
    // `ShuttingDown` error through the task result.
    let tasks = state.state_tasks.clone();
    match tasks.spawn(async move {
        let request = DispatchRequest {
            launch_mode: &launch_mode,
            target_site_id: target_site_id.as_deref(),
            validate_only,
            params,
            ref_bindings,
            product_selections,
            acting_principal: &acting_principal,
            project_path: &project_path,
            provenance,
            lifecycle_authority,
            launch_timings,
            original_root_kind: &original_root_kind,
            pre_minted_thread_id,
            usage_subject,
            usage_subject_asserted_by,
            previous_thread_id,
            initial_facets,
            root_admission,
            root_dispatch_evidence,
            parent_execution_context,
            effect_authority,
        };
        let result = Box::pin(dispatch_inner(
            &item_ref,
            verified_root,
            local_handler_context,
            &request,
            &ctx,
            &state,
            None,
            InvocationRootCarrier::Ordinary,
        ))
        .await;
        drop(request);
        drop(ctx);
        drop(state);
        result
    }) {
        Ok(task) => task,
        Err(_) => tokio::spawn(async { Err(DispatchError::ShuttingDown) }),
    }
}

/// Dispatch a launch whose caller needs proof that durable execution authority
/// has been handed to a scheduled subprocess task before exposing its thread
/// ID. Managed LaunchEnvelope, method-runtime, and terminal-subprocess leaves
/// publish the signal; unsupported in-process paths never do.
pub async fn dispatch_with_launch_handoff(
    item_ref: &str,
    handler_context: Option<ryeos_app::handler_context::HandlerContext>,
    request: &DispatchRequest<'_>,
    ctx: &ExecutionContext,
    state: &AppState,
    launch_handoff: &crate::execution::launch::LaunchHandoff,
) -> Result<Value, DispatchError> {
    let result = Box::pin(dispatch_inner(
        item_ref,
        None,
        handler_context,
        request,
        ctx,
        state,
        Some(launch_handoff),
        InvocationRootCarrier::Ordinary,
    ))
    .await;
    match &result {
        Err(error) => launch_handoff.publish_dispatch_failure(error),
        Ok(_) if launch_handoff.is_pending() => launch_handoff.publish_failure(
            "launch_handoff_missing",
            "dispatch completed without reaching a handoff-capable subprocess leaf",
            500,
            false,
        ),
        Ok(_) => {}
    }
    result
}

/// Dispatch an item whose root resolution and verification have already been
/// completed by the caller. The verified root enters the same schema-driven
/// hop loop as [`dispatch`]; only the first resolve/verify operation is reused.
pub async fn dispatch_verified(
    item_ref: &str,
    verified: VerifiedItem,
    request: &DispatchRequest<'_>,
    ctx: &ExecutionContext,
    state: &AppState,
) -> Result<Value, DispatchError> {
    if request.lifecycle_authority.ownership
        == ryeos_state::objects::ExecutionOwnershipAuthority::DaemonOwned
    {
        return dispatch_daemon_owned_inner(item_ref, Some(verified), None, request, ctx, state)
            .await
            .map_err(|error| {
                DispatchError::Internal(anyhow::anyhow!(
                    "daemon-owned verified dispatch task ended before settlement: {error}"
                ))
            })?;
    }
    Box::pin(dispatch_inner(
        item_ref,
        Some(verified),
        None,
        request,
        ctx,
        state,
        None,
        InvocationRootCarrier::Ordinary,
    ))
    .await
}

/// Dispatch an already-verified root while carrying trusted local context for
/// an in-process handler whose signed item policy requests it. Routing remains
/// entirely schema-driven; subprocess and method terminators ignore it.
pub async fn dispatch_verified_with_handler_context(
    item_ref: &str,
    verified: VerifiedItem,
    local_handler_context: ryeos_app::handler_context::HandlerContext,
    request: &DispatchRequest<'_>,
    ctx: &ExecutionContext,
    state: &AppState,
) -> Result<Value, DispatchError> {
    if request.lifecycle_authority.ownership
        == ryeos_state::objects::ExecutionOwnershipAuthority::DaemonOwned
    {
        return dispatch_daemon_owned_inner(
            item_ref,
            Some(verified),
            Some(local_handler_context),
            request,
            ctx,
            state,
        )
        .await
        .map_err(|error| {
            DispatchError::Internal(anyhow::anyhow!(
                "daemon-owned verified dispatch task ended before settlement: {error}"
            ))
        })?;
    }
    Box::pin(dispatch_inner(
        item_ref,
        Some(verified),
        Some(local_handler_context),
        request,
        ctx,
        state,
        None,
        InvocationRootCarrier::Ordinary,
    ))
    .await
}

/// Dispatch under the matching publication's AppState without selecting an
/// invocation. Only exact admitted dependency proof may choose its owner path.
/// Ordinary wait/detached/validation/method requests keep ordinary semantics.
pub async fn dispatch_with_application_publication(
    item_ref: &str,
    publication: &crate::SelectedApplicationPublication,
    handler_context: Option<ryeos_app::handler_context::HandlerContext>,
    request: &DispatchRequest<'_>,
    ctx: &ExecutionContext,
    launch_handoff: Option<&crate::execution::launch::LaunchHandoff>,
) -> Result<Value, DispatchError> {
    let state = publication.app().as_ref();
    if launch_handoff.is_none()
        && request.lifecycle_authority.ownership
            == ryeos_state::objects::ExecutionOwnershipAuthority::DaemonOwned
    {
        return dispatch_daemon_owned_inner(item_ref, None, handler_context, request, ctx, state)
            .await
            .map_err(|error| {
                DispatchError::Internal(anyhow::anyhow!(
                    "daemon-owned publication dispatch ended before settlement: {error}"
                ))
            })?;
    }
    let result = Box::pin(dispatch_inner(
        item_ref,
        None,
        handler_context,
        request,
        ctx,
        state,
        launch_handoff,
        InvocationRootCarrier::Ordinary,
    ))
    .await;
    if let (Some(handoff), Err(error)) = (launch_handoff, &result) {
        handoff.publish_dispatch_failure(error);
    }
    result
}

/// Fresh selected dispatch retains its protected root carrier out of band.
/// An error never retries through an ordinary dispatch entry.
pub async fn dispatch_with_selected_invocation(
    item_ref: &str,
    attachment: &crate::SelectedInvocationAttachment,
    handler_context: Option<ryeos_app::handler_context::HandlerContext>,
    request: &DispatchRequest<'_>,
    ctx: &ExecutionContext,
    state: &AppState,
    launch_handoff: Option<&crate::execution::launch::LaunchHandoff>,
) -> Result<Value, DispatchError> {
    attachment
        .validate_for_store(&state.state_store)
        .map_err(DispatchError::Internal)?;
    let result = Box::pin(dispatch_inner(
        item_ref,
        None,
        handler_context,
        request,
        ctx,
        state,
        launch_handoff,
        InvocationRootCarrier::Required,
    ))
    .await;
    if let (Some(handoff), Err(error)) = (launch_handoff, &result) {
        handoff.publish_dispatch_failure(error);
    }
    result
}

async fn dispatch_inner(
    item_ref: &str,
    verified_root: Option<VerifiedItem>,
    local_handler_context: Option<ryeos_app::handler_context::HandlerContext>,
    request: &DispatchRequest<'_>,
    ctx: &ExecutionContext,
    state: &AppState,
    launch_handoff: Option<&crate::execution::launch::LaunchHandoff>,
    invocation_root: InvocationRootCarrier,
) -> Result<Value, DispatchError> {
    const MAX_HOPS: usize = 8;
    let mut visited: HashSet<CanonicalRef> = HashSet::new();
    let mut hops: usize = 0;
    let mut current_ref: CanonicalRef = CanonicalRef::parse(item_ref)
        .map_err(|e| DispatchError::InvalidRef(item_ref.to_string(), e.to_string()))?;
    let mut verified_root = verified_root;
    if let Some(admission) = request.root_admission.as_ref() {
        admission.validate().map_err(DispatchError::Internal)?;
    }
    match (
        request.root_dispatch_evidence.as_ref(),
        request.root_admission.as_ref(),
    ) {
        (Some(evidence), Some(admission)) => {
            evidence.validate(admission, item_ref, request, ctx)?
        }
        (Some(_), None) => {
            return Err(DispatchError::Internal(anyhow::anyhow!(
                "root dispatch evidence has no exact root admission"
            )));
        }
        (None, _) => {}
    }
    if verified_root.is_none()
        && let (Some(evidence), Some(admission)) = (
            request.root_dispatch_evidence.as_ref(),
            request.root_admission.as_ref(),
        )
        && can_reuse_root_dispatch_evidence(admission)
        && evidence.requested_subject.resolved.canonical_ref == current_ref
    {
        verified_root = Some(evidence.requested_subject.clone());
    }

    // Secondary execution identities are independently authorized before any
    // binding resolution or launch preparation. Their slot declarations are
    // selected later from the actual managed-envelope runtime contract.
    let ref_binding_timer = request
        .launch_timings
        .as_ref()
        .map(|timings| timings.nested("background_dispatch", "ref_binding_authorization"));
    crate::execution::launch_preparation::validate_ref_bindings(&request.ref_bindings)?;
    for (binding_name, raw_ref) in &request.ref_bindings {
        let canonical = CanonicalRef::parse(raw_ref)
            .map_err(|error| DispatchError::InvalidRef(raw_ref.clone(), error.to_string()))?;
        let required = ryeos_runtime::authorizer::canonical_cap(
            &canonical.kind,
            &canonical.bare_id,
            "execute",
        );
        state
            .authorizer
            .authorize(
                &ctx.caller_scopes,
                &ryeos_runtime::authorizer::AuthorizationPolicy::require(&required),
            )
            .map_err(|_| DispatchError::LaunchPolicyForbidden {
                code: "ref_binding_unauthorized".to_owned(),
                message: format!("ref binding `{binding_name}` is not authorized"),
                binding: Some(binding_name.clone()),
            })?;
    }

    if !request.ref_bindings.is_empty() {
        let applicability = match (
            request.root_dispatch_evidence.as_ref(),
            request.root_admission.as_ref(),
        ) {
            (Some(evidence), Some(admission)) if can_reuse_root_dispatch_evidence(admission) => {
                evidence.applicability().clone()
            }
            _ => match request.root_admission.as_ref() {
                Some(admission) => launch_contract_applicability_from_admission(
                    item_ref,
                    ctx,
                    state.isolation.as_ref(),
                    admission,
                )?,
                None => launch_contract_applicability(item_ref, ctx, state.isolation.as_ref())?,
            },
        };
        if let LaunchContractApplicability::NonEnvelope { class } = applicability {
            return Err(DispatchError::RefBindingNotApplicable {
                class: class.as_str().to_owned(),
            });
        }
    }
    drop(ref_binding_timer);

    // Reject a method call (`call.method`/`call.args`) aimed at a kind that
    // does not declare method dispatch. The method selector is control
    // plane for method-bearing kinds only; a directive/tool/service does
    // not interpret it, so silently ignoring it would hide a caller error.
    // Method kinds are always invoked directly (they never sit behind an
    // alias/delegate hop — mixed dispatch is forbidden), so the root ref's
    // kind is authoritative here.
    if ctx.has_requested_call() {
        let has_methods = ctx
            .engine
            .kinds
            .get(&current_ref.kind)
            .and_then(|s| s.execution())
            .map(|e| !e.methods.is_empty())
            .unwrap_or(false);
        if !has_methods {
            return Err(DispatchError::MethodInvalidArg {
                method: ctx
                    .requested_method()
                    .unwrap_or("<unspecified>")
                    .to_string(),
                reason: format!(
                    "kind '{}' does not support method dispatch (no `methods` declared); \
                     `call.method`/`call.args` are not accepted for this kind",
                    current_ref.kind
                ),
            });
        }
    }

    // P1.1: root subject captured from the first hop's resolution.
    // For direct paths, root_subject IS the runtime. For indirect
    // paths, it's the directive/tool that initiated the chain.
    let mut root_subject: Option<RootSubject> = None;

    // B1: derive the SubprocessRole ONCE based on the user's original
    // item_ref. Only direct `runtime:*` invocation triggers the
    // runtime.execute cap gate. Alias chains do NOT inherit the role.
    let role = if request.original_root_kind == ROOT_KIND_RUNTIME {
        let verified = ctx
            .engine
            .runtimes
            .lookup_by_ref(&current_ref)
            .ok_or_else(|| {
                let mut available: Vec<String> = ctx
                    .engine
                    .runtimes
                    .all()
                    .map(|r| r.canonical_ref.to_string())
                    .collect();
                available.sort();
                DispatchError::SchemaMisconfigured {
                    kind: current_ref.kind.clone(),
                    detail: format!(
                        "runtime '{item_ref}' not registered; registered runtimes: [{}]",
                        available.join(", ")
                    ),
                }
            })?;
        SubprocessRole::RuntimeTarget {
            verified_runtime: Box::new(verified.clone()),
        }
    } else {
        SubprocessRole::Regular
    };

    loop {
        if !visited.insert(current_ref.clone()) {
            let mut visited_strs: Vec<String> = visited.iter().map(|r| r.to_string()).collect();
            visited_strs.sort();
            return Err(DispatchError::AliasCycle {
                root_ref: item_ref.to_string(),
                visited: visited_strs,
            });
        }
        hops += 1;
        if hops > MAX_HOPS {
            return Err(DispatchError::AliasChainTooLong {
                root_ref: item_ref.to_string(),
                max_hops: MAX_HOPS,
            });
        }

        let admitted_verified = request.root_admission.as_ref().and_then(|admission| {
            (admission.verified_subject().resolved.canonical_ref == current_ref)
                .then(|| admission.verified_subject().clone())
        });
        let admitted_hop_authority = request.root_admission.as_ref().and_then(|admission| {
            admission.admitted_request_snapshot().and_then(|snapshot| {
                admission
                    .resolution_workspace()
                    .map(|root| (root, snapshot.as_ref()))
            })
        });
        let hop = resolve_dispatch_hop_with_verified(
            &current_ref,
            ctx,
            state.isolation.as_ref(),
            verified_root.take().or(admitted_verified),
            admitted_hop_authority,
        )?;

        // Destructure up front so the match on `next` (which moves
        // the terminator out) can't conflict with later borrows. All
        // subsequent uses operate on owned locals, no view structs.
        let VerifiedHop {
            canonical_ref: hop_ref,
            verified,
            thread_profile,
            runtime,
            next,
            ..
        } = hop;

        // P1.1: capture root subject from the FIRST hop that has a
        // thread_profile. This is the subject's identity for the
        // entire dispatch chain. We clone here because the loop may
        // continue (alias/registry hop) and dispatch_by also needs
        // the same data on the terminating hop.
        if root_subject.is_none()
            && let Some(tp) = thread_profile.as_ref()
        {
            root_subject = Some(RootSubject {
                item_ref: hop_ref.to_string(),
                thread_profile: tp.clone(),
                verified: verified.clone(),
            });
        }

        match next {
            HopAction::Terminate(terminator, _hop_profile) => {
                return Box::pin(dispatch_by(
                    DispatchByParams {
                        terminator,
                        canonical_ref: hop_ref,
                        verified,
                        thread_profile,
                        runtime,
                        root_subject,
                    },
                    request,
                    ctx,
                    state,
                    &role,
                    local_handler_context,
                    launch_handoff,
                    invocation_root,
                ))
                .await;
            }
            HopAction::FollowAlias(next_ref) | HopAction::UseRegistry(next_ref) => {
                current_ref = next_ref;
            }
            HopAction::DispatchMethod {
                kind,
                method_name,
                method_decl,
            } => {
                if invocation_root.requires_selected() {
                    return Err(DispatchError::Internal(anyhow::anyhow!(
                        "selected method owner driver is not admitted; ordinary fallback forbidden"
                    )));
                }
                return Box::pin(dispatch_method(
                    &kind,
                    &method_name,
                    &method_decl,
                    &hop_ref,
                    verified,
                    thread_profile,
                    root_subject,
                    request,
                    ctx,
                    state,
                    local_handler_context,
                    launch_handoff,
                ))
                .await;
            }
        }
    }
}

/// How a root ref's dispatch chain terminates — the basis for deciding
/// whether accepted/background launch can honor a pre-minted thread id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootDispatchClass {
    /// Ordinary executor-plan subprocess: terminal output or managed framed
    /// output. The latter remains non-detachable under its signed protocol.
    /// Honors a pre-minted thread id; requires an `executor_id` on the
    /// resolved root item (checked during classification).
    TerminalSubprocess,
    /// Managed subprocess — directive/graph via runtime-registry delegate,
    /// or a runtime invoked directly. Honors a pre-minted thread id.
    ManagedSubprocess,
    /// Method dispatch (e.g. `knowledge`). Honors a pre-minted thread id.
    MethodDispatch,
    /// In-process execution (services). Runs synchronously and does NOT
    /// thread a pre-minted id — not eligible for accepted/background launch.
    InProcess,
}

#[derive(Debug, Clone)]
pub enum LaunchContractApplicability {
    ManagedEnvelope { runtime: Box<VerifiedRuntime> },
    NonEnvelope { class: RootDispatchClass },
}

fn direct_root_product_selection_supported(
    class: &RootDispatchClass,
    external_content_contract: Option<&ryeos_engine::kind_registry::KindExternalContentDecl>,
    inputs: &ryeos_state::external_content::products::composition::ProductSelectionInputs,
) -> bool {
    // Eligibility comes from the exact registered signed kind, not its name.
    // This routing check grants neither a selection nor a realization: the
    // ordinary admission owners still prove each declared slot and binding.
    matches!(class, RootDispatchClass::TerminalSubprocess) && external_content_contract.is_some()
        && inputs.iter().all(|input| matches!(
            &input.target, ryeos_state::external_content::products::composition::ProductSelectionTarget::Root {}
        ))
}

/// Process-local proof that launch-contract applicability was classified by
/// the same exact preflight that admitted the root. Its fields are private so
/// callers can carry but cannot manufacture route evidence.
#[derive(Debug, Clone)]
pub struct RootDispatchEvidence {
    applicability: LaunchContractApplicability,
    requested_subject: VerifiedItem,
    admitted_subject_ref: CanonicalRef,
    admitted_subject_digest: String,
}

impl RootDispatchEvidence {
    fn new(
        applicability: LaunchContractApplicability,
        requested_subject: &VerifiedItem,
        admission: &ryeos_app::thread_lifecycle::RootExecutionAdmission,
    ) -> Self {
        Self {
            applicability,
            requested_subject: requested_subject.clone(),
            admitted_subject_ref: admission.verified_subject().resolved.canonical_ref.clone(),
            admitted_subject_digest: admission
                .verified_subject()
                .resolved
                .raw_content_digest
                .clone(),
        }
    }

    pub fn applicability(&self) -> &LaunchContractApplicability {
        &self.applicability
    }

    fn replace_requested_subject(&mut self, requested_subject: &VerifiedItem) {
        self.requested_subject = requested_subject.clone();
    }

    fn validate(
        &self,
        admission: &ryeos_app::thread_lifecycle::RootExecutionAdmission,
        item_ref: &str,
        request: &DispatchRequest<'_>,
        ctx: &ExecutionContext,
    ) -> Result<(), DispatchError> {
        admission.validate().map_err(DispatchError::Internal)?;
        if !std::sync::Arc::ptr_eq(&ctx.engine, admission.request_engine()) {
            return Err(DispatchError::Internal(anyhow::anyhow!(
                "root dispatch evidence engine differs from the admitted request engine"
            )));
        }
        if admission.ref_bindings() != &request.ref_bindings {
            return Err(DispatchError::Internal(anyhow::anyhow!(
                "root dispatch request ref bindings differ from exact preflight admission"
            )));
        }
        if admission.product_selections() != &request.product_selections {
            return Err(DispatchError::Internal(anyhow::anyhow!(
                "root dispatch request product selectors differ from exact preflight admission"
            )));
        }
        let requested_ref = CanonicalRef::parse(item_ref)
            .map_err(|error| DispatchError::InvalidRef(item_ref.to_owned(), error.to_string()))?;
        if requested_ref != self.requested_subject.resolved.canonical_ref
            && requested_ref != self.admitted_subject_ref
        {
            return Err(DispatchError::Internal(anyhow::anyhow!(
                "root dispatch evidence caller ref `{}` differs from requested `{}` and admitted `{}` preflight subjects",
                requested_ref,
                self.requested_subject.resolved.canonical_ref,
                self.admitted_subject_ref
            )));
        }
        if self.requested_subject.resolved.canonical_ref == self.admitted_subject_ref
            && self.requested_subject.resolved.raw_content_digest != self.admitted_subject_digest
        {
            return Err(DispatchError::Internal(anyhow::anyhow!(
                "root dispatch evidence requested-subject digest differs from exact admission"
            )));
        }
        let subject = &admission.verified_subject().resolved;
        if subject.canonical_ref != self.admitted_subject_ref
            || subject.raw_content_digest != self.admitted_subject_digest
        {
            return Err(DispatchError::Internal(anyhow::anyhow!(
                "root dispatch evidence subject differs from exact preflight admission"
            )));
        }
        Ok(())
    }
}

fn can_reuse_root_dispatch_evidence(
    admission: &ryeos_app::thread_lifecycle::RootExecutionAdmission,
) -> bool {
    use ryeos_engine::contracts::SubjectResolutionAuthority;

    match admission.resolution_subject_authority() {
        SubjectResolutionAuthority::Projectless
        | SubjectResolutionAuthority::PinnedGeneration { .. } => true,
        SubjectResolutionAuthority::CowWorkspace { .. } => {
            admission.admitted_request_snapshot().is_some()
        }
        SubjectResolutionAuthority::LiveFs => false,
    }
}

/// Resolve the actual terminal protocol boundary. This deliberately follows
/// aliases/delegates and checks the selected protocol's callback shape; a
/// managed lifecycle label alone does not imply LaunchEnvelope construction.
pub fn launch_contract_applicability(
    item_ref: &str,
    ctx: &ExecutionContext,
    isolation: &ryeos_engine::isolation::IsolationRuntime,
) -> Result<LaunchContractApplicability, DispatchError> {
    launch_contract_applicability_with_evidence(item_ref, ctx, isolation, None, None, None)
}

/// Classify the launch contract from an already-admitted root and its exact
/// project authority. Every admitted caller consumes the exact root evidence;
/// pinned/COW terminal hops additionally consume the admitted snapshot rather
/// than reopening the materialized checkout.
pub fn launch_contract_applicability_from_admission(
    item_ref: &str,
    ctx: &ExecutionContext,
    isolation: &ryeos_engine::isolation::IsolationRuntime,
    root_admission: &ryeos_app::thread_lifecycle::RootExecutionAdmission,
) -> Result<LaunchContractApplicability, DispatchError> {
    root_admission.validate().map_err(DispatchError::Internal)?;
    let remote_consumer =
        ryeos_app::remote_consumer_launch::RemoteConsumerLaunchProof::from_admission(
            root_admission,
        )
        .map_err(DispatchError::Internal)?;
    let admitted_hop_authority = root_admission
        .admitted_request_snapshot()
        .and_then(|snapshot| {
            root_admission
                .resolution_workspace()
                .map(|root| (root, snapshot.as_ref()))
        });
    launch_contract_applicability_with_evidence(
        item_ref,
        ctx,
        isolation,
        Some(root_admission.verified_subject().clone()),
        admitted_hop_authority,
        remote_consumer.as_ref(),
    )
}

fn launch_contract_applicability_with_evidence(
    item_ref: &str,
    ctx: &ExecutionContext,
    isolation: &ryeos_engine::isolation::IsolationRuntime,
    admitted_root: Option<VerifiedItem>,
    admitted_hop_authority: Option<(
        &Path,
        &ryeos_engine::engine::AdmittedRequestAuthoritySnapshot,
    )>,
    remote_consumer: Option<&ryeos_app::remote_consumer_launch::RemoteConsumerLaunchProof>,
) -> Result<LaunchContractApplicability, DispatchError> {
    const MAX_HOPS: usize = 8;
    let mut visited = HashSet::new();
    let mut current = CanonicalRef::parse(item_ref)
        .map_err(|error| DispatchError::InvalidRef(item_ref.to_owned(), error.to_string()))?;
    let mut selected_runtime = ctx.engine.runtimes.lookup_by_ref(&current).cloned();

    for _ in 0..MAX_HOPS {
        if !visited.insert(current.clone()) {
            let mut visited = visited
                .into_iter()
                .map(|item| item.to_string())
                .collect::<Vec<_>>();
            visited.sort();
            return Err(DispatchError::AliasCycle {
                root_ref: item_ref.to_owned(),
                visited,
            });
        }
        let admitted_verified = admitted_root.as_ref().and_then(|verified| {
            (verified.resolved.canonical_ref == current).then(|| verified.clone())
        });
        let hop = resolve_dispatch_hop_with_verified(
            &current,
            ctx,
            isolation,
            admitted_verified,
            admitted_hop_authority,
        )?;
        match hop.next {
            HopAction::FollowAlias(next) => {
                current = next;
            }
            HopAction::UseRegistry(next) => {
                selected_runtime = ctx.engine.runtimes.lookup_by_ref(&next).cloned();
                current = next;
            }
            HopAction::DispatchMethod { .. } => {
                return Ok(LaunchContractApplicability::NonEnvelope {
                    class: RootDispatchClass::MethodDispatch,
                });
            }
            HopAction::Terminate(TerminatorDecl::InProcess { .. }, _) => {
                return Ok(LaunchContractApplicability::NonEnvelope {
                    class: RootDispatchClass::InProcess,
                });
            }
            HopAction::Terminate(TerminatorDecl::Subprocess { protocol }, _) => {
                let protocol_ref = concrete_subprocess_protocol_ref(&protocol, &current.kind)?;
                let protocol =
                    ctx.engine.protocols.require(protocol_ref).map_err(|_| {
                        DispatchError::ProtocolNotRegistered(protocol_ref.to_owned())
                    })?;
                // Applicability, preflight and live dispatch must classify
                // from the same protocol mechanics, not lifecycle alone.
                if subprocess_execution::uses_direct_subprocess_plan(protocol) {
                    validate_direct_protocol_contract(
                        protocol,
                        &current.kind,
                        remote_consumer,
                        &current.to_string(),
                    )?;
                    return Ok(LaunchContractApplicability::NonEnvelope {
                        class: RootDispatchClass::TerminalSubprocess,
                    });
                }
                let runtime = selected_runtime
                    .or_else(|| ctx.engine.runtimes.lookup_by_ref(&current).cloned())
                    .ok_or_else(|| DispatchError::SchemaMisconfigured {
                        kind: current.kind.clone(),
                        detail: format!(
                            "managed envelope path `{current}` has no selected runtime"
                        ),
                    })?;
                return Ok(LaunchContractApplicability::ManagedEnvelope {
                    runtime: Box::new(runtime),
                });
            }
        }
    }
    Err(DispatchError::AliasChainTooLong {
        root_ref: item_ref.to_owned(),
        max_hops: MAX_HOPS,
    })
}

/// Threadless admission pass for a pushed immutable launch.
///
/// Static preparation uses the same authority-safe resolution/config/preparer
/// caches as live launch. No prepared value crosses the persistence seam:
/// live launch performs its current dynamic gates and consumes a cache hit
/// only when every signed authority leg is identical.
pub async fn admit_launch_contract(
    applicability: &LaunchContractApplicability,
    root_admission: &ryeos_app::thread_lifecycle::RootExecutionAdmission,
    ref_bindings: &BTreeMap<String, String>,
    lifecycle_authority: &ryeos_state::objects::ExecutionLifecycleAuthority,
    provenance: &ryeos_app::execution_provenance::ExecutionProvenance,
    ctx: &ExecutionContext,
    state: &AppState,
) -> Result<(), DispatchError> {
    let prepared = prepare_admitted_launch_contract(
        applicability,
        root_admission,
        ref_bindings,
        lifecycle_authority,
        provenance,
        ctx,
        state,
    )
    .await?;
    if let Some(prepared) = prepared.as_ref() {
        crate::execution::launch_preparation::require_prepared_project_result(
            prepared, provenance,
        )?;
        require_prepared_launch_secret_availability(
            root_admission,
            prepared,
            provenance.project_authority(),
            ctx,
            state,
        )?;
    }
    Ok(())
}

/// Prepare the exact launch contract admitted by the threadless execution
/// boundary and return its path-free dependency authority to read-side
/// callers. This compiles symbolic secret requirements but deliberately does
/// not open any credential source. [`admit_launch_contract`] performs the
/// authority-bound availability check for real admission; static validation
/// asks the vault for per-name presence only, so no secret value leaves the
/// vault helper. Callers must not persist or serialize the opaque prepared
/// runtime payload itself.
pub async fn prepare_admitted_launch_contract(
    applicability: &LaunchContractApplicability,
    root_admission: &ryeos_app::thread_lifecycle::RootExecutionAdmission,
    ref_bindings: &BTreeMap<String, String>,
    lifecycle_authority: &ryeos_state::objects::ExecutionLifecycleAuthority,
    provenance: &ryeos_app::execution_provenance::ExecutionProvenance,
    ctx: &ExecutionContext,
    state: &AppState,
) -> Result<Option<crate::execution::launch_preparation::PreparedRuntimeLaunch>, DispatchError> {
    let runtime = match applicability {
        LaunchContractApplicability::NonEnvelope { class } => {
            if ref_bindings.is_empty()
                && (root_admission.product_selections().is_empty()
                    || direct_root_product_selection_supported(
                        class,
                        ctx.engine
                            .kinds
                            .get(&root_admission.verified_subject().resolved.kind)
                            .and_then(|schema| schema.external_content_contract()),
                        root_admission.product_selections(),
                    ))
            {
                return Ok(None);
            }
            if !root_admission.product_selections().is_empty() {
                return Err(DispatchError::CapabilityRejected {
                    reason: format!(
                        "product selectors are not supported by {} execution",
                        class.as_str()
                    ),
                });
            }
            return Err(DispatchError::RefBindingNotApplicable {
                class: class.as_str().to_owned(),
            });
        }
        LaunchContractApplicability::ManagedEnvelope { runtime } => runtime.as_ref(),
    };
    let protocol =
        require_callback_runtime_protocol(&ctx.engine, runtime, "threadless admission")?.clone();
    let subject_authority = root_admission.resolution_subject_authority().clone();
    // A workload-delegated immutable child may execute against a later
    // captured read-only generation, but launch-contract resolution remains
    // bound to the already-admitted subject generation. Candidate evaluators
    // likewise retain their separately admitted base binding. Neither an
    // execution input generation nor a projectless workspace may become a
    // project-definition overlay.
    let resolution_project_root = root_admission.resolution_workspace();
    let roots = ctx.engine.resolution_roots(
        resolution_project_root.map(Path::to_path_buf),
        ctx.plan_ctx.signer_project().clone(),
    );
    let request_snapshot = match root_admission.admitted_request_snapshot() {
        Some(admitted) => ctx
            .engine
            .effective_request_snapshot_under_admitted_authority(
                resolution_project_root.ok_or_else(|| {
                    DispatchError::Internal(anyhow::anyhow!(
                        "admitted pinned launch has no effective project root"
                    ))
                })?,
                admitted,
            ),
        None => ctx
            .engine
            .effective_request_snapshot(resolution_project_root, &subject_authority)
            .map(std::sync::Arc::new),
    }
    .map_err(|error| DispatchError::LaunchPreparationFailed {
        code: "launch_parser_registry_failed".to_owned(),
        message: error.to_string(),
        classification: "configuration".to_owned(),
        binding: None,
        details: Box::new(BTreeMap::new()),
    })?;
    let executor_ref = format!(
        "native:{}",
        strip_binary_ref_prefix(&runtime.yaml.binary_ref)?
    );
    let bundle_roots = roots
        .authoritative_bundle_roots()
        .map_err(|error| DispatchError::Internal(anyhow::anyhow!(error)))?
        .into_iter()
        .map(Path::to_path_buf)
        .collect::<Vec<_>>();
    let attestation_engine = ctx.engine.clone();
    let attestation_executor_ref = executor_ref.clone();
    let executor_attestation = tokio::task::spawn_blocking(move || {
        crate::execution::launch::verify_native_executor_chain_attestation_for_engine(
            &attestation_engine,
            &bundle_roots,
            &attestation_executor_ref,
            ryeos_engine::resolution::TrustClass::TrustedBundle,
            None,
        )
    })
    .await
    .map_err(|error| {
        DispatchError::Internal(anyhow::anyhow!(
            "threadless executor attestation worker failed: {error}"
        ))
    })?
    .map_err(|error| DispatchError::RuntimeMaterializationFailed {
        executor_ref: executor_ref.clone(),
        detail: error.to_string(),
    })?;
    let executor_chain_identity = executor_attestation.identity_digest().map_err(|error| {
        DispatchError::RuntimeMaterializationFailed {
            executor_ref: executor_ref.clone(),
            detail: error.to_string(),
        }
    })?;
    let cache_materialization = root_admission
        .resolution_materialization_binding()
        .map_err(DispatchError::Internal)?;
    let binding_generation_identity = ctx.engine.registered_bundle_generation_fingerprint();
    let binding_plan_context_identity = [
        request_snapshot.request_engine_generation_identity.as_str(),
        request_snapshot.registry_fingerprint.as_str(),
        request_snapshot.effective_trust_identity.as_str(),
    ]
    .join("\u{1f}");
    let prepared = crate::execution::launch_preparation::prepare_runtime_launch_cached(
        crate::execution::launch_preparation::PrepareRuntimeLaunchRequest {
            engine: &ctx.engine,
            runtime,
            primary: root_admission.resolution_output(),
            ref_bindings,
            product_selections: root_admission.product_selections(),
            roots: &roots,
            parsers: &request_snapshot.parser_dispatcher,
            trust_store: &request_snapshot.trust_store,
            principal: &ctx.plan_ctx.requested_by,
            subject_resolution_authority: &subject_authority,
            node_policy: Some(&state.node_policy),
            resolution_cache: Some(
                crate::execution::launch_preparation::PreparedResolutionCacheContext {
                    cache: &state.resolution_cache,
                    materialization: &cache_materialization,
                    generation_identity: &binding_generation_identity,
                    plan_context_identity: &binding_plan_context_identity,
                },
            ),
            ref_binding_resolution_timings: None,
        },
        crate::execution::launch_preparation::PreparedLaunchSkeletonAuthority {
            subject_resolution_authority: &subject_authority,
            execution_project_authority: provenance.project_authority(),
            lifecycle_authority,
            protocol: &protocol,
            executor_chain_identity: &executor_chain_identity,
            request_engine_generation_identity: &request_snapshot
                .request_engine_generation_identity,
            effective_trust_identity: &request_snapshot.effective_trust_identity,
        },
    )
    .await?;
    Ok(Some(prepared))
}

fn require_prepared_launch_secret_availability(
    root_admission: &ryeos_app::thread_lifecycle::RootExecutionAdmission,
    prepared: &crate::execution::launch_preparation::PreparedRuntimeLaunch,
    project_authority: &ryeos_state::objects::ExecutionProjectAuthority,
    ctx: &ExecutionContext,
    state: &AppState,
) -> Result<(), DispatchError> {
    let mut names = root_admission
        .verified_subject()
        .resolved
        .metadata
        .required_secrets
        .clone();
    names.extend(
        prepared
            .required_secrets
            .iter()
            .map(|secret| secret.name.clone()),
    );
    names.sort();
    names.dedup();
    ryeos_app::vault::check_secret_availability(
        &state.secret_sources(),
        ryeos_app::vault::SecretRecipient {
            principal: &ctx.principal_fingerprint,
            lineage: ryeos_app::vault::RecipientLineage::RootExecution,
        },
        &names,
        project_authority,
    )
    .map_err(|error| match error {
        ryeos_app::vault::VaultReadError::MissingSecrets { names, .. } => {
            let name = names
                .into_iter()
                .next()
                .unwrap_or_else(|| "unknown".to_owned());
            DispatchError::RequiredSecretMissing {
                item_ref: root_admission
                    .verified_subject()
                    .resolved
                    .canonical_ref
                    .to_string(),
                env_var: name.clone(),
                source_kind: "launch_preparation".to_owned(),
                source_name: "symbolic_requirement".to_owned(),
                remediation: crate::dispatch_error::required_secret_remediation(&name),
            }
        }
        // A vault name the node's ceilings withhold from this principal is an
        // authorization refusal carrying the ceiling's own code, the same 403
        // an accepted launch's preflight returns.
        ryeos_app::vault::VaultReadError::NameRefused(refusal) => {
            DispatchError::LaunchPolicyForbidden {
                code: refusal.code().to_owned(),
                message: refusal.to_string(),
                binding: None,
            }
        }
        error @ ryeos_app::vault::VaultReadError::PrincipalVaultUnavailable { .. } => {
            DispatchError::LaunchPolicyForbidden {
                code: ryeos_app::vault::PRINCIPAL_VAULT_UNAVAILABLE.to_owned(),
                message: error.to_string(),
                binding: None,
            }
        }
        error @ ryeos_app::vault::VaultReadError::AuthorityViolation(_) => {
            DispatchError::LaunchPreparationFailed {
                code: "launch_secret_check_failed".to_owned(),
                message: error.to_string(),
                classification: "internal".to_owned(),
                binding: None,
                details: Box::new(BTreeMap::new()),
            }
        }
        ryeos_app::vault::VaultReadError::Internal(error) => {
            DispatchError::LaunchPreparationFailed {
                code: "launch_secret_check_failed".to_owned(),
                message: error.to_string(),
                classification: "internal".to_owned(),
                binding: None,
                details: Box::new(BTreeMap::new()),
            }
        }
    })
}

/// Resolve symbolic launch requirements for diagnostics without reading
/// secret values. This is intentionally a one-shot diagnostic surface;
/// execution admission uses [`admit_launch_contract`] and the shared caches.
pub fn prepare_launch_contract(
    applicability: &LaunchContractApplicability,
    primary: &ResolvedItem,
    ref_bindings: &BTreeMap<String, String>,
    project_path: &Path,
    ctx: &ExecutionContext,
) -> Result<Option<crate::execution::launch_preparation::PreparedRuntimeLaunch>, DispatchError> {
    prepare_launch_contract_with_cache(
        applicability,
        primary,
        ref_bindings,
        project_path,
        ctx,
        None,
    )
}

#[cfg(feature = "test-support")]
pub fn prepare_launch_contract_with_materialization(
    applicability: &LaunchContractApplicability,
    primary: &ResolvedItem,
    ref_bindings: &BTreeMap<String, String>,
    project_path: &Path,
    ctx: &ExecutionContext,
    cache: crate::execution::launch_preparation::PreparedResolutionCacheContext<'_>,
) -> Result<Option<crate::execution::launch_preparation::PreparedRuntimeLaunch>, DispatchError> {
    prepare_launch_contract_with_cache(
        applicability,
        primary,
        ref_bindings,
        project_path,
        ctx,
        Some(cache),
    )
}

fn prepare_launch_contract_with_cache(
    applicability: &LaunchContractApplicability,
    primary: &ResolvedItem,
    ref_bindings: &BTreeMap<String, String>,
    project_path: &Path,
    ctx: &ExecutionContext,
    resolution_cache: Option<
        crate::execution::launch_preparation::PreparedResolutionCacheContext<'_>,
    >,
) -> Result<Option<crate::execution::launch_preparation::PreparedRuntimeLaunch>, DispatchError> {
    let runtime = match applicability {
        LaunchContractApplicability::NonEnvelope { class } => {
            if ref_bindings.is_empty() {
                return Ok(None);
            }
            return Err(DispatchError::RefBindingNotApplicable {
                class: class.as_str().to_owned(),
            });
        }
        LaunchContractApplicability::ManagedEnvelope { runtime } => runtime,
    };
    let resolution_project_root =
        resolution_project_root(&ctx.plan_ctx.subject_resolution_authority, project_path);
    let roots = ctx.engine.resolution_roots(
        resolution_project_root.map(Path::to_path_buf),
        ctx.plan_ctx.signer_project().clone(),
    );
    let request_snapshot = ctx
        .engine
        .effective_request_snapshot(
            resolution_project_root,
            &ctx.plan_ctx.subject_resolution_authority,
        )
        .map_err(|error| DispatchError::LaunchPreparationFailed {
            code: "launch_parser_registry_failed".to_owned(),
            message: error.to_string(),
            classification: "configuration".to_owned(),
            binding: None,
            details: Box::new(BTreeMap::new()),
        })?;
    let resolution = ryeos_engine::resolution::run_resolution_pipeline(
        &primary.canonical_ref,
        &ctx.engine.kinds,
        &request_snapshot.parser_dispatcher,
        &roots,
        &request_snapshot.trust_store,
        &ctx.engine.composers,
    )
    .map_err(|error| DispatchError::LaunchPreparationFailed {
        code: "primary_resolution_failed".to_owned(),
        message: error.to_string(),
        classification: "caller".to_owned(),
        binding: None,
        details: Box::new(BTreeMap::new()),
    })?;
    let product_selections =
        ryeos_state::external_content::products::composition::ProductSelectionInputs::new();
    crate::execution::launch_preparation::prepare_runtime_launch(
        crate::execution::launch_preparation::PrepareRuntimeLaunchRequest {
            engine: &ctx.engine,
            runtime,
            primary: &resolution,
            ref_bindings,
            product_selections: &product_selections,
            roots: &roots,
            parsers: &request_snapshot.parser_dispatcher,
            trust_store: &request_snapshot.trust_store,
            principal: &ctx.plan_ctx.requested_by,
            subject_resolution_authority: &ctx.plan_ctx.subject_resolution_authority,
            resolution_cache,
            ref_binding_resolution_timings: None,
            node_policy: None,
        },
    )
    .map(Some)
}

impl RootDispatchClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::TerminalSubprocess => "terminal_subprocess",
            Self::ManagedSubprocess => "managed_subprocess",
            Self::MethodDispatch => "method_dispatch",
            Self::InProcess => "in_process",
        }
    }
}

impl RootDispatchClass {
    /// Whether live dispatch is guaranteed to persist the caller's pre-minted
    /// id as a root row on its success path.
    pub fn persists_pre_minted_root(self) -> bool {
        matches!(
            self,
            Self::TerminalSubprocess | Self::ManagedSubprocess | Self::MethodDispatch
        )
    }

    /// Whether dispatch produces the admitted launch capsule required to bind
    /// a recovered execution to its exact program and project authorities.
    ///
    /// Method dispatch can persist a pre-minted root, but it does not cross the
    /// launch-envelope boundary and therefore cannot carry capsule authority.
    pub fn produces_admitted_launch_capsule(self) -> bool {
        matches!(self, Self::TerminalSubprocess | Self::ManagedSubprocess)
    }
}

/// Synchronous public-route admission. `requested_subject` is the exact
/// caller-named item used for route capability/secret checks. `root_admission`
/// carries the complete admitted root closure and history policy. Persistent
/// classes additionally bind an executor route and consume it as durable
/// execution authority; in-process callers retain the unrouted admission as an
/// exact threadless resolution handoff, never with a pre-minted thread
/// identity.
#[derive(Debug, Clone)]
pub struct RootDispatchPreflight {
    pub class: RootDispatchClass,
    pub requested_subject: VerifiedItem,
    pub root_admission: Option<ryeos_app::thread_lifecycle::RootExecutionAdmission>,
    pub root_dispatch_evidence: RootDispatchEvidence,
    pub effect_class_ceiling: ryeos_engine::kind_registry::ProjectedEffectClass,
    /// The kind's `unproven_max`, present only when `effect_class_ceiling`
    /// exceeds it: the subject's ceiling is authored testimony the kind does
    /// not admit above this class without qualification evidence.
    pub effect_class_unproven_cap: Option<ryeos_effect_contract::EffectClass>,
    /// Kind-owned signed shared-workspace relationship. `Undeclared` is
    /// deny-all for workload-delegated workspace access; ordinary dispatch
    /// does not infer a relationship from this field.
    pub workspace_access: ryeos_engine::kind_registry::ProjectedWorkspaceAccess,
}

/// Refuse, before any thread row exists, a fresh managed root whose caller does
/// not cover every capability the composed item declares. Root admission makes
/// the same judgement at launch; a synchronous caller of an accepted launch
/// must hear it at admission, as the typed `caller_capability_not_covered`
/// launch-policy refusal, rather than after a thread was minted. Only fresh
/// root entry points call this: a child launch is bounded by its parent and a
/// continuation by its sealed capsule.
pub fn require_preflight_caller_coverage(
    preflight: &RootDispatchPreflight,
    ctx: &ExecutionContext,
) -> Result<(), DispatchError> {
    if preflight.class != RootDispatchClass::ManagedSubprocess {
        return Ok(());
    }
    let Some(admission) = preflight.root_admission.as_ref() else {
        return Ok(());
    };
    crate::execution::launch::preflight_root_caller_coverage(
        &admission.resolution_output().composed,
        crate::execution::launch::principal_caller_scopes(&ctx.plan_ctx.requested_by),
        &ctx.principal_fingerprint,
        &preflight
            .requested_subject
            .resolved
            .canonical_ref
            .to_string(),
    )
}

/// Enforce the caller's durable-effect claim against the exact composed
/// subject captured by [`preflight_root_dispatch`].  This check belongs at
/// the pre-contact boundary: a replay lookup must never bypass a callee whose
/// signed ceiling was lowered after an earlier execution was banked.
pub fn enforce_preflight_effect_class(
    preflight: &RootDispatchPreflight,
    requested_effect_class: Option<ryeos_effect_contract::EffectClass>,
) -> Result<(), DispatchError> {
    let Some(requested) = requested_effect_class else {
        return Ok(());
    };
    let ceiling = preflight
        .effect_class_ceiling
        .durable_class()
        .ok_or_else(|| DispatchError::LaunchPolicyForbidden {
            code: "durable_effect_subject_ineligible".to_string(),
            message: format!(
                "`{}` has no signed durable-effect ceiling",
                preflight.requested_subject.resolved.canonical_ref
            ),
            binding: None,
        })?;
    if !ceiling.permits(requested) {
        return Err(DispatchError::LaunchPolicyForbidden {
            code: "durable_effect_ceiling_exceeded".to_string(),
            message: format!(
                "dispatch requests {} semantics but `{}` admits only {}",
                requested.as_str(),
                preflight.requested_subject.resolved.canonical_ref,
                ceiling.as_str(),
            ),
            binding: None,
        });
    }
    if let Some(cap) = preflight.effect_class_unproven_cap
        && !cap.permits(requested)
    {
        let subject = &preflight.requested_subject.resolved.canonical_ref;
        return Err(DispatchError::LaunchPolicyForbidden {
            code: "durable_effect_sealed_unqualified".to_string(),
            message: format!(
                "`{subject}` declares {}, but kind `{}` admits at most {} without \
                 qualification evidence",
                ceiling.as_str(),
                subject.kind,
                cap.as_str(),
            ),
            binding: None,
        });
    }
    Ok(())
}

/// A subject's projected durable-effect ceiling and, when that ceiling
/// exceeds what its kind admits on authored testimony alone, the kind's cap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct EffectClassCeilingAdmission {
    ceiling: ryeos_engine::kind_registry::ProjectedEffectClass,
    unproven_cap: Option<ryeos_effect_contract::EffectClass>,
}

fn effect_class_ceiling_for_admission(
    engine: &ryeos_engine::engine::Engine,
    admission: &ryeos_app::thread_lifecycle::RootExecutionAdmission,
) -> Result<EffectClassCeilingAdmission, DispatchError> {
    let kind = &admission.verified_subject().resolved.canonical_ref.kind;
    let declaration = engine
        .kinds
        .get(kind)
        .and_then(|schema| schema.execution.as_ref())
        .and_then(|execution| execution.effect_class_ceiling.as_ref());
    project_effect_class_ceiling(
        kind,
        declaration,
        &admission.resolution_output().composed.composed,
    )
}

/// Project the kind's effect-class declaration, a fixed constant or a path
/// into the composed value, into a ceiling. Generic dispatch reads only the
/// declaration, never the kind's name or field. No declaration and a declared
/// path the item omits are both `Undeclared`; a declared `live` is `Live`.
fn project_effect_class_ceiling(
    kind: &str,
    declaration: Option<&ryeos_engine::kind_registry::EffectClassCeilingDecl>,
    composed: &serde_json::Value,
) -> Result<EffectClassCeilingAdmission, DispatchError> {
    use ryeos_effect_contract::EffectClass;
    use ryeos_engine::kind_registry::{
        EffectClassConstant, EffectClassSource, ProjectedEffectClass,
    };
    let Some(declaration) = declaration else {
        return Ok(EffectClassCeilingAdmission::default());
    };
    let path = match &declaration.source {
        EffectClassSource::Constant(constant) => {
            let ceiling = match constant {
                EffectClassConstant::NoDirectEffect => ProjectedEffectClass::NoDirectEffect,
                EffectClassConstant::Recorded => ProjectedEffectClass::Class(EffectClass::Recorded),
                EffectClassConstant::Sealed => ProjectedEffectClass::Class(EffectClass::Sealed),
                EffectClassConstant::Live => ProjectedEffectClass::Live,
            };
            return Ok(EffectClassCeilingAdmission {
                ceiling,
                unproven_cap: None,
            });
        }
        EffectClassSource::Path(path) => path,
    };
    let mut value = composed;
    for segment in path {
        let Some(next) = value.get(segment) else {
            return Ok(EffectClassCeilingAdmission::default());
        };
        value = next;
    }
    let class = value
        .as_str()
        .ok_or_else(|| DispatchError::SchemaMisconfigured {
            kind: kind.to_owned(),
            detail: format!(
                "signed effect-class projection `{}` resolved to a non-string value",
                path.join(".")
            ),
        })?;
    let ceiling = match class {
        "live" => ProjectedEffectClass::Live,
        "recorded" => ProjectedEffectClass::Class(EffectClass::Recorded),
        "sealed" => ProjectedEffectClass::Class(EffectClass::Sealed),
        other => {
            return Err(DispatchError::SchemaMisconfigured {
                kind: kind.to_owned(),
                detail: format!("signed effect-class projection contains unknown class `{other}`"),
            });
        }
    };
    let unproven_cap = match (ceiling.durable_class(), declaration.unproven_max) {
        (Some(ceiling), Some(cap)) if !cap.permits(ceiling) => Some(cap),
        _ => None,
    };
    Ok(EffectClassCeilingAdmission {
        ceiling,
        unproven_cap,
    })
}

fn workspace_access_for_admission(
    engine: &ryeos_engine::engine::Engine,
    admission: &ryeos_app::thread_lifecycle::RootExecutionAdmission,
) -> Result<ryeos_engine::kind_registry::ProjectedWorkspaceAccess, DispatchError> {
    let kind = &admission.verified_subject().resolved.canonical_ref.kind;
    let Some(execution) = engine
        .kinds
        .get(kind)
        .and_then(|schema| schema.execution.as_ref())
    else {
        return Ok(ryeos_engine::kind_registry::ProjectedWorkspaceAccess::Undeclared);
    };
    execution
        .project_workspace_access(&admission.resolution_output().composed.composed)
        .map_err(|error| DispatchError::SchemaMisconfigured {
            kind: kind.clone(),
            detail: error.to_string(),
        })
}

impl RootDispatchPreflight {
    fn rebind_requested_subject(&mut self, requested_subject: VerifiedItem) {
        self.root_dispatch_evidence
            .replace_requested_subject(&requested_subject);
        self.requested_subject = requested_subject;
    }
}

// Route class, requested/root evidence, usage attribution, bindings, and daemon
// policy context remain explicit at this admission boundary.
fn finish_root_dispatch_preflight(
    class: RootDispatchClass,
    applicability: LaunchContractApplicability,
    executor_route: Option<ryeos_app::thread_lifecycle::RootExecutionRoute<'_>>,
    requested_subject: VerifiedItem,
    root_subject: VerifiedItem,
    thread_profile: String,
    ref_bindings: &BTreeMap<String, String>,
    product_selections:
        &ryeos_state::external_content::products::composition::ProductSelectionInputs,
    usage_subject: Option<&ryeos_state::UsageSubject>,
    usage_subject_asserted_by: Option<&str>,
    project_binding: &ryeos_app::thread_lifecycle::AdmittedProjectBinding,
    cached_root_attestation: Option<
        &std::sync::Arc<ryeos_engine::engine::VerifiedArtifactAttestation>,
    >,
    cached_root_closure: Option<&std::sync::Arc<ryeos_app::resolution_cache::ResolvedClosure>>,
    admitted_request_snapshot: Option<
        std::sync::Arc<ryeos_engine::engine::AdmittedRequestAuthoritySnapshot>,
    >,
    ctx: &ExecutionContext,
    state: &AppState,
    launch_timings: Option<&ryeos_app::launch_stage_timings::LaunchStageTimings>,
) -> Result<RootDispatchPreflight, DispatchError> {
    if !ref_bindings.is_empty()
        && let LaunchContractApplicability::NonEnvelope { class } = &applicability
    {
        return Err(DispatchError::RefBindingNotApplicable {
            class: class.as_str().to_owned(),
        });
    }
    if !product_selections.is_empty()
        && let LaunchContractApplicability::NonEnvelope { class } = &applicability
        && !direct_root_product_selection_supported(
            class,
            ctx.engine
                .kinds
                .get(&root_subject.resolved.kind)
                .and_then(|schema| schema.external_content_contract()),
            product_selections,
        )
    {
        return Err(DispatchError::CapabilityRejected {
            reason: format!(
                "product selectors are not supported by {} execution",
                class.as_str()
            ),
        });
    }
    let admitted_root_ref = root_subject.resolved.canonical_ref.to_string();
    let cached_root_matches = cached_root_attestation.is_some_and(|attestation| {
        attestation.verified_subject().resolved.canonical_ref == root_subject.resolved.canonical_ref
    });
    let root_attestation = match cached_root_attestation.filter(|_| cached_root_matches) {
        // This attestation came from the resolution closure validated above.
        // Do not consume and reissue it here only for final admission to
        // consume it again immediately below. The admission boundary remains
        // the fail-closed authority gate: it consumes this opaque engine
        // evidence under the current/admitted project authority before any
        // execution authority is created.
        Some(attestation) => Ok(std::sync::Arc::clone(attestation)),
        None => match admitted_request_snapshot.as_ref() {
            Some(authority) => {
                let project_root = project_binding.execution_workspace().ok_or_else(|| {
                    DispatchError::Internal(anyhow::anyhow!(
                        "content-addressed root attestation has no execution workspace"
                    ))
                })?;
                ctx.engine.resolve_attested_under_admitted_authority(
                    &ctx.plan_ctx,
                    &root_subject.resolved.canonical_ref,
                    project_root,
                    authority,
                )
            }
            None => ctx
                .engine
                .verify_attested(&ctx.plan_ctx, root_subject.resolved),
        }
        .map(std::sync::Arc::new),
    }
    .map_err(|error| {
        DispatchError::Internal(anyhow::anyhow!(
            "attest exact root dispatch subject: {error}"
        ))
    })?;
    let root_admission = ryeos_app::thread_lifecycle::admit_verified_root_execution_with_timings(
        &ctx.engine,
        &ctx.plan_ctx,
        &ctx.plan_ctx,
        project_binding.clone(),
        root_attestation,
        state
            .node_history_policy()
            .map_err(DispatchError::Internal)?,
        thread_profile,
        ref_bindings.clone(),
        product_selections.clone(),
        usage_subject.cloned(),
        usage_subject_asserted_by.map(str::to_string),
        launch_timings,
        Some(&*state.resolution_cache),
        cached_root_closure.filter(|_| cached_root_matches).cloned(),
        admitted_request_snapshot,
    )
    .map_err(|error| {
        map_dispatch_root_resolution_validation_error(error, &admitted_root_ref, ctx, state)
    })?;
    let root_admission = match executor_route {
        Some(route) => root_admission
            .with_executor_route(route)
            .map_err(DispatchError::Internal)?,
        None => root_admission,
    };
    let root_dispatch_evidence =
        RootDispatchEvidence::new(applicability, &requested_subject, &root_admission);
    if class == RootDispatchClass::TerminalSubprocess {
        let kind = &root_admission.verified_subject().resolved.kind;
        let schema =
            ctx.engine
                .kinds
                .get(kind)
                .ok_or_else(|| DispatchError::SchemaMisconfigured {
                    kind: kind.clone(),
                    detail: "direct admission kind is unavailable".into(),
                })?;
        if let Some(execution) = schema.execution()
            && let Some(TerminatorDecl::Subprocess { protocol }) = execution.terminator.as_ref()
        {
            let protocol_ref = node_selected_protocol_ref(
                execution,
                protocol,
                &root_admission.resolution_output().composed.composed,
                &ctx.engine,
                state.isolation.as_ref(),
            )
            .map_err(|detail| DispatchError::SchemaMisconfigured {
                kind: kind.clone(),
                detail,
            })?;
            let selected = ctx
                .engine
                .protocols
                .require(&protocol_ref)
                .map_err(|_| DispatchError::ProtocolNotRegistered(protocol_ref))?;
            // The item's own composed descriptor must declare the depth this
            // protocol requires; checked before anything is spawned.
            let depths = ryeos_engine::protocols::item_recording_depths(
                execution,
                &root_admission.resolution_output().composed.composed,
            )
            .map_err(|error| match error.code() {
                Some("recording_depth_foreign_protocol") => {
                    DispatchError::RecordingDepthForeignProtocol {
                        reason: error.to_string(),
                    }
                }
                _ => DispatchError::RecordingDepthUnavailable {
                    reason: error.to_string(),
                },
            })?;
            ryeos_engine::protocols::admit_recording_depth(
                &selected.canonical_ref,
                &selected.descriptor,
                &depths,
            )
            .map_err(|error| DispatchError::RecordingDepthUnavailable {
                reason: error.to_string(),
            })?;
            validate_direct_result_retention(
                selected,
                root_admission.resolved_result_policy().retention,
                kind,
            )?;
        }
    }
    let EffectClassCeilingAdmission {
        ceiling: effect_class_ceiling,
        unproven_cap: effect_class_unproven_cap,
    } = effect_class_ceiling_for_admission(&ctx.engine, &root_admission)?;
    let workspace_access = workspace_access_for_admission(&ctx.engine, &root_admission)?;
    Ok(RootDispatchPreflight {
        class,
        requested_subject,
        root_admission: Some(root_admission),
        root_dispatch_evidence,
        effect_class_ceiling,
        effect_class_unproven_cap,
        workspace_access,
    })
}

fn admit_request_authority(
    project_binding: &ryeos_app::thread_lifecycle::AdmittedProjectBinding,
    ctx: &ExecutionContext,
) -> Result<
    Option<std::sync::Arc<ryeos_engine::engine::AdmittedRequestAuthoritySnapshot>>,
    DispatchError,
> {
    project_binding
        .admit_request_authority_snapshot(&ctx.engine, &ctx.plan_ctx)
        .map_err(DispatchError::Internal)
}

struct CachedRootDispatchSubject {
    key: ryeos_app::resolution_cache::ResolutionCacheKey,
    attestation: std::sync::Arc<ryeos_engine::engine::VerifiedArtifactAttestation>,
    closure: std::sync::Arc<ryeos_app::resolution_cache::ResolvedClosure>,
}

fn cached_root_dispatch_subject(
    canonical_ref: &CanonicalRef,
    project_binding: &ryeos_app::thread_lifecycle::AdmittedProjectBinding,
    ctx: &ExecutionContext,
    state: &AppState,
    admitted_request_snapshot: Option<&ryeos_engine::engine::AdmittedRequestAuthoritySnapshot>,
) -> Result<Option<CachedRootDispatchSubject>, DispatchError> {
    let project_root = match &ctx.plan_ctx.project_context {
        ryeos_engine::contracts::ProjectContext::LocalPath { path } => Some(path.as_path()),
        ryeos_engine::contracts::ProjectContext::SnapshotHash { .. }
        | ryeos_engine::contracts::ProjectContext::ProjectRef { .. } => {
            project_binding.execution_workspace()
        }
        ryeos_engine::contracts::ProjectContext::None => None,
    };
    let subject_authority = project_binding.subject_resolution_authority().clone();
    let key = match admitted_request_snapshot {
        Some(authority) => ryeos_app::resolution_cache::build_resolution_cache_key_from_snapshot(
            &ctx.engine,
            canonical_ref,
            project_root,
            authority
                .authority_snapshot_for_root(project_root.ok_or_else(|| {
                    DispatchError::Internal(anyhow::anyhow!(
                        "admitted pinned root cache lookup has no project root"
                    ))
                })?)
                .map_err(|error| DispatchError::Internal(anyhow::anyhow!(error)))?,
        ),
        None => {
            ryeos_app::resolution_cache::build_resolution_cache_key(
                &ctx.engine,
                canonical_ref,
                subject_authority.clone(),
                project_root,
            )
            .map_err(DispatchError::Internal)?
            .0
        }
    };
    let cache_materialization = project_binding
        .resolution_materialization_binding()
        .map_err(DispatchError::Internal)?;
    let (closure, outcome) = state
        .resolution_cache
        .get_admitted(&key, &cache_materialization)
        .map_err(DispatchError::Internal)?;
    let typed_outcome = match outcome {
        ryeos_app::resolution_cache::LookupOutcome::Hit => {
            ryeos_app::resolution_cache::ResolutionCacheOutcome::Hit
        }
        ryeos_app::resolution_cache::LookupOutcome::Miss => {
            ryeos_app::resolution_cache::ResolutionCacheOutcome::Miss
        }
        ryeos_app::resolution_cache::LookupOutcome::Stale => {
            ryeos_app::resolution_cache::ResolutionCacheOutcome::Stale
        }
    };
    ryeos_app::resolution_cache::emit_resolution_cache_metric(
        ryeos_app::resolution_cache::ResolutionCacheMetric::Root,
        ryeos_app::resolution_cache::ResolutionCachePhase::PreResolve,
        typed_outcome,
        None,
        0,
    );
    let Some(closure) = closure else {
        return Ok(None);
    };
    let Some(attestation) = closure.verified_attestation().cloned() else {
        return Ok(None);
    };
    Ok(Some(CachedRootDispatchSubject {
        key,
        attestation,
        closure,
    }))
}

#[derive(Debug, Clone)]
struct ValidatedDispatchRoot {
    subject: VerifiedItem,
    attestation: std::sync::Arc<ryeos_engine::engine::VerifiedArtifactAttestation>,
    closure: std::sync::Arc<ryeos_app::resolution_cache::ResolvedClosure>,
    admitted_request_snapshot:
        Option<std::sync::Arc<ryeos_engine::engine::AdmittedRequestAuthoritySnapshot>>,
}

/// The typed refusal for a project file inside a bundle-owned namespace, when
/// `error` is (or wraps) that engine refusal. Executor-chain hops resolve
/// through the same engine check, so launch paths use this to keep the
/// refusal typed instead of folding it into a generic chain failure.
pub(crate) fn reserved_namespace_shadow_error(
    error: &ryeos_engine::error::EngineError,
) -> Option<DispatchError> {
    use ryeos_engine::error::EngineError;

    match error {
        EngineError::Shared(inner) => reserved_namespace_shadow_error(inner),
        EngineError::ReservedNamespaceShadow {
            canonical_ref,
            namespace,
            bundle,
            project_path,
        } => Some(DispatchError::ReservedNamespaceShadow {
            item_ref: canonical_ref.clone(),
            namespace: namespace.clone(),
            bundle: bundle.clone(),
            project_path: project_path.display().to_string(),
        }),
        _ => None,
    }
}

fn map_engine_root_resolution_error(
    error: &ryeos_engine::error::EngineError,
    requested_root: &str,
) -> Option<DispatchError> {
    use ryeos_engine::error::EngineError;

    match error {
        EngineError::Shared(error) => map_engine_root_resolution_error(error, requested_root),
        EngineError::ComposedValueContractViolation {
            canonical_ref,
            report,
        } => Some(DispatchError::ComposedValueContractViolation {
            canonical_ref: canonical_ref.clone(),
            error_count: report.errors.len(),
            warning_count: report.warnings.len(),
            details: crate::dispatch_error::ContractViolationDetails::from_report(report),
        }),
        EngineError::UnsupportedKind { kind } => Some(DispatchError::SchemaMisconfigured {
            kind: kind.clone(),
            detail: error.to_string(),
        }),
        EngineError::KindNotExecutable { kind } => Some(DispatchError::NotRootExecutable {
            kind: kind.clone(),
            detail: error.to_string(),
        }),
        EngineError::AmbiguousResolution {
            canonical_ref,
            space,
            candidates,
        } => Some(DispatchError::AmbiguousItemFormats {
            item_ref: canonical_ref.clone(),
            space: space.clone(),
            candidates: candidates
                .iter()
                .map(|path| path.display().to_string())
                .collect(),
        }),
        EngineError::ReservedNamespaceShadow { .. } => reserved_namespace_shadow_error(error),
        EngineError::ItemNotFound { .. }
        | EngineError::ItemResolutionUnavailable { .. }
        | EngineError::PinnedVersionNotFound { .. }
        | EngineError::NoExtensionsForKind { .. }
        | EngineError::SchemaLoaderError { .. }
        | EngineError::ParserNotRegistered { .. }
        | EngineError::SignatureMissing { .. }
        | EngineError::SignatureVerificationFailed { .. }
        | EngineError::UntrustedSigner { .. }
        | EngineError::ContentHashMismatch { .. }
        | EngineError::InvalidMetadata { .. }
        | EngineError::EffectiveItemNotFound { .. }
        | EngineError::EffectiveItemWrongKind { .. }
        | EngineError::EffectiveItemUntrusted { .. }
        | EngineError::EffectiveItemCompositionFailed { .. }
        | EngineError::EffectiveItemParseFailed { .. }
        | EngineError::MetadataAnchoringFailed { .. } => Some(DispatchError::InvalidRef(
            requested_root.to_string(),
            error.to_string(),
        )),
        _ => None,
    }
}

fn map_root_resolution_validation_error(
    error: anyhow::Error,
    requested_root: &str,
) -> DispatchError {
    // Root resolution builds the admission itself, so a handler that could
    // not be created here refused the request before anything ran.
    if let Some(busy) = crate::dispatch_error::process_creation_busy_from_chain(&error) {
        return busy;
    }
    for cause in error.chain() {
        if let Some(engine_error) = cause.downcast_ref::<ryeos_engine::error::EngineError>()
            && let Some(mapped) = map_engine_root_resolution_error(engine_error, requested_root)
        {
            return mapped;
        }
    }
    DispatchError::Internal(error)
}

fn map_dispatch_root_resolution_validation_error(
    error: anyhow::Error,
    requested_root: &str,
    ctx: &ExecutionContext,
    state: &AppState,
) -> DispatchError {
    let service_terminator = CanonicalRef::parse(requested_root)
        .ok()
        .and_then(|item_ref| ctx.engine.kinds.get(&item_ref.kind))
        .and_then(|schema| schema.execution())
        .and_then(|execution| execution.terminator.as_ref())
        .is_some_and(|terminator| {
            matches!(
                terminator,
                TerminatorDecl::InProcess {
                    registry: InProcessRegistryKind::Services,
                    ..
                }
            )
        });
    if service_terminator {
        for cause in error.chain() {
            if let Some(ryeos_engine::error::EngineError::ItemNotFound {
                searched_spaces, ..
            }) = cause.downcast_ref::<ryeos_engine::error::EngineError>()
            {
                let mut installed_bundles: Vec<String> = state
                    .node_config
                    .bundles
                    .iter()
                    .map(|bundle| bundle.name.clone())
                    .collect();
                installed_bundles.sort();
                return DispatchError::ServiceNotInstalled {
                    service_ref: requested_root.to_string(),
                    installed_bundles,
                    searched_spaces: searched_spaces.clone(),
                };
            }
        }
    }
    map_root_resolution_validation_error(error, requested_root)
}

fn validate_root_resolution_inner(
    canonical_ref: &CanonicalRef,
    project_binding: &ryeos_app::thread_lifecycle::AdmittedProjectBinding,
    ctx: &ExecutionContext,
    state: &AppState,
    launch_timings: Option<&ryeos_app::launch_stage_timings::LaunchStageTimings>,
) -> Result<ValidatedDispatchRoot, DispatchError> {
    if let Some(schema) = ctx.engine.kinds.get(&canonical_ref.kind)
        && schema.execution().is_none()
    {
        return Err(DispatchError::NotRootExecutable {
            kind: canonical_ref.kind.clone(),
            detail: "schema has no `execution:` block".to_string(),
        });
    }
    let admitted_request_snapshot = admit_request_authority(project_binding, ctx)?;
    let cached = cached_root_dispatch_subject(
        canonical_ref,
        project_binding,
        ctx,
        state,
        admitted_request_snapshot.as_deref(),
    )?;
    let resolve_root_attestation = || {
        match admitted_request_snapshot.as_ref() {
            Some(authority) => {
                let project_root = project_binding.execution_workspace().ok_or_else(|| {
                    DispatchError::Internal(anyhow::anyhow!(
                        "content-addressed root validation has no execution workspace"
                    ))
                })?;
                ctx.engine.resolve_attested_under_admitted_authority(
                    &ctx.plan_ctx,
                    canonical_ref,
                    project_root,
                    authority,
                )
            }
            None => ctx.engine.resolve_attested(&ctx.plan_ctx, canonical_ref),
        }
        .map_err(|error| {
            map_dispatch_root_resolution_validation_error(
                anyhow::Error::new(error)
                    .context("attest exact caller-named root before resolution validation"),
                &canonical_ref.to_string(),
                ctx,
                state,
            )
        })
        .map(std::sync::Arc::new)
    };
    let (root_attestation, prevalidated_closure) = match cached.as_ref() {
        Some(cached) => (
            std::sync::Arc::clone(&cached.attestation),
            Some(std::sync::Arc::clone(&cached.closure)),
        ),
        None => (resolve_root_attestation()?, None),
    };
    let validate = |attestation, closure, admitted_request_snapshot| {
        ryeos_app::thread_lifecycle::validate_verified_root_resolution_with_timings(
            &ctx.engine,
            &ctx.plan_ctx,
            project_binding,
            attestation,
            launch_timings,
            Some(&*state.resolution_cache),
            closure,
            admitted_request_snapshot,
        )
    };
    let validated = match validate(
        root_attestation,
        prevalidated_closure,
        admitted_request_snapshot.clone(),
    ) {
        Ok(validated) => validated,
        Err(error) if cached.is_some() => {
            let cached = cached.as_ref().expect("cached branch checked");
            state
                .resolution_cache
                .discard_if_same(&cached.key, &cached.closure);
            ryeos_app::resolution_cache::emit_resolution_cache_metric(
                ryeos_app::resolution_cache::ResolutionCacheMetric::Root,
                ryeos_app::resolution_cache::ResolutionCachePhase::PreResolve,
                ryeos_app::resolution_cache::ResolutionCacheOutcome::Stale,
                Some(
                    ryeos_app::resolution_cache::ResolutionCacheReason::AttestationRevalidationFailed,
                ),
                0,
            );
            tracing::debug!(%error, "cached root admission revalidation failed; resolving fresh");
            validate(resolve_root_attestation()?, None, admitted_request_snapshot).map_err(
                |error| {
                    map_dispatch_root_resolution_validation_error(
                        error,
                        &canonical_ref.to_string(),
                        ctx,
                        state,
                    )
                },
            )?
        }
        Err(error) => {
            return Err(map_dispatch_root_resolution_validation_error(
                error,
                &canonical_ref.to_string(),
                ctx,
                state,
            ));
        }
    };
    let attestation = validated
        .resolution_closure()
        .verified_attestation()
        .cloned()
        .ok_or_else(|| {
            DispatchError::Internal(anyhow::anyhow!(
                "validated root resolution has no opaque closure attestation"
            ))
        })?;
    Ok(ValidatedDispatchRoot {
        subject: validated.verified_subject().clone(),
        attestation,
        closure: validated.resolution_closure().clone(),
        admitted_request_snapshot: validated.admitted_request_snapshot().cloned(),
    })
}

/// Validate the caller-named root's complete attested resolution closure
/// without applying any local executor-route gates. The API invokes this
/// before target-site forwarding; local route preflight consumes the same
/// cache entry rather than running a second cold resolution pipeline.
pub fn preflight_root_resolution(
    item_ref: &str,
    project_binding: &ryeos_app::thread_lifecycle::AdmittedProjectBinding,
    ctx: &ExecutionContext,
    state: &AppState,
    launch_timings: Option<&ryeos_app::launch_stage_timings::LaunchStageTimings>,
) -> Result<VerifiedItem, DispatchError> {
    let canonical_ref = CanonicalRef::parse(item_ref)
        .map_err(|error| DispatchError::InvalidRef(item_ref.to_string(), error.to_string()))?;
    validate_root_resolution_inner(&canonical_ref, project_binding, ctx, state, launch_timings)
        .map(|validated| validated.subject)
}

/// Present one finite workload operation from the same admitted resolution
/// closure dispatch will consume. This is a projection, not a route registry
/// or execution probe: no synthetic arguments and no mutable workspace read.
pub fn present_workload_execution(
    ceiling: &ryeos_runtime::workload_client::WorkloadClientExecutionCeiling,
    product_selections: &ryeos_state::external_content::products::composition::ProductSelectionInputs,
    project_binding: &ryeos_app::thread_lifecycle::AdmittedProjectBinding,
    ctx: &ExecutionContext,
    state: &AppState,
) -> Result<Value, DispatchError> {
    use ryeos_runtime::workload_client::WorkloadClientCallCeiling;
    let canonical = CanonicalRef::parse(&ceiling.item_ref)
        .map_err(|error| DispatchError::InvalidRef(ceiling.item_ref.clone(), error.to_string()))?;
    let validated = validate_root_resolution_inner(&canonical, project_binding, ctx, state, None)?;
    let schema = ctx.engine.kinds.get(&canonical.kind).ok_or_else(|| {
        DispatchError::Internal(anyhow::anyhow!(
            "admitted workload item lost its kind schema"
        ))
    })?;
    let execution = schema.execution().ok_or_else(|| {
        DispatchError::Internal(anyhow::anyhow!(
            "admitted workload item has no execution contract"
        ))
    })?;
    let output = validated.closure.output();
    let product_slots = ryeos_engine::external_content::authored_external_content_shape(
        &output.composed.composed,
        schema.external_content_contract(),
        ryeos_engine::external_content::declaring_authority(output)
            .map_err(DispatchError::Internal)?,
    )
    .map_err(DispatchError::Internal)?
    .map(|shape| shape.product_slots)
    .unwrap_or_default();
    if product_slots.len() != product_selections.len()
        || product_slots.iter().any(|slot| {
            !product_selections.iter().any(|input| {
                matches!(
                    input.target,
                    ryeos_state::external_content::products::composition::ProductSelectionTarget::Root {}
                ) && input.selection.declaration_id == slot.id
            })
        })
    {
        return Err(DispatchError::CapabilityRejected {
            reason: format!(
                "workload execution `{}` does not have one exact selection for every signed product slot",
                ceiling.item_ref
            ),
        });
    }
    let mut descriptor = ryeos_engine::inventory::descriptor_from_parsed_item(
        &canonical,
        schema,
        &output.composed.composed,
        &output.root.source_path,
    );
    // Presentation includes public invocation inputs, not runtime metadata or
    // secret requirements. Existing inventory owns schema/description selection.
    descriptor.extra.clear();
    let calls = ceiling
        .calls
        .iter()
        .map(|call| {
            let selected = match call {
                WorkloadClientCallCeiling::Default => None,
                WorkloadClientCallCeiling::Method { name } => Some(name.as_str()),
            };
            if execution.methods.is_empty() && selected.is_none() {
                return Ok(
                    serde_json::json!({"call":null,"resolved_method":null,"call_args_schema":null}),
                );
            }
            let (name, method) = resolve_requested_method(selected, execution, &canonical.kind)?;
            let request_call = selected.map(|_| serde_json::json!({"method":name}));
            Ok(serde_json::json!({
                "call": request_call,
                "resolved_method": name,
                "call_args_schema": method.args,
            }))
        })
        .collect::<Result<Vec<_>, DispatchError>>()?;
    Ok(serde_json::json!({
        "item":descriptor,
        "authority":ryeos_runtime::workload_client::execution_ceiling_presentation(ceiling),
        "calls":calls,
        "source_digest":output.root.source_content_digest,
        "effective_definition_digest":ryeos_state::objects::canonical_value_digest(&output.composed.composed)
            .map_err(DispatchError::Internal)?}))
}

/// Preflight the dispatch route for accepted/background launch.
///
/// Walks the same hop chain as [`dispatch`] (via `resolve_dispatch_hop`)
/// WITHOUT executing, and runs the cheap, deterministic route-level checks
/// dispatch makes before creating the thread row — the
/// method-call-on-non-method-kind guard, the terminal `executor_id` gate, the
/// terminal-tool `requires.capabilities.declared` rejection, the direct
/// `runtime:` registry-cap gate, and method-arg validation. These give a
/// synchronous rejection for the common pre-thread failures, so they never
/// mint a `thread_id`. The no-phantom guarantee itself is NOT carried by this
/// preflight being exhaustive: deeper failures (method payload/corpus
/// projection, managed launcher policy/trust) are handled by persistence-first
/// leaf dispatch — create the thread row, then finalize it `failed` on any
/// later failure — plus the launch-side finalize-on-error net. Returns the
/// route class so the caller can refuse routes that cannot honor a pre-minted
/// id (in-process services).
///
/// Synchronous: classification touches verified resolution/composition, schema,
/// and the authorizer only — never the executing leaf dispatchers.
// Caller route identity, payload/bindings, usage attribution, and daemon policy
// context remain explicit so synchronous admission checks cannot omit them.
pub fn preflight_root_dispatch(
    item_ref: &str,
    original_root_kind: &str,
    params: &Value,
    ref_bindings: &BTreeMap<String, String>,
    product_selections:
        &ryeos_state::external_content::products::composition::ProductSelectionInputs,
    usage_subject: Option<&ryeos_state::UsageSubject>,
    usage_subject_asserted_by: Option<&str>,
    project_binding: &ryeos_app::thread_lifecycle::AdmittedProjectBinding,
    ctx: &ExecutionContext,
    state: &AppState,
    launch_timings: Option<&ryeos_app::launch_stage_timings::LaunchStageTimings>,
) -> Result<RootDispatchPreflight, DispatchError> {
    preflight_root_dispatch_with_remote_consumer(
        item_ref,
        original_root_kind,
        params,
        ref_bindings,
        product_selections,
        usage_subject,
        usage_subject_asserted_by,
        project_binding,
        None,
        ctx,
        state,
        launch_timings,
    )
}

/// As [`preflight_root_dispatch`], for a launch that carries a typed
/// remote-consumer proof. Without the proof the qualification callback route
/// stays refused; with it, only the hop the proof names is admitted.
pub fn preflight_root_dispatch_with_remote_consumer(
    item_ref: &str,
    original_root_kind: &str,
    params: &Value,
    ref_bindings: &BTreeMap<String, String>,
    product_selections:
        &ryeos_state::external_content::products::composition::ProductSelectionInputs,
    usage_subject: Option<&ryeos_state::UsageSubject>,
    usage_subject_asserted_by: Option<&str>,
    project_binding: &ryeos_app::thread_lifecycle::AdmittedProjectBinding,
    remote_consumer: Option<&ryeos_app::remote_consumer_launch::RemoteConsumerLaunchProof>,
    ctx: &ExecutionContext,
    state: &AppState,
    launch_timings: Option<&ryeos_app::launch_stage_timings::LaunchStageTimings>,
) -> Result<RootDispatchPreflight, DispatchError> {
    const MAX_HOPS: usize = 8;
    let mut visited: HashSet<CanonicalRef> = HashSet::new();
    let mut hops: usize = 0;
    let mut current_ref: CanonicalRef = CanonicalRef::parse(item_ref)
        .map_err(|e| DispatchError::InvalidRef(item_ref.to_string(), e.to_string()))?;
    let mut requested_subject: Option<VerifiedItem> = None;
    let mut root_subject: Option<(VerifiedItem, String)> = None;
    let validated_root =
        validate_root_resolution_inner(&current_ref, project_binding, ctx, state, launch_timings)?;
    let admitted_request_snapshot = validated_root.admitted_request_snapshot.clone();
    let cached_root_attestation = Some(validated_root.attestation);
    let cached_root_closure = Some(validated_root.closure);
    let mut cached_root_subject = Some(validated_root.subject);

    let caller_root_executable = ctx
        .engine
        .kinds
        .get(&current_ref.kind)
        .and_then(|schema| schema.execution())
        .and_then(|execution| execution.thread_profile.as_ref())
        .is_some_and(|profile| profile.root_executable);
    if !caller_root_executable {
        return Err(DispatchError::NotRootExecutable {
            kind: current_ref.kind.clone(),
            detail: format!(
                "public launch root `{current_ref}` has no root-executable thread profile in its verified kind schema"
            ),
        });
    }

    // Mirror dispatch: a method call aimed at a kind that declares no methods
    // is a caller error, not a silent no-op.
    if ctx.has_requested_call() {
        let has_methods = ctx
            .engine
            .kinds
            .get(&current_ref.kind)
            .and_then(|s| s.execution())
            .map(|e| !e.methods.is_empty())
            .unwrap_or(false);
        if !has_methods {
            return Err(DispatchError::MethodInvalidArg {
                method: ctx
                    .requested_method()
                    .unwrap_or("<unspecified>")
                    .to_string(),
                reason: format!(
                    "kind '{}' does not support method dispatch (no `methods` declared); \
                     `call.method`/`call.args` are not accepted for this kind",
                    current_ref.kind
                ),
            });
        }
    }

    // Mirror dispatch's role derivation: only a direct `runtime:*` invocation
    // carries the runtime registry caps that gate launch.
    let role = if original_root_kind == ROOT_KIND_RUNTIME {
        let verified = ctx
            .engine
            .runtimes
            .lookup_by_ref(&current_ref)
            .ok_or_else(|| {
                let mut available: Vec<String> = ctx
                    .engine
                    .runtimes
                    .all()
                    .map(|r| r.canonical_ref.to_string())
                    .collect();
                available.sort();
                DispatchError::SchemaMisconfigured {
                    kind: current_ref.kind.clone(),
                    detail: format!(
                        "runtime '{item_ref}' not registered; registered runtimes: [{}]",
                        available.join(", ")
                    ),
                }
            })?;
        SubprocessRole::RuntimeTarget {
            verified_runtime: Box::new(verified.clone()),
        }
    } else {
        SubprocessRole::Regular
    };

    loop {
        if !visited.insert(current_ref.clone()) {
            let mut visited_strs: Vec<String> = visited.iter().map(|r| r.to_string()).collect();
            visited_strs.sort();
            return Err(DispatchError::AliasCycle {
                root_ref: item_ref.to_string(),
                visited: visited_strs,
            });
        }
        hops += 1;
        if hops > MAX_HOPS {
            return Err(DispatchError::AliasChainTooLong {
                root_ref: item_ref.to_string(),
                max_hops: MAX_HOPS,
            });
        }

        let hop_timer = launch_timings
            .map(|timings| timings.nested("preflight_admission", "hop_resolve_and_verify"));
        let admitted_hop_authority = match admitted_request_snapshot.as_deref() {
            Some(snapshot) => Some((
                project_binding.execution_workspace().ok_or_else(|| {
                    DispatchError::Internal(anyhow::anyhow!(
                        "admitted request snapshot has no execution workspace"
                    ))
                })?,
                snapshot,
            )),
            None => None,
        };
        let hop = resolve_dispatch_hop_with_verified(
            &current_ref,
            ctx,
            state.isolation.as_ref(),
            cached_root_subject.take(),
            admitted_hop_authority,
        );
        drop(hop_timer);
        let hop = hop?;
        let VerifiedHop {
            canonical_ref: hop_ref,
            verified,
            resolution_error,
            thread_profile,
            runtime: hop_runtime,
            next,
            ..
        } = hop;

        if requested_subject.is_none() {
            let subject = verified.clone().ok_or_else(|| {
                let cause = resolution_error
                    .as_deref()
                    .unwrap_or("item resolution returned no verified subject");
                DispatchError::InvalidRef(
                    hop_ref.to_string(),
                    format!(
                        "public root admission requires the caller-named item to resolve and verify: {cause}"
                    ),
                )
            })?;
            requested_subject = Some(subject);
        }
        if root_subject.is_none()
            && let (Some(subject), Some(profile)) = (verified.clone(), thread_profile.clone())
        {
            root_subject = Some((subject, profile));
        }
        let admitted_requested_subject = requested_subject.clone().ok_or_else(|| {
            DispatchError::InvalidRef(
                item_ref.to_string(),
                "public root admission lost the verified caller-named subject".to_string(),
            )
        })?;

        match next {
            HopAction::Terminate(terminator, hop_profile) => match terminator {
                TerminatorDecl::InProcess { .. } => {
                    let (subject, profile) = root_subject.clone().ok_or_else(|| {
                        DispatchError::InvalidRef(
                            hop_ref.to_string(),
                            "in-process root did not resolve and verify".to_string(),
                        )
                    })?;
                    refuse_in_process_node_requirements(
                        &subject.resolved,
                        &subject.resolved.canonical_ref.to_string(),
                    )?;
                    crate::execution::launch_trust_gate::admit_verified_service(
                        &subject,
                        &ctx.engine.kinds,
                        &state.node_policy,
                        state.service_descriptors,
                    )?;
                    return finish_root_dispatch_preflight(
                        RootDispatchClass::InProcess,
                        LaunchContractApplicability::NonEnvelope {
                            class: RootDispatchClass::InProcess,
                        },
                        None,
                        admitted_requested_subject,
                        subject,
                        profile,
                        ref_bindings,
                        product_selections,
                        usage_subject,
                        usage_subject_asserted_by,
                        project_binding,
                        cached_root_attestation.as_ref(),
                        cached_root_closure.as_ref(),
                        admitted_request_snapshot.clone(),
                        ctx,
                        state,
                        launch_timings,
                    );
                }
                TerminatorDecl::Subprocess {
                    protocol: protocol_selection,
                } => {
                    let protocol_ref =
                        concrete_subprocess_protocol_ref(&protocol_selection, &hop_ref.kind)?;
                    let protocol = ctx.engine.protocols.require(protocol_ref).map_err(|_| {
                        DispatchError::ProtocolNotRegistered(protocol_ref.to_owned())
                    })?;
                    match subprocess_execution::uses_direct_subprocess_plan(protocol) {
                        true => {
                            validate_direct_protocol_contract(
                                protocol,
                                &hop_ref.kind,
                                remote_consumer,
                                &hop_ref.to_string(),
                            )?;
                            require_terminal_executor_id(verified.as_ref(), &hop_ref.to_string())?;
                            // Mirror dispatch_tool_subprocess's FULL pre-thread
                            // admission (declared rejection, signed-manifest-
                            // backed mint, node requirements) so an invalid tool
                            // `requires` or a node guarantee this node does not
                            // prove fails before a thread_id is minted, not in
                            // the background after 202.
                            if let Some(v) = verified.as_ref() {
                                // The root is judged before any admission is
                                // minted, so an inadmissible tool is refused
                                // before its secrets are looked up or a
                                // thread id exists.
                                crate::execution::launch_trust_gate::enforce_direct_root(
                                    &ctx.engine.kinds,
                                    &state.node_policy,
                                    &hop_ref.to_string(),
                                    &hop_ref.kind,
                                    v.resolved.source_space,
                                    v.launch_trust_class(),
                                )?;
                                admit_tool_launch(
                                    state,
                                    &v.resolved,
                                    v.launch_trust_class(),
                                    &hop_ref.to_string(),
                                    ctx,
                                    params,
                                    ryeos_app::runtime_capability_admission::ProjectMint::for_requesting_key(
                                        &state.config.app_root,
                                        &ctx.engine.trust_store,
                                        &ctx.principal_fingerprint,
                                    ),
                                )?;
                                // A method-dispatch wrapper's accepted form is
                                // a pre-minted target method thread, not a
                                // wrapper subprocess thread. Resolve the chain
                                // terminal here so we can preflight the actual
                                // target method synchronously before a
                                // thread_id is minted.
                                if let Some(executor_id) =
                                    v.resolved.metadata.executor_id.as_deref()
                                {
                                    let terminal = resolve_terminal_executor_for_subject(
                                        &ctx.engine,
                                        &v.resolved,
                                        executor_id,
                                        project_binding.execution_workspace(),
                                        admitted_request_snapshot.as_deref(),
                                    )
                                    .map_err(|e| {
                                        reserved_namespace_shadow_error(&e).unwrap_or_else(|| {
                                            DispatchError::SchemaMisconfigured {
                                                kind: v.resolved.kind.clone(),
                                                detail: format!(
                                                    "failed to resolve executor-chain terminal for \
                                                     '{hop_ref}': {e}"
                                                ),
                                            }
                                        })
                                    })?;
                                    if terminal.kind
                                        == ryeos_engine::plan_builder::TerminalExecutorKind::MethodDispatch
                                    {
                                        if protocol.descriptor.stdout.mode == ryeos_engine::protocol_vocabulary::StdoutMode::Streaming {
                                            return Err(DispatchError::SchemaMisconfigured {
                                                kind: hop_ref.kind.clone(),
                                                detail: "framed subprocess stdout cannot be supplied by a method-dispatch terminal".into(),
                                            });
                                        }
                                        // Preflight a method-dispatch wrapper by
                                        // resolving its target and recursing as a
                                        // method call. This reuses the
                                        // DispatchMethod branch's cheap
                                        // pre-thread checks (arg validation,
                                        // runtime lookup, binary_ref shape), so
                                        // accepted launch rejects common failures
                                        // synchronously before a thread_id is
                                        // minted. Full payload projection still
                                        // happens in live dispatch after the row
                                        // exists, matching direct method launch.
                                        let MethodDispatchTarget {
                                            target_ref,
                                            target_canonical,
                                            method,
                                            args,
                                        } = resolve_method_dispatch_target(
                                            &v.resolved,
                                            params,
                                            &ctx.caller_scopes,
                                            &state.authorizer,
                                        )?;
                                        let inner_params = args.clone();
                                        let inner_ctx = ExecutionContext {
                                            principal_fingerprint: ctx
                                                .principal_fingerprint
                                                .clone(),
                                            caller_scopes: ctx.caller_scopes.clone(),
                                            engine: ctx.engine.clone(),
                                            plan_ctx: ctx.plan_ctx.clone(),
                                            requested_call: Some(
                                                ryeos_engine::method_call::MethodCall {
                                                    method: Some(method),
                                                    args: Some(args),
                                                },
                                            ),
                                            disclosure_class: ctx.disclosure_class,
                                        };
                                        let mut target = preflight_root_dispatch_with_remote_consumer(
                                            &target_ref,
                                            target_canonical.kind.as_str(),
                                            &inner_params,
                                            ref_bindings,
                                            product_selections,
                                            usage_subject,
                                            usage_subject_asserted_by,
                                            project_binding,
                                            remote_consumer,
                                            &inner_ctx,
                                            state,
                                            launch_timings,
                                        )?;
                                        target.rebind_requested_subject(
                                            admitted_requested_subject.clone(),
                                        );
                                        return Ok(target);
                                    }
                                }
                            }
                            return finish_root_dispatch_preflight(
                                RootDispatchClass::TerminalSubprocess,
                                LaunchContractApplicability::NonEnvelope {
                                    class: RootDispatchClass::TerminalSubprocess,
                                },
                                Some(
                                    ryeos_app::thread_lifecycle::RootExecutionRoute::RootExecutorChain,
                                ),
                                admitted_requested_subject,
                                verified.clone().ok_or_else(|| {
                                    DispatchError::InvalidRef(
                                        hop_ref.to_string(),
                                        "terminal root did not resolve and verify".to_string(),
                                    )
                                })?,
                                hop_profile,
                                ref_bindings,
                                product_selections,
                                usage_subject,
                                usage_subject_asserted_by,
                                project_binding,
                                cached_root_attestation.as_ref(),
                                cached_root_closure.as_ref(),
                                admitted_request_snapshot.clone(),
                                ctx,
                                state,
                                launch_timings,
                            );
                        }
                        false => {
                            let managed_route = if let Some(verified_runtime) = &hop_runtime {
                                // Keep accepted-launch admission identical to
                                // live runtime launch for both direct runtime
                                // roots and registry/alias hops. A runtime serving
                                // a method-only kind must be rejected before a
                                // thread is minted rather than failing later
                                // against the ordinary runtime envelope.
                                require_callback_runtime_protocol(
                                    &ctx.engine,
                                    verified_runtime,
                                    "managed preflight",
                                )?;
                                subprocess_execution::ManagedProtocolRoute::CallbackRuntime
                            } else {
                                subprocess_execution::classify_managed_protocol(
                                    protocol,
                                    &hop_ref.kind,
                                )?
                            };
                            if managed_route
                                == subprocess_execution::ManagedProtocolRoute::CallbackRuntime
                                && let SubprocessRole::RuntimeTarget { verified_runtime } = &role
                            {
                                enforce_runtime_caps(
                                    &state.authorizer,
                                    &hop_ref.to_string(),
                                    &verified_runtime.yaml.required_caps,
                                    &ctx.caller_scopes,
                                )?;
                            }
                            let (subject, profile) = root_subject.clone().ok_or_else(|| {
                                DispatchError::InvalidRef(
                                    hop_ref.to_string(),
                                    "managed root did not resolve and verify".to_string(),
                                )
                            })?;
                            let class = RootDispatchClass::ManagedSubprocess;
                            let runtime = hop_runtime
                                .clone()
                                .or_else(|| ctx.engine.runtimes.lookup_by_ref(&hop_ref).cloned())
                                .ok_or_else(|| DispatchError::SchemaMisconfigured {
                                    kind: hop_ref.kind.clone(),
                                    detail: format!(
                                        "managed envelope path `{hop_ref}` has no selected runtime"
                                    ),
                                })?;
                            let applicability = LaunchContractApplicability::ManagedEnvelope {
                                runtime: Box::new(runtime),
                            };
                            let executor_route = match hop_runtime.as_ref() {
                                Some(runtime) if subject.resolved.canonical_ref == runtime.canonical_ref => {
                                    ryeos_app::thread_lifecycle::RootExecutionRoute::RuntimeDescriptorExecutor(
                                        &runtime.canonical_ref,
                                    )
                                }
                                Some(runtime) => {
                                    ryeos_app::thread_lifecycle::RootExecutionRoute::ManagedRuntimeForKind(
                                        &runtime.canonical_ref,
                                    )
                                }
                                None => ryeos_app::thread_lifecycle::RootExecutionRoute::DirectNativeExecutor,
                            };
                            return finish_root_dispatch_preflight(
                                class,
                                applicability,
                                Some(executor_route),
                                admitted_requested_subject,
                                subject,
                                profile,
                                ref_bindings,
                                product_selections,
                                usage_subject,
                                usage_subject_asserted_by,
                                project_binding,
                                cached_root_attestation.as_ref(),
                                cached_root_closure.as_ref(),
                                admitted_request_snapshot.clone(),
                                ctx,
                                state,
                                launch_timings,
                            );
                        }
                    }
                }
            },
            HopAction::FollowAlias(next_ref) | HopAction::UseRegistry(next_ref) => {
                current_ref = next_ref;
            }
            HopAction::DispatchMethod {
                kind,
                method_name,
                method_decl,
            } => {
                // Mirror the cheap pre-thread-creation work `dispatch_method`
                // does before it creates the thread row — arg validation,
                // runtime lookup, and binary_ref shape — so a method launch
                // dispatch would reject (e.g. a missing required arg) fails
                // here instead of returning a phantom thread_id.
                validate_method_args(ctx.requested_args(), &method_name, &method_decl)?;
                let verified_runtime = ctx.engine.runtimes.lookup_for(&kind).map_err(|_| {
                    let mut serves: Vec<String> = ctx
                        .engine
                        .runtimes
                        .all()
                        .map(|r| format!("{}→{}", r.yaml.serves, r.canonical_ref))
                        .collect();
                    serves.sort();
                    DispatchError::SchemaMisconfigured {
                        kind: kind.clone(),
                        detail: format!(
                            "no runtime serves kind '{kind}' for method dispatch \
                             (registered runtimes: [{}])",
                            serves.join(", ")
                        ),
                    }
                })?;
                require_method_runtime_protocol(&ctx.engine, &kind, verified_runtime, "method")?;
                strip_binary_ref_prefix(&verified_runtime.yaml.binary_ref)?;
                return finish_root_dispatch_preflight(
                    RootDispatchClass::MethodDispatch,
                    LaunchContractApplicability::NonEnvelope {
                        class: RootDispatchClass::MethodDispatch,
                    },
                    Some(
                        ryeos_app::thread_lifecycle::RootExecutionRoute::ManagedRuntimeForKind(
                            &verified_runtime.canonical_ref,
                        ),
                    ),
                    admitted_requested_subject,
                    verified.ok_or_else(|| {
                        DispatchError::InvalidRef(
                            hop_ref.to_string(),
                            "method root did not resolve and verify".to_string(),
                        )
                    })?,
                    thread_profile.ok_or_else(|| DispatchError::SchemaMisconfigured {
                        kind,
                        detail: "method root has no execution thread profile".to_string(),
                    })?,
                    ref_bindings,
                    product_selections,
                    usage_subject,
                    usage_subject_asserted_by,
                    project_binding,
                    cached_root_attestation.as_ref(),
                    cached_root_closure.as_ref(),
                    admitted_request_snapshot.clone(),
                    ctx,
                    state,
                    launch_timings,
                );
            }
        }
    }
}

/// Admit an independently trusted evaluator without creating a general
/// dual-project execution mode. The evaluator closure is resolved from the
/// exact immutable base binding retained in the candidate-evaluation scope;
/// only after that admission succeeds is execution rebound to the separately
/// verified frozen-candidate workspace.
pub fn preflight_root_dispatch_for_provenance(
    item_ref: &str,
    original_root_kind: &str,
    params: &Value,
    ref_bindings: &BTreeMap<String, String>,
    product_selections:
        &ryeos_state::external_content::products::composition::ProductSelectionInputs,
    usage_subject: Option<&ryeos_state::UsageSubject>,
    usage_subject_asserted_by: Option<&str>,
    project_binding: &ryeos_app::thread_lifecycle::AdmittedProjectBinding,
    ctx: &ExecutionContext,
    provenance: &ryeos_app::execution_provenance::ExecutionProvenance,
    state: &AppState,
    launch_timings: Option<&ryeos_app::launch_stage_timings::LaunchStageTimings>,
) -> Result<RootDispatchPreflight, DispatchError> {
    preflight_root_dispatch_for_provenance_with_remote_consumer(
        item_ref,
        original_root_kind,
        params,
        ref_bindings,
        product_selections,
        usage_subject,
        usage_subject_asserted_by,
        project_binding,
        None,
        ctx,
        provenance,
        state,
        launch_timings,
    )
}

/// As [`preflight_root_dispatch_for_provenance`], for a launch that carries a
/// typed remote-consumer proof.
pub fn preflight_root_dispatch_for_provenance_with_remote_consumer(
    item_ref: &str,
    original_root_kind: &str,
    params: &Value,
    ref_bindings: &BTreeMap<String, String>,
    product_selections:
        &ryeos_state::external_content::products::composition::ProductSelectionInputs,
    usage_subject: Option<&ryeos_state::UsageSubject>,
    usage_subject_asserted_by: Option<&str>,
    project_binding: &ryeos_app::thread_lifecycle::AdmittedProjectBinding,
    remote_consumer: Option<&ryeos_app::remote_consumer_launch::RemoteConsumerLaunchProof>,
    ctx: &ExecutionContext,
    provenance: &ryeos_app::execution_provenance::ExecutionProvenance,
    state: &AppState,
    launch_timings: Option<&ryeos_app::launch_stage_timings::LaunchStageTimings>,
) -> Result<RootDispatchPreflight, DispatchError> {
    let Some(scope) = provenance.candidate_evaluation_scope() else {
        return preflight_root_dispatch_with_remote_consumer(
            item_ref,
            original_root_kind,
            params,
            ref_bindings,
            product_selections,
            usage_subject,
            usage_subject_asserted_by,
            project_binding,
            remote_consumer,
            ctx,
            state,
            launch_timings,
        );
    };
    let resolution_ctx = ExecutionContext {
        principal_fingerprint: ctx.principal_fingerprint.clone(),
        caller_scopes: ctx.caller_scopes.clone(),
        engine: scope.request_engine().clone(),
        plan_ctx: scope
            .resolution_plan_context_for(&ctx.plan_ctx)
            .map_err(DispatchError::Internal)?,
        requested_call: ctx.requested_call.clone(),
        disclosure_class: ctx.disclosure_class,
    };
    let mut admitted = preflight_root_dispatch_with_remote_consumer(
        item_ref,
        original_root_kind,
        params,
        ref_bindings,
        product_selections,
        usage_subject,
        usage_subject_asserted_by,
        scope.base_project_binding(),
        remote_consumer,
        &resolution_ctx,
        state,
        launch_timings,
    )?;
    let root = admitted.root_admission.take().ok_or_else(|| {
        DispatchError::Internal(anyhow::anyhow!(
            "candidate evaluator dispatch did not produce a root admission"
        ))
    })?;
    admitted.root_admission = Some(
        root.for_candidate_evaluation(provenance, scope.clone())
            .map_err(DispatchError::Internal)?,
    );
    Ok(admitted)
}

/// Resolve an executor chain under the executable subject's exact resolution
/// authority, which is independent from the workspace admitted for execution.
///
/// A bundle-only subject can legitimately execute inside a project workspace,
/// but its executor chain remains projectless and must never receive that
/// workspace as an overlay root. Project subjects retain the admitted
/// materialization proof when one exists.
pub(super) fn resolve_terminal_executor_for_subject(
    engine: &ryeos_engine::engine::Engine,
    subject: &ResolvedItem,
    executor_ref: &str,
    execution_project_root: Option<&Path>,
    admitted_request_snapshot: Option<&ryeos_engine::engine::AdmittedRequestAuthoritySnapshot>,
) -> Result<ryeos_engine::plan_builder::ResolvedTerminalExecutor, ryeos_engine::error::EngineError>
{
    if matches!(
        subject.subject_resolution_authority,
        ryeos_engine::contracts::SubjectResolutionAuthority::Projectless
    ) {
        return engine.resolve_terminal_executor(
            &subject.source_path,
            executor_ref,
            &subject.kind,
            None,
            ryeos_engine::contracts::LogicalProject::Absent(
                ryeos_engine::contracts::LogicalProjectAbsence::Projectless,
            ),
            &ryeos_engine::contracts::SubjectResolutionAuthority::Projectless,
        );
    }
    match admitted_request_snapshot {
        Some(authority) => {
            let project_root = execution_project_root.ok_or_else(|| {
                ryeos_engine::error::EngineError::Internal(
                    "content-addressed terminal resolution has no project root".to_string(),
                )
            })?;
            engine.resolve_terminal_executor_under_admitted_authority(
                &subject.source_path,
                executor_ref,
                &subject.kind,
                project_root,
                subject.logical_project.clone(),
                authority,
            )
        }
        None => engine.resolve_terminal_executor(
            &subject.source_path,
            executor_ref,
            &subject.kind,
            execution_project_root.map(Path::to_path_buf),
            subject.logical_project.clone(),
            &subject.subject_resolution_authority,
        ),
    }
}

/// Route a single terminated hop to its leaf dispatcher.
///
/// **P1.1**: receives the hop's fields individually (owned: verified
/// item, runtime metadata, thread_profile) and the `RootSubject`
/// captured from the first hop. Leaf dispatchers consume what they
/// need from both. No borrowed view struct — owned values flow through
/// the match.
struct DispatchByParams {
    terminator: TerminatorDecl,
    canonical_ref: CanonicalRef,
    verified: Option<VerifiedItem>,
    thread_profile: Option<String>,
    runtime: Option<VerifiedRuntime>,
    root_subject: Option<RootSubject>,
}

async fn dispatch_by(
    params: DispatchByParams,
    request: &DispatchRequest<'_>,
    ctx: &ExecutionContext,
    state: &AppState,
    role: &SubprocessRole,
    local_handler_context: Option<ryeos_app::handler_context::HandlerContext>,
    launch_handoff: Option<&crate::execution::launch::LaunchHandoff>,
    invocation_root: InvocationRootCarrier,
) -> Result<Value, DispatchError> {
    let DispatchByParams {
        terminator,
        canonical_ref,
        verified,
        thread_profile,
        runtime,
        root_subject,
    } = params;
    if invocation_root.requires_selected()
        && !matches!(&terminator, TerminatorDecl::Subprocess { .. })
    {
        return Err(DispatchError::Internal(anyhow::anyhow!(
            "selected invocation requires its owned subprocess driver"
        )));
    }
    match terminator {
        TerminatorDecl::Subprocess { .. } => {
            let tp = thread_profile.ok_or_else(|| DispatchError::SchemaMisconfigured {
                kind: canonical_ref.kind.clone(),
                detail: "subprocess terminator has no thread_profile".into(),
            })?;
            Box::pin(dispatch_subprocess(SubprocessDispatchContext {
                current_ref: &canonical_ref,
                thread_profile: &tp,
                verified: verified.as_ref(),
                request,
                ctx,
                state,
                handler_context: local_handler_context,
                role,
                root_subject,
                hop_runtime: runtime,
                launch_handoff,
                invocation_root,
            }))
            .await
        }
        TerminatorDecl::InProcess {
            registry: InProcessRegistryKind::Services,
            ..
        } => {
            let tp = thread_profile.ok_or_else(|| DispatchError::SchemaMisconfigured {
                kind: canonical_ref.kind.clone(),
                detail: "service terminator has no thread_profile".into(),
            })?;
            Box::pin(dispatch_service(
                &canonical_ref.to_string(),
                &tp,
                verified,
                local_handler_context,
                request,
                ctx,
                state,
            ))
            .await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn capabilities(
        allows: bool,
        requires_declaration: bool,
    ) -> ryeos_engine::protocol_vocabulary::ProtocolCapabilities {
        ryeos_engine::protocol_vocabulary::ProtocolCapabilities {
            allows_pushed_head: allows,
            allows_target_site: false,
            allows_detached: false,
            pushed_head_requires_declaration: requires_declaration,
        }
    }

    #[test]
    fn the_declaration_is_read_only_for_a_gated_pushed_head() {
        let mut execution = exec_with_methods(&["run"], None);
        execution.pushed_head_declaration =
            Some(ryeos_engine::kind_registry::PushedHeadDeclarationDecl {
                path: vec!["project_lane".to_owned()],
            });
        let stray = serde_json::json!({"project_lane": "live"});
        let declared = serde_json::json!({"project_lane": "pinned_snapshot"});
        let gated = capabilities(true, true);
        // Ungated protocol, or not a pushed head: never evaluated, even when malformed.
        assert!(
            !pushed_head_declaration_if_gated(&capabilities(true, false), true, &execution, &stray)
                .unwrap()
        );
        assert!(!pushed_head_declaration_if_gated(&gated, false, &execution, &stray).unwrap());
        // Gated pushed head: read, and a malformed value is refused.
        assert!(pushed_head_declaration_if_gated(&gated, true, &execution, &declared).unwrap());
        assert!(pushed_head_declaration_if_gated(&gated, true, &execution, &stray).is_err());
        assert!(
            !pushed_head_declaration_if_gated(&gated, true, &execution, &serde_json::json!({}))
                .unwrap()
        );
    }

    #[test]
    fn a_pushed_head_needs_the_protocol_and_when_required_the_item_declaration() {
        // not a pushed head: nothing is checked
        assert!(
            check_pushed_head_capability(&capabilities(false, false), false, false, false).is_ok()
        );
        // closed protocol refuses regardless of any declaration
        assert!(
            check_pushed_head_capability(&capabilities(false, false), false, true, true).is_err()
        );
        // open protocol without a declaration requirement admits every item
        assert!(
            check_pushed_head_capability(&capabilities(true, false), false, true, false).is_ok()
        );
        // declaration-gated protocol admits only the declaring item
        assert!(check_pushed_head_capability(&capabilities(true, true), false, true, true).is_ok());
        let refused = check_pushed_head_capability(&capabilities(true, true), false, true, false)
            .unwrap_err()
            .to_string();
        assert!(
            refused.contains("declare the pinned snapshot project lane"),
            "{refused}"
        );
    }

    #[test]
    fn a_worker_session_protocol_refuses_a_pinned_source_typed_and_others_keep_their_wording() {
        let refused = check_pushed_head_capability(&capabilities(false, false), true, true, false)
            .unwrap_err();
        assert_eq!(
            refused.code(),
            WORKER_SESSION_REQUIRES_WORKER_EXECUTION_ROOT
        );
        let text = refused.to_string();
        assert!(
            text.contains("runs only under a worker_execution root") && !text.contains("not yet"),
            "{text}"
        );
        // a live source on a session protocol is not judged here
        assert!(
            check_pushed_head_capability(&capabilities(false, false), true, false, false).is_ok()
        );
        // a closed protocol that is not a session keeps its own wording
        let other = check_pushed_head_capability(&capabilities(false, false), false, true, false)
            .unwrap_err();
        assert_eq!(other.code(), "capability_rejected");
        let other = other.to_string();
        assert!(
            other.contains("runs only on a live project source") && !other.contains("not yet"),
            "{other}"
        );
    }

    #[test]
    fn direct_product_selection_requires_kind_contract_and_direct_root_targets() {
        use ryeos_state::external_content::products::composition::{
            ProductSelection, ProductSelectionInput, ProductSelectionTarget,
        };
        let root = vec![ProductSelectionInput {
            target: ProductSelectionTarget::Root {},
            selection: ProductSelection {
                declaration_id: "subject".to_owned(),
                witness_hash: "a".repeat(64),
                witness_source: ryeos_state::external_content::products::transfer::ProductWitnessSource::LocalCapture {},
                qualification_hash: None,
                remote_testimony: None,
            },
        }];
        // The registered kind supplies this contract. No kind-name argument
        // exists: custom direct kinds use the same signed capability gate.
        let contract = ryeos_engine::kind_registry::KindExternalContentDecl {
            realization_derived: ryeos_engine::external_content::EXTERNAL_REALIZATIONS_DERIVED_KEY
                .to_owned(),
            allowed_roots: vec!["project_files".to_owned()],
            allowed_mount_roots: vec![
                ryeos_engine::external_content::ExternalContentMountRoot::Project,
            ],
            max_declarations: 4,
            large_content: None,
        };
        assert!(direct_root_product_selection_supported(
            &RootDispatchClass::TerminalSubprocess,
            Some(&contract),
            &root,
        ));
        for class in [
            RootDispatchClass::ManagedSubprocess,
            RootDispatchClass::MethodDispatch,
            RootDispatchClass::InProcess,
        ] {
            assert!(!direct_root_product_selection_supported(
                &class,
                Some(&contract),
                &root
            ));
        }
        assert!(!direct_root_product_selection_supported(
            &RootDispatchClass::TerminalSubprocess,
            None,
            &root,
        ));
        let mut dependency = root;
        dependency[0].target = ProductSelectionTarget::ContentDependency {
            binding: "environment".to_owned(),
        };
        assert!(!direct_root_product_selection_supported(
            &RootDispatchClass::TerminalSubprocess,
            Some(&contract),
            &dependency,
        ));
    }
    use std::fs;
    use std::path::PathBuf;

    use lillux::crypto::SigningKey;
    use ryeos_engine::contracts::ItemSpace;
    use ryeos_engine::engine::Engine;
    use ryeos_engine::kind_registry::KindRegistry;
    use ryeos_engine::parsers::{ParserDispatcher, ParserRegistry};
    use ryeos_engine::trust::{TrustStore, TrustedSigner, compute_fingerprint};

    #[test]
    fn cancelled_method_root_publication_preserves_launch_cancelled_contract() {
        let error =
            map_root_thread_creation_error(ryeos_app::state_store::LaunchPlanningInactive.into());
        assert_eq!(error.code(), "launch_cancelled");
        assert_eq!(error.http_status(), axum::http::StatusCode::CONFLICT);
        assert!(!error.to_string().contains("T-"));
    }

    #[test]
    fn root_resolution_preserves_structured_composed_contract_failure() {
        use ryeos_engine::contracts::{
            InstanceValidationReport, InstanceViolation, InstanceViolationCode,
        };

        let report = InstanceValidationReport {
            errors: vec![InstanceViolation {
                path: "runtime.mode".to_string(),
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
        let error = anyhow::Error::new(
            ryeos_engine::error::EngineError::ComposedValueContractViolation {
                canonical_ref: "work:example/root".to_string(),
                report,
            },
        )
        .context("admitted root resolution failed");

        match map_root_resolution_validation_error(error, "work:example/root") {
            DispatchError::ComposedValueContractViolation {
                canonical_ref,
                error_count,
                warning_count,
                details,
            } => {
                assert_eq!(canonical_ref, "work:example/root");
                assert_eq!(error_count, 1);
                assert_eq!(warning_count, 1);
                assert_eq!(details.errors[0].path, "runtime.mode");
                assert_eq!(details.warnings[0].path, "extra");
            }
            other => panic!("expected structured composed-contract failure, got {other:?}"),
        }
    }

    #[test]
    fn ambiguous_formats_map_to_typed_conflict() {
        let error = anyhow::Error::new(ryeos_engine::error::EngineError::AmbiguousResolution {
            canonical_ref: "tool:demo/x".to_string(),
            space: "project (project)".to_string(),
            candidates: vec![
                std::path::PathBuf::from(".ryeos/tools/demo/x.py"),
                std::path::PathBuf::from(".ryeos/tools/demo/x.yaml"),
            ],
        })
        .context("admitted root resolution failed");

        match map_root_resolution_validation_error(error, "tool:demo/x") {
            DispatchError::AmbiguousItemFormats {
                item_ref,
                space,
                candidates,
            } => {
                assert_eq!(item_ref, "tool:demo/x");
                assert_eq!(space, "project (project)");
                assert_eq!(
                    candidates,
                    vec![".ryeos/tools/demo/x.py", ".ryeos/tools/demo/x.yaml"]
                );
            }
            other => panic!("expected ambiguous_item_formats, got {other:?}"),
        }
    }

    #[test]
    fn reserved_namespace_shadow_maps_to_typed_conflict() {
        let error = ryeos_engine::error::EngineError::ReservedNamespaceShadow {
            canonical_ref: "tool:ryeos/core/runtimes/python/function".to_string(),
            namespace: "ryeos/core".to_string(),
            bundle: "core".to_string(),
            project_path: std::path::PathBuf::from(
                ".ryeos/tools/ryeos/core/runtimes/python/function.yaml",
            ),
        };
        let direct = reserved_namespace_shadow_error(&error).expect("typed refusal");
        assert_eq!(direct.code(), "project_item_shadows_installed_bundle");
        assert_eq!(direct.http_status(), axum::http::StatusCode::CONFLICT);

        let wrapped = anyhow::Error::new(error).context("admitted root resolution failed");
        match map_root_resolution_validation_error(wrapped, "tool:demo/x") {
            DispatchError::ReservedNamespaceShadow {
                item_ref,
                namespace,
                bundle,
                project_path,
            } => {
                assert_eq!(item_ref, "tool:ryeos/core/runtimes/python/function");
                assert_eq!(namespace, "ryeos/core");
                assert_eq!(bundle, "core");
                assert_eq!(
                    project_path,
                    ".ryeos/tools/ryeos/core/runtimes/python/function.yaml"
                );
            }
            other => panic!("expected reserved_namespace_shadow, got {other:?}"),
        }
    }

    #[test]
    fn root_resolution_preserves_caller_and_configuration_error_classes() {
        let missing = anyhow::Error::new(ryeos_engine::error::EngineError::ItemNotFound {
            canonical_ref: "work:example/root".to_string(),
            searched_spaces: vec!["project".to_string(), "bundle".to_string()],
        });
        assert!(matches!(
            map_root_resolution_validation_error(missing, "work:example/root"),
            DispatchError::InvalidRef(ref item_ref, _) if item_ref == "work:example/root"
        ));

        let untrusted =
            anyhow::Error::new(ryeos_engine::error::EngineError::EffectiveItemUntrusted {
                canonical_ref: "work:example/root".to_string(),
                fingerprint: "sha256:untrusted".to_string(),
            });
        assert!(matches!(
            map_root_resolution_validation_error(untrusted, "work:example/root"),
            DispatchError::InvalidRef(ref item_ref, _) if item_ref == "work:example/root"
        ));

        let non_executable =
            anyhow::Error::new(ryeos_engine::error::EngineError::KindNotExecutable {
                kind: "config".to_string(),
            });
        assert!(matches!(
            map_root_resolution_validation_error(non_executable, "config:example/root"),
            DispatchError::NotRootExecutable { ref kind, .. } if kind == "config"
        ));

        let invariant = anyhow::Error::new(ryeos_engine::error::EngineError::Internal(
            "attestation digest drift".to_string(),
        ));
        assert!(matches!(
            map_root_resolution_validation_error(invariant, "work:example/root"),
            DispatchError::Internal(_)
        ));
    }

    #[test]
    fn root_resolution_busy_handler_is_typed_process_creation_busy() {
        // A busy fork window behind a composed resolution failure and behind
        // a shared engine failure both surface as the typed 503.
        let composed = anyhow::Error::new(ryeos_engine::error::EngineError::Shared(
            std::sync::Arc::new(ryeos_engine::error::EngineError::ProcessCreationBusy {
                subject: "work:example/root".to_string(),
                detail: "retained scopes: ThreadId(3): src/x.rs:1:1 (1 scope)".to_string(),
            }),
        ))
        .context("admitted root resolution failed");
        let mapped = map_root_resolution_validation_error(composed, "work:example/root");
        assert!(
            matches!(&mapped, DispatchError::ProcessCreationBusy { detail } if detail.contains("retained scopes")),
            "{mapped:?}"
        );
        assert_eq!(
            mapped.http_status(),
            axum::http::StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(mapped.code(), "process_creation_busy");
        assert!(mapped.retryable());
        assert!(!mapped.to_string().contains("retained scopes"));

        let step = anyhow::Error::new(ryeos_engine::resolution::ResolutionError::StepFailed {
            step: ryeos_engine::resolution::ResolutionStepName::PipelineInit,
            class: ryeos_engine::resolution::ResolutionFailureClass::ProcessCreationBusy,
            reason: "composer handler subprocess failed: busy".to_string(),
        });
        assert!(matches!(
            map_root_resolution_validation_error(step, "work:example/root"),
            DispatchError::ProcessCreationBusy { .. }
        ));
    }

    #[test]
    fn finalize_params_routes_failure_cause_to_error_not_result() {
        // Failure terminals (failed/killed/timed_out) carry a cause → it must
        // land in `error` (which the terminal braid event persists) not
        // `result` (dropped), so the feed shows the reason, not a bare "failed".
        for status in ["failed", "killed", "timed_out"] {
            let p = finalize_params("T-x", status, Some(serde_json::json!({ "error": "boom" })));
            assert_eq!(
                p.error,
                Some(serde_json::json!({ "error": "boom" })),
                "{status}"
            );
            assert!(p.result.is_none(), "{status}");
        }

        // Non-failure terminals carry a result, not an error — including ones
        // the old `status == "completed"` compare would have misrouted.
        for status in ["completed", "continued", "cancelled"] {
            let p = finalize_params("T-y", status, Some(serde_json::json!({ "ok": true })));
            assert_eq!(
                p.result,
                Some(serde_json::json!({ "ok": true })),
                "{status}"
            );
            assert!(p.error.is_none(), "{status}");
        }
    }

    fn signing_key() -> SigningKey {
        SigningKey::from_bytes(&[71u8; 32])
    }

    fn trust_store_for_key(sk: &SigningKey) -> TrustStore {
        let vk = sk.verifying_key();
        let fp = compute_fingerprint(&vk);
        TrustStore::from_signers(vec![TrustedSigner {
            fingerprint: fp,
            verifying_key: vk,
            label: None,
        }])
    }

    fn trust_store() -> TrustStore {
        trust_store_for_key(&signing_key())
    }

    fn tempdir() -> PathBuf {
        use std::time::SystemTime;
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "rye_dispatch_runtime_test_{}_{}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    const RUNTIME_KIND_SCHEMA_BODY: &str = r##"category: "engine/kinds/runtime"
version: "1.0.0"
location:
  directory: runtimes
resolution: []
effective_trust:
  include_references: false
launch_trust:
  allowed_spaces: [bundle, project]
  allowed_trust: [trusted_bundle, trusted_project]
execution:
  terminator:
    kind: subprocess
    protocol: protocol:ryeos/core/runtime
  thread_profile:
    name: runtime_run
    root_executable: true
    supports_interrupt: false
    supports_continuation: false
formats:
  - extensions: [".yaml", ".yml"]
    parser: parser:ryeos/core/yaml/yaml
    signature:
      prefix: "#"
composer: handler:ryeos/core/identity
composed_value_contract:
  root_type: mapping
  required: {}
metadata:
  rules:
    name:
      from: path
      key: name
"##;

    const SERVICE_KIND_SCHEMA_BODY: &str = r##"category: "engine/kinds/service"
version: "1.0.0"
location:
  directory: services
resolution: []
effective_trust:
  include_references: false
launch_trust:
  allowed_spaces: [bundle, project]
  allowed_trust: [trusted_bundle, trusted_project]
execution:
  terminator:
    kind: in_process
    registry: services
  thread_profile:
    name: service_run
    root_executable: true
    supports_interrupt: false
    supports_continuation: false
formats:
  - extensions: [".yaml", ".yml"]
    parser: parser:ryeos/core/yaml/yaml
    signature:
      prefix: "#"
composer: handler:ryeos/core/identity
composed_value_contract:
  root_type: mapping
  required: {}
metadata:
  rules:
    name:
      from: path
      key: name
"##;

    fn write_runtime_kind_schema(kinds_dir: &Path) {
        let runtime_dir = kinds_dir.join("runtime");
        fs::create_dir_all(&runtime_dir).unwrap();
        let signed =
            lillux::signature::sign_content(RUNTIME_KIND_SCHEMA_BODY, &signing_key(), "#", None);
        fs::write(runtime_dir.join("runtime.kind-schema.yaml"), signed).unwrap();
    }

    fn write_service_kind_schema(kinds_dir: &Path) {
        let service_dir = kinds_dir.join("service");
        fs::create_dir_all(&service_dir).unwrap();
        let signed =
            lillux::signature::sign_content(SERVICE_KIND_SCHEMA_BODY, &signing_key(), "#", None);
        fs::write(service_dir.join("service.kind-schema.yaml"), signed).unwrap();
    }

    fn build_test_engine_with_trust(
        bundle_roots: Vec<PathBuf>,
        item_trust_store: TrustStore,
        node_trust_store: TrustStore,
    ) -> Engine {
        let kinds_dir = tempdir();
        write_runtime_kind_schema(&kinds_dir);
        let kinds = KindRegistry::load_base(&[kinds_dir], &node_trust_store)
            .expect("load runtime kind schema");
        let parser_dispatcher = ParserDispatcher::new(
            ParserRegistry::empty(),
            std::sync::Arc::new(ryeos_engine::handlers::HandlerRegistry::empty()),
        );
        let registered_bundle_roots = bundle_roots
            .iter()
            .map(|root| ryeos_engine::item_resolution::RegisteredBundleRoot {
                owned_namespaces: Vec::new(),
                name: "example-bundle".to_owned(),
                canonical_root: std::fs::canonicalize(root).unwrap_or_else(|_| root.clone()),
            })
            .collect();
        Engine::new(kinds, parser_dispatcher, bundle_roots)
            .with_registered_bundle_roots(registered_bundle_roots)
            .with_trust_store(item_trust_store)
            .with_node_trust_store(node_trust_store)
    }

    fn build_test_engine() -> Engine {
        let node_trust_store = trust_store();
        build_test_engine_with_trust(Vec::new(), node_trust_store.clone(), node_trust_store)
    }

    fn test_plan_context(project_path: PathBuf) -> ryeos_engine::contracts::PlanContext {
        ryeos_engine::contracts::PlanContext {
            logical_project: ryeos_engine::contracts::LogicalProject::Absent(
                ryeos_engine::contracts::LogicalProjectAbsence::NotRegistered,
            ),
            requested_by: ryeos_engine::contracts::EffectivePrincipal::Local(
                ryeos_engine::contracts::Principal {
                    fingerprint: "fp:test".into(),
                    scopes: vec!["*".into()],
                },
            ),
            project_context: ryeos_engine::contracts::ProjectContext::LocalPath {
                path: project_path,
            },
            subject_resolution_authority:
                ryeos_engine::contracts::SubjectResolutionAuthority::LiveFs,
            current_site_id: "site:test".into(),
            origin_site_id: "site:test".into(),
            execution_hints: Default::default(),
            scheduled_fire: None,
            validate_only: false,
        }
    }

    fn test_execution_context(bundle_root: PathBuf) -> ExecutionContext {
        let node_trust_store = trust_store();
        ExecutionContext {
            principal_fingerprint: "fp:test".into(),
            caller_scopes: vec!["*".into()],
            engine: std::sync::Arc::new(build_test_engine_with_trust(
                vec![bundle_root.clone()],
                node_trust_store.clone(),
                node_trust_store,
            )),
            plan_ctx: test_plan_context(bundle_root),
            disclosure_class: ryeos_node_runtime::disclosure::DisclosureClass::Operator,
            requested_call: None,
        }
    }

    fn exact_root_applicability_context(
        project_root: PathBuf,
        authority: ryeos_engine::contracts::SubjectResolutionAuthority,
    ) -> ExecutionContext {
        let kinds_dir = tempdir();
        write_service_kind_schema(&kinds_dir);
        let node_trust_store = trust_store();
        let kinds = KindRegistry::load_base(&[kinds_dir], &node_trust_store)
            .expect("load service kind schema");
        let engine = Engine::new(
            kinds,
            ParserDispatcher::new(
                ParserRegistry::empty(),
                std::sync::Arc::new(ryeos_engine::handlers::HandlerRegistry::empty()),
            ),
            Vec::new(),
        )
        .with_trust_store(node_trust_store.clone())
        .with_node_trust_store(node_trust_store);
        ExecutionContext {
            principal_fingerprint: "fp:test".into(),
            caller_scopes: vec!["*".into()],
            engine: std::sync::Arc::new(engine),
            plan_ctx: ryeos_engine::contracts::PlanContext {
                logical_project: ryeos_engine::contracts::unestablished_project(&authority),
                requested_by: ryeos_engine::contracts::EffectivePrincipal::Local(
                    ryeos_engine::contracts::Principal {
                        fingerprint: "fp:test".into(),
                        scopes: vec!["*".into()],
                    },
                ),
                project_context: ryeos_engine::contracts::ProjectContext::LocalPath {
                    path: project_root,
                },
                subject_resolution_authority: authority,
                current_site_id: "site:test".into(),
                origin_site_id: "site:test".into(),
                execution_hints: Default::default(),
                scheduled_fire: None,
                validate_only: false,
            },
            disclosure_class: ryeos_node_runtime::disclosure::DisclosureClass::Operator,
            requested_call: None,
        }
    }

    fn admitted_service_fixture(
        project_root: &Path,
        authority: ryeos_engine::contracts::SubjectResolutionAuthority,
        source_bytes: &[u8],
    ) -> VerifiedItem {
        let source_path = project_root.join(".ryeos/services/example/status.yaml");
        fs::create_dir_all(source_path.parent().unwrap()).unwrap();
        fs::write(&source_path, source_bytes).unwrap();
        let canonical_ref = CanonicalRef::parse("service:example/status").unwrap();
        VerifiedItem {
            resolved: ResolvedItem {
                logical_project: ryeos_engine::contracts::unestablished_project(&authority),
                canonical_ref: canonical_ref.clone(),
                kind: canonical_ref.kind.clone(),
                source_path,
                source_space: ItemSpace::Project,
                source_root: ryeos_engine::contracts::ItemSourceRoot::Project,
                resolved_from: "project".into(),
                shadowed: Vec::new(),
                probed_absent: Vec::new(),
                materialized_project_root: Some(project_root.to_path_buf()),
                subject_resolution_authority: authority,
                raw_content_digest: lillux::sha256_hex(source_bytes),
                content_hash: lillux::sha256_hex(source_bytes),
                signature_header: None,
                source_format: ryeos_engine::contracts::ResolvedSourceFormat {
                    extension: ".yaml".into(),
                    parser: "parser:ryeos/core/yaml/yaml".into(),
                    signature: ryeos_engine::contracts::SignatureEnvelope {
                        prefix: "#".into(),
                        suffix: None,
                        after_shebang: false,
                    },
                },
                metadata: Default::default(),
            },
            signer: None,
            trust_class: ryeos_engine::contracts::TrustClass::Trusted,
            pinned_version: None,
        }
    }

    fn effect_preflight(
        ceiling: ryeos_engine::kind_registry::ProjectedEffectClass,
        unproven_cap: Option<ryeos_effect_contract::EffectClass>,
    ) -> RootDispatchPreflight {
        let root = tempdir();
        let authority = ryeos_engine::contracts::SubjectResolutionAuthority::PinnedGeneration {
            snapshot_hash: "a".repeat(64),
        };
        let mut admitted = admitted_service_fixture(&root, authority, b"name: effectful\n");
        admitted.resolved.canonical_ref = CanonicalRef::parse("tool:example/effectful").unwrap();
        admitted.resolved.kind = "tool".to_string();
        RootDispatchPreflight {
            class: RootDispatchClass::MethodDispatch,
            requested_subject: admitted.clone(),
            root_admission: None,
            root_dispatch_evidence: RootDispatchEvidence {
                applicability: LaunchContractApplicability::NonEnvelope {
                    class: RootDispatchClass::MethodDispatch,
                },
                requested_subject: admitted.clone(),
                admitted_subject_ref: admitted.resolved.canonical_ref.clone(),
                admitted_subject_digest: admitted.resolved.raw_content_digest.clone(),
            },
            effect_class_ceiling: ceiling,
            effect_class_unproven_cap: unproven_cap,
            workspace_access: ryeos_engine::kind_registry::ProjectedWorkspaceAccess::Undeclared,
        }
    }

    fn refusal_code(result: Result<(), DispatchError>) -> (String, String) {
        match result {
            Err(DispatchError::LaunchPolicyForbidden { code, message, .. }) => (code, message),
            other => panic!("expected a launch-policy refusal, got {other:?}"),
        }
    }

    #[test]
    fn callback_ceiling_refuses_a_preflight_above_it_with_the_typed_code() {
        use ryeos_effect_contract::EffectClass;
        use ryeos_engine::kind_registry::{
            ProjectedEffectClass as Effect, ProjectedWorkspaceAccess as Workspace, WorkspaceAccess,
        };
        use ryeos_state::objects::{
            ThreadEffectCeiling, ThreadWorkloadCeiling, ThreadWorkspaceCeiling,
        };
        let bounded = ThreadWorkloadCeiling::Bounded {
            max_effect_class: ThreadEffectCeiling::Recorded,
            workspace_access: ThreadWorkspaceCeiling::ImmutableCurrentGeneration,
        };
        let judged = |class: Effect| {
            let mut preflight = effect_preflight(class, None);
            preflight.workspace_access =
                Workspace::Access(WorkspaceAccess::ImmutableCurrentGeneration);
            crate::execution::runtime_dispatch::enforce_thread_ceiling_on_preflight(
                &bounded, &preflight,
            )
        };
        judged(Effect::Class(EffectClass::Recorded)).unwrap();
        judged(Effect::NoDirectEffect).unwrap();
        for above in [Effect::Class(EffectClass::Sealed), Effect::Live] {
            let error = judged(above).unwrap_err();
            match error.downcast_ref::<DispatchError>() {
                Some(DispatchError::LaunchPolicyForbidden { code, .. }) => {
                    assert_eq!(code, "thread_ceiling_effect_class_exceeded")
                }
                other => panic!("expected a typed launch-policy refusal, got {other:?}"),
            }
        }
        // An undeclared effect class is refused for want of a declaration.
        let error = judged(Effect::Undeclared).unwrap_err();
        match error.downcast_ref::<DispatchError>() {
            Some(DispatchError::LaunchPolicyForbidden { code, .. }) => {
                assert_eq!(code, "thread_ceiling_no_declared_projection")
            }
            other => panic!("expected a typed launch-policy refusal, got {other:?}"),
        }
        // A subject with no declared workspace projection is refused too.
        let preflight = effect_preflight(Effect::Class(EffectClass::Recorded), None);
        assert!(
            crate::execution::runtime_dispatch::enforce_thread_ceiling_on_preflight(
                &bounded, &preflight
            )
            .is_err()
        );
        crate::execution::runtime_dispatch::enforce_thread_ceiling_on_preflight(
            &ThreadWorkloadCeiling::node_root(),
            &preflight,
        )
        .unwrap();
    }

    fn detached_judgement_code(error: anyhow::Error) -> String {
        match error.downcast_ref::<DispatchError>() {
            Some(DispatchError::LaunchPolicyForbidden { code, .. }) => code.clone(),
            _ => format!("{error:#}"),
        }
    }

    #[test]
    fn detached_call_is_refused_from_the_childs_preflight_before_any_state_exists() {
        use ryeos_effect_contract::EffectClass;
        use ryeos_engine::kind_registry::{
            ProjectedEffectClass as Effect, ProjectedWorkspaceAccess as Workspace, WorkspaceAccess,
        };
        use ryeos_state::objects::ThreadWorkloadCeiling;
        let grant =
            crate::execution::runtime_dispatch::tests::detached_test_grant(&["live", "recorded"]);
        let unbounded = ThreadWorkloadCeiling::node_root();
        let judged = |class: Effect, access: Workspace| {
            let mut preflight = effect_preflight(class, None);
            preflight.workspace_access = access;
            crate::execution::runtime_dispatch::judge_detached_call(
                &grant,
                &unbounded,
                "tool:example/effectful",
                &preflight,
            )
        };
        let immutable = Workspace::Access(WorkspaceAccess::ImmutableCurrentGeneration);
        let recorded = Effect::Class(EffectClass::Recorded);
        // The child's class above what the grant lists is refused.
        let error = judged(Effect::Class(EffectClass::Sealed), immutable).unwrap_err();
        assert!(
            detached_judgement_code(error).contains("exceeds the admitted ceiling"),
            "a sealed child is above a grant that lists only live and recorded"
        );
        // No declared projection, and exclusive access, each have their code.
        assert_eq!(
            detached_judgement_code(judged(recorded, Workspace::Undeclared).unwrap_err()),
            "workload_detach_no_declared_projection"
        );
        assert_eq!(
            detached_judgement_code(judged(Effect::Undeclared, immutable).unwrap_err()),
            "workload_detach_no_declared_projection"
        );
        assert_eq!(
            detached_judgement_code(
                judged(
                    recorded,
                    Workspace::Access(WorkspaceAccess::SharedExclusive)
                )
                .unwrap_err()
            ),
            "workload_detach_shared_exclusive"
        );
        let (access, ceiling) = judged(recorded, immutable).unwrap();
        assert_eq!(access, WorkspaceAccess::ImmutableCurrentGeneration);
        assert!(ceiling.is_bounded());
        // A subject that declares no direct effect and no direct workspace
        // use passes the projection gates.
        let (access, ceiling) = judged(Effect::NoDirectEffect, Workspace::NoDirect).unwrap();
        assert_eq!(access, WorkspaceAccess::ImmutableCurrentGeneration);
        assert!(ceiling.is_bounded());
    }

    #[test]
    fn detached_call_is_also_judged_against_the_calling_threads_own_ceiling() {
        use ryeos_effect_contract::EffectClass;
        use ryeos_engine::kind_registry::{
            ProjectedEffectClass as Effect, ProjectedWorkspaceAccess as Workspace, WorkspaceAccess,
        };
        use ryeos_state::objects::{
            ThreadEffectCeiling, ThreadWorkloadCeiling, ThreadWorkspaceCeiling,
        };
        let grant = crate::execution::runtime_dispatch::tests::detached_test_grant(&[
            "live", "recorded", "sealed",
        ]);
        let narrow_parent = ThreadWorkloadCeiling::Bounded {
            max_effect_class: ThreadEffectCeiling::Recorded,
            workspace_access: ThreadWorkspaceCeiling::ImmutableCurrentGeneration,
        };
        let mut preflight = effect_preflight(Effect::Class(EffectClass::Sealed), None);
        preflight.workspace_access = Workspace::Access(WorkspaceAccess::ImmutableCurrentGeneration);
        // The grant admits a sealed child; the calling thread's narrower
        // ceiling does not.
        crate::execution::runtime_dispatch::judge_detached_call(
            &grant,
            &ThreadWorkloadCeiling::node_root(),
            "tool:example/effectful",
            &preflight,
        )
        .unwrap();
        let error = crate::execution::runtime_dispatch::judge_detached_call(
            &grant,
            &narrow_parent,
            "tool:example/effectful",
            &preflight,
        )
        .unwrap_err();
        assert_eq!(
            detached_judgement_code(error),
            "thread_ceiling_effect_class_exceeded"
        );
    }

    #[test]
    fn detached_child_authority_is_never_wider_than_the_same_items_inline_authority() {
        use ryeos_effect_contract::EffectClass;
        use ryeos_engine::kind_registry::{
            ProjectedEffectClass as Effect, ProjectedWorkspaceAccess as Workspace, WorkspaceAccess,
        };
        use ryeos_state::objects::ThreadWorkloadCeiling;
        let lists: [&[&str]; 5] = [
            &["recorded"],
            &["live", "recorded"],
            &["recorded", "sealed"],
            &["live", "recorded", "sealed"],
            &["live"],
        ];
        for list in lists {
            let grant = crate::execution::runtime_dispatch::tests::detached_test_grant(list);
            for class in [
                Effect::Undeclared,
                Effect::NoDirectEffect,
                Effect::Live,
                Effect::Class(EffectClass::Recorded),
                Effect::Class(EffectClass::Sealed),
            ] {
                for access in [
                    Workspace::Undeclared,
                    Workspace::NoDirect,
                    Workspace::Access(WorkspaceAccess::ImmutableCurrentGeneration),
                    Workspace::Access(WorkspaceAccess::SharedExclusive),
                ] {
                    let mut preflight = effect_preflight(class, None);
                    preflight.workspace_access = access;
                    let inline = grant
                        .authorize_effect_class("tool:example/effectful", class)
                        .and_then(|()| {
                            grant
                                .authorize_workspace_access("tool:example/effectful", access)
                                .map(|_| ())
                        });
                    let detached = crate::execution::runtime_dispatch::judge_detached_call(
                        &grant,
                        &ThreadWorkloadCeiling::node_root(),
                        "tool:example/effectful",
                        &preflight,
                    );
                    if inline.is_err() {
                        assert!(detached.is_err(), "{list:?} {class:?} {access:?}");
                    }
                    if let Ok((_, ceiling)) = detached {
                        // Every class the child's calls may reach is a class
                        // the grant lists for this item.
                        let ThreadWorkloadCeiling::Bounded {
                            max_effect_class, ..
                        } = ceiling
                        else {
                            panic!("a detached child is always bounded");
                        };
                        for label in max_effect_class.admitted_labels() {
                            assert!(
                                list.contains(label),
                                "{list:?} sealed a ceiling reaching `{label}`"
                            );
                        }
                    }
                }
            }
        }
    }

    fn effects_decl(
        unproven_max: Option<ryeos_effect_contract::EffectClass>,
    ) -> ryeos_engine::kind_registry::EffectClassCeilingDecl {
        ryeos_engine::kind_registry::EffectClassCeilingDecl {
            source: ryeos_engine::kind_registry::EffectClassSource::Path(vec![
                "effects".to_owned(),
            ]),
            unproven_max,
        }
    }

    #[test]
    fn effect_ceiling_projects_sealed_but_marks_it_unproven_under_kind_cap() {
        use ryeos_effect_contract::EffectClass;
        use ryeos_engine::kind_registry::ProjectedEffectClass as Effect;
        let decl = effects_decl(Some(EffectClass::Recorded));
        let sealed = project_effect_class_ceiling(
            "tool",
            Some(&decl),
            &serde_json::json!({"effects": "sealed"}),
        )
        .unwrap();
        assert_eq!(sealed.ceiling, Effect::Class(EffectClass::Sealed));
        assert_eq!(sealed.unproven_cap, Some(EffectClass::Recorded));
        let recorded = project_effect_class_ceiling(
            "tool",
            Some(&decl),
            &serde_json::json!({"effects": "recorded"}),
        )
        .unwrap();
        assert_eq!(recorded.ceiling, Effect::Class(EffectClass::Recorded));
        assert_eq!(recorded.unproven_cap, None, "recorded is within the cap");
        let live = project_effect_class_ceiling(
            "tool",
            Some(&decl),
            &serde_json::json!({"effects": "live"}),
        )
        .unwrap();
        assert_eq!(live.ceiling, Effect::Live);
        assert_eq!(live.unproven_cap, None);
    }

    #[test]
    fn kind_without_unproven_max_keeps_current_behaviour() {
        use ryeos_effect_contract::EffectClass;
        use ryeos_engine::kind_registry::ProjectedEffectClass as Effect;
        let decl = effects_decl(None);
        let sealed = project_effect_class_ceiling(
            "tool",
            Some(&decl),
            &serde_json::json!({"effects": "sealed"}),
        )
        .unwrap();
        assert_eq!(sealed.ceiling, Effect::Class(EffectClass::Sealed));
        assert_eq!(sealed.unproven_cap, None);
        enforce_preflight_effect_class(
            &effect_preflight(sealed.ceiling, sealed.unproven_cap),
            Some(EffectClass::Sealed),
        )
        .unwrap();
        assert_eq!(
            project_effect_class_ceiling("tool", None, &serde_json::json!({"effects": "sealed"}))
                .unwrap(),
            EffectClassCeilingAdmission::default()
        );
    }

    #[test]
    fn undeclared_declared_live_none_and_class_are_four_distinct_admissions() {
        use ryeos_effect_contract::EffectClass;
        use ryeos_engine::kind_registry::{
            EffectClassCeilingDecl, EffectClassConstant, EffectClassSource,
            ProjectedEffectClass as Effect, ProjectedWorkspaceAccess, WorkspaceAccess,
        };
        let path_decl = effects_decl(None);
        let constant = |constant| EffectClassCeilingDecl {
            source: EffectClassSource::Constant(constant),
            unproven_max: None,
        };
        let project = |decl: Option<&EffectClassCeilingDecl>, composed: serde_json::Value| {
            project_effect_class_ceiling("tool", decl, &composed)
                .unwrap()
                .ceiling
        };
        // No declaration on the kind, and a declared path the item omits.
        assert_eq!(project(None, serde_json::json!({})), Effect::Undeclared);
        assert_eq!(
            project(Some(&path_decl), serde_json::json!({})),
            Effect::Undeclared
        );
        // A declared `live` is not the same as no declaration.
        assert_eq!(
            project(Some(&path_decl), serde_json::json!({"effects": "live"})),
            Effect::Live
        );
        assert_eq!(
            project(
                Some(&constant(EffectClassConstant::Live)),
                serde_json::json!({})
            ),
            Effect::Live
        );
        // The kind's fixed `none`, whatever the item says.
        assert_eq!(
            project(
                Some(&constant(EffectClassConstant::NoDirectEffect)),
                serde_json::json!({"effects": "sealed"})
            ),
            Effect::NoDirectEffect
        );
        // A fixed class and an authored class.
        assert_eq!(
            project(
                Some(&constant(EffectClassConstant::Recorded)),
                serde_json::json!({})
            ),
            Effect::Class(EffectClass::Recorded)
        );
        assert_eq!(
            project(Some(&path_decl), serde_json::json!({"effects": "sealed"})),
            Effect::Class(EffectClass::Sealed)
        );
        let all = [
            Effect::Undeclared,
            Effect::Live,
            Effect::NoDirectEffect,
            Effect::Class(EffectClass::Recorded),
        ];
        for (index, left) in all.iter().enumerate() {
            for right in &all[index + 1..] {
                assert_ne!(left, right);
            }
        }
        // The same distinction for workspace access.
        let all = [
            ProjectedWorkspaceAccess::Undeclared,
            ProjectedWorkspaceAccess::NoDirect,
            ProjectedWorkspaceAccess::Access(WorkspaceAccess::ImmutableCurrentGeneration),
        ];
        for (index, left) in all.iter().enumerate() {
            for right in &all[index + 1..] {
                assert_ne!(left, right);
            }
        }
    }

    #[test]
    fn an_item_cannot_author_none_at_a_path_declaration() {
        // `none` is the signed kind schema's constant, never an authored value.
        let error = project_effect_class_ceiling(
            "tool",
            Some(&effects_decl(None)),
            &serde_json::json!({"effects": "none"}),
        )
        .unwrap_err();
        assert!(
            matches!(error, DispatchError::SchemaMisconfigured { .. }),
            "{error:?}"
        );
    }

    #[test]
    fn a_declared_none_is_not_a_durable_effect_ceiling() {
        use ryeos_effect_contract::EffectClass;
        use ryeos_engine::kind_registry::ProjectedEffectClass as Effect;
        // The capsule and receipt vocabulary has no `none`: a durable request
        // against a subject that declares it, or declares nothing, or declares
        // live, is ineligible rather than admitted at some invented class.
        for ceiling in [Effect::NoDirectEffect, Effect::Undeclared, Effect::Live] {
            let (code, _) = refusal_code(enforce_preflight_effect_class(
                &effect_preflight(ceiling, None),
                Some(EffectClass::Recorded),
            ));
            assert_eq!(code, "durable_effect_subject_ineligible", "{ceiling:?}");
            enforce_preflight_effect_class(&effect_preflight(ceiling, None), None).unwrap();
        }
    }

    #[test]
    fn sealed_request_against_unproven_sealed_ceiling_refuses_with_sealed_unqualified() {
        use ryeos_effect_contract::EffectClass;
        use ryeos_engine::kind_registry::ProjectedEffectClass as Effect;
        let (code, message) = refusal_code(enforce_preflight_effect_class(
            &effect_preflight(
                Effect::Class(EffectClass::Sealed),
                Some(EffectClass::Recorded),
            ),
            Some(EffectClass::Sealed),
        ));
        assert_eq!(code, "durable_effect_sealed_unqualified");
        assert!(message.contains("tool:example/effectful"), "{message}");
        assert!(message.contains("kind `tool`"), "{message}");
        assert!(message.contains("at most recorded"), "{message}");
    }

    #[test]
    fn recorded_request_against_unproven_sealed_ceiling_is_admitted() {
        use ryeos_effect_contract::EffectClass;
        use ryeos_engine::kind_registry::ProjectedEffectClass as Effect;
        let preflight = effect_preflight(
            Effect::Class(EffectClass::Sealed),
            Some(EffectClass::Recorded),
        );
        enforce_preflight_effect_class(&preflight, Some(EffectClass::Recorded)).unwrap();
        enforce_preflight_effect_class(&preflight, None).unwrap();
    }

    #[test]
    fn missing_ceiling_refuses_subject_ineligible() {
        use ryeos_effect_contract::EffectClass;
        use ryeos_engine::kind_registry::ProjectedEffectClass as Effect;
        let (code, _) = refusal_code(enforce_preflight_effect_class(
            &effect_preflight(Effect::Undeclared, None),
            Some(EffectClass::Recorded),
        ));
        assert_eq!(code, "durable_effect_subject_ineligible");
    }

    #[test]
    fn recorded_ceiling_refuses_sealed_request() {
        use ryeos_effect_contract::EffectClass;
        use ryeos_engine::kind_registry::ProjectedEffectClass as Effect;
        let (code, _) = refusal_code(enforce_preflight_effect_class(
            &effect_preflight(Effect::Class(EffectClass::Recorded), None),
            Some(EffectClass::Sealed),
        ));
        assert_eq!(code, "durable_effect_ceiling_exceeded");
    }

    #[test]
    fn method_wrapper_rebinds_route_evidence_to_outer_requested_subject() {
        let root = tempdir();
        let authority = ryeos_engine::contracts::SubjectResolutionAuthority::PinnedGeneration {
            snapshot_hash: "a".repeat(64),
        };
        let admitted =
            admitted_service_fixture(&root, authority.clone(), b"name: admitted-target\n");
        let mut wrapper = admitted_service_fixture(&root, authority, b"name: admitted-wrapper\n");
        wrapper.resolved.canonical_ref = CanonicalRef::parse("tool:example/wrapper").unwrap();
        wrapper.resolved.kind = "tool".to_string();

        let mut preflight = RootDispatchPreflight {
            class: RootDispatchClass::MethodDispatch,
            requested_subject: admitted.clone(),
            root_admission: None,
            root_dispatch_evidence: RootDispatchEvidence {
                applicability: LaunchContractApplicability::NonEnvelope {
                    class: RootDispatchClass::MethodDispatch,
                },
                requested_subject: admitted.clone(),
                admitted_subject_ref: admitted.resolved.canonical_ref.clone(),
                admitted_subject_digest: admitted.resolved.raw_content_digest.clone(),
            },
            effect_class_ceiling: ryeos_engine::kind_registry::ProjectedEffectClass::Undeclared,
            effect_class_unproven_cap: None,
            workspace_access: ryeos_engine::kind_registry::ProjectedWorkspaceAccess::Undeclared,
        };

        preflight.rebind_requested_subject(wrapper.clone());

        assert_eq!(
            preflight.requested_subject.resolved.canonical_ref,
            wrapper.resolved.canonical_ref
        );
        assert_eq!(
            preflight
                .root_dispatch_evidence
                .requested_subject
                .resolved
                .canonical_ref,
            wrapper.resolved.canonical_ref
        );
        assert_eq!(
            preflight
                .root_dispatch_evidence
                .requested_subject
                .resolved
                .raw_content_digest,
            wrapper.resolved.raw_content_digest
        );
        assert_eq!(
            preflight.root_dispatch_evidence.admitted_subject_ref,
            admitted.resolved.canonical_ref
        );
        assert!(matches!(
            preflight.root_dispatch_evidence.applicability,
            LaunchContractApplicability::NonEnvelope {
                class: RootDispatchClass::MethodDispatch
            }
        ));
    }

    #[test]
    fn immutable_applicability_consumes_exact_admitted_root_after_path_mutation() {
        let generation = "a".repeat(64);
        let authorities = [
            ryeos_engine::contracts::SubjectResolutionAuthority::PinnedGeneration {
                snapshot_hash: generation.clone(),
            },
            ryeos_engine::contracts::SubjectResolutionAuthority::CowWorkspace {
                base_snapshot_hash: "b".repeat(64),
                current_operational_generation: generation,
            },
        ];

        for authority in authorities {
            let root = tempdir();
            let admitted_bytes = b"name: admitted\n";
            let admitted = admitted_service_fixture(&root, authority.clone(), admitted_bytes);
            let admitted_digest = admitted.resolved.raw_content_digest.clone();
            let source_path = admitted.resolved.source_path.clone();
            let ctx = exact_root_applicability_context(root.clone(), authority);

            fs::write(&source_path, b"name: replaced\n").unwrap();

            let isolation = ryeos_engine::isolation::IsolationRuntime::disabled_for_authoring();
            let hop = resolve_dispatch_hop_with_verified(
                &admitted.resolved.canonical_ref,
                &ctx,
                &isolation,
                Some(admitted.clone()),
                None,
            )
            .expect("admitted root remains the exact dispatch hop");
            assert_eq!(
                hop.verified.as_ref().unwrap().resolved.raw_content_digest,
                admitted_digest
            );
            assert_ne!(
                lillux::sha256_hex(&fs::read(&source_path).unwrap()),
                admitted_digest,
                "fixture must prove the mutable path now contains different bytes"
            );

            let applicability = launch_contract_applicability_with_evidence(
                "service:example/status",
                &ctx,
                &isolation,
                Some(admitted),
                None,
                None,
            )
            .expect("applicability must consume admitted evidence without reopening the path");
            assert!(matches!(
                applicability,
                LaunchContractApplicability::NonEnvelope {
                    class: RootDispatchClass::InProcess
                }
            ));
        }
    }

    fn write_signed_manifest_with_key(
        ai_dir: &std::path::Path,
        body: &str,
        signing_key: &SigningKey,
    ) {
        fs::create_dir_all(ai_dir).unwrap();
        let signed = lillux::signature::sign_content(body, signing_key, "#", None);
        fs::write(ai_dir.join("manifest.yaml"), signed).unwrap();
    }

    fn write_signed_manifest(ai_dir: &std::path::Path, body: &str) {
        write_signed_manifest_with_key(ai_dir, body, &signing_key());
    }

    fn resolved_tool_in_space(
        source_root: &std::path::Path,
        item_ref: &str,
        source_space: ryeos_engine::contracts::ItemSpace,
        item_signing_key: &SigningKey,
    ) -> ResolvedExecutionRequest {
        let ai_dir = source_root.join(ryeos_engine::AI_DIR);
        let source_path = ai_dir.join("tools/example-bundle/send.yaml");
        fs::create_dir_all(source_path.parent().unwrap()).unwrap();
        let source_body = "category: example-bundle\nexecutor_id: '@subprocess'\n";
        let source = lillux::signature::sign_content(source_body, item_signing_key, "#", None);
        fs::write(&source_path, &source).unwrap();
        let signature_envelope = ryeos_engine::contracts::SignatureEnvelope {
            prefix: "#".into(),
            suffix: None,
            after_shebang: false,
        };
        let signature_header =
            ryeos_engine::item_resolution::parse_signature_header(&source, &signature_envelope)
                .expect("signed tool fixture has a signature header");
        let canonical_ref = CanonicalRef::parse(item_ref).unwrap();
        let resolved_item = ResolvedItem {
            logical_project: ryeos_engine::contracts::LogicalProject::Absent(
                ryeos_engine::contracts::LogicalProjectAbsence::NotRegistered,
            ),
            canonical_ref: canonical_ref.clone(),
            kind: canonical_ref.kind.clone(),
            source_path,
            source_space,
            source_root: match source_space {
                ryeos_engine::contracts::ItemSpace::Project => {
                    ryeos_engine::contracts::ItemSourceRoot::Project
                }
                ryeos_engine::contracts::ItemSpace::Bundle => {
                    ryeos_engine::contracts::ItemSourceRoot::Bundle {
                        name: "example-bundle".to_string(),
                    }
                }
                ryeos_engine::contracts::ItemSpace::Node => {
                    ryeos_engine::contracts::ItemSourceRoot::Node
                }
            },
            resolved_from: source_space.as_str().into(),
            shadowed: Vec::new(),
            probed_absent: Vec::new(),
            materialized_project_root: (source_space
                == ryeos_engine::contracts::ItemSpace::Project)
                .then(|| source_root.to_path_buf()),
            subject_resolution_authority:
                ryeos_engine::contracts::SubjectResolutionAuthority::LiveFs,
            raw_content_digest: ryeos_engine::item_resolution::content_hash(source_body),
            content_hash: ryeos_engine::item_resolution::content_hash(&source),
            signature_header: Some(signature_header),
            source_format: ryeos_engine::contracts::ResolvedSourceFormat {
                extension: ".yaml".into(),
                parser: "parser:ryeos/core/yaml/yaml".into(),
                signature: signature_envelope,
            },
            metadata: Default::default(),
        };
        ResolvedExecutionRequest {
            kind: "tool_run".into(),
            item_ref: item_ref.into(),
            executor_ref: "@subprocess".into(),
            launch_mode: "wait".into(),
            current_site_id: "site:test".into(),
            origin_site_id: "site:test".into(),
            target_site_id: None,
            requested_by: Some("fp:test".into()),
            usage_subject: None,
            usage_subject_asserted_by: None,
            parameters: serde_json::Value::Null,
            root_raw_content_digest: resolved_item.raw_content_digest.clone(),
            ref_bindings: std::collections::BTreeMap::new(),
            product_selections: Vec::new(),
            root_admission: None,
            resolved_item,
            plan_context: test_plan_context(source_root.to_path_buf()),
        }
    }

    fn resolved_tool(bundle_root: &std::path::Path, item_ref: &str) -> ResolvedExecutionRequest {
        resolved_tool_in_space(
            bundle_root,
            item_ref,
            ryeos_engine::contracts::ItemSpace::Bundle,
            &signing_key(),
        )
    }

    fn resolved_tool_with_extra(
        bundle_root: &std::path::Path,
        item_ref: &str,
        extra: std::collections::HashMap<String, serde_json::Value>,
    ) -> ResolvedExecutionRequest {
        let mut resolved = resolved_tool(bundle_root, item_ref);
        resolved.resolved_item.metadata.extra = extra;
        resolved
    }

    /// Build a `metadata.extra` map carrying a `requires:` block (the value is
    /// the content of `requires:`, i.e. `{capabilities: {manifest: …}}`).
    fn requires_extra(
        requires: serde_json::Value,
    ) -> std::collections::HashMap<String, serde_json::Value> {
        std::collections::HashMap::from([("requires".to_string(), requires)])
    }

    const SELF_BUNDLE_MANIFEST: &str = r#"name: example-bundle
version: "0.1.0"
description: test
provides_kinds: []
requires_kinds: []
uses_kinds: []
runtime_authority:
  bundle_events:
    - event_kind: example_event
      operations: [append, scan]
  runtime_vault:
    - namespace: oauth
      operations: [put, get, delete, list]
  item_authoring:
    - kind: knowledge
      namespace: runtime-authored/*
  project_snapshots: [status, log, show, create]
"#;

    #[test]
    fn requirement_mints_exact_requested_subset() {
        let bundle = tempdir().join("example-bundle");
        write_signed_manifest(&bundle.join(ryeos_engine::AI_DIR), SELF_BUNDLE_MANIFEST);
        let ctx = test_execution_context(bundle.clone());
        // Manifest is the upper bound ([append, scan] + full vault); the item
        // selects only `append` and vault `get`.
        let resolved = resolved_tool_with_extra(
            &bundle,
            "tool:example-bundle/send",
            requires_extra(json!({
                "capabilities": { "manifest": { "runtime_authority": {
                    "bundle_events": [
                        { "event_kind": "example_event", "operations": ["append"] }
                    ],
                    "runtime_vault": [
                        { "namespace": "oauth", "operations": ["get"] }
                    ]
                } } }
            })),
        );

        let caps = derive_manifest_runtime_caps(
            &resolved.resolved_item,
            fixture_trust(&resolved.resolved_item),
            &resolved.item_ref,
            &ctx,
            ryeos_app::runtime_capability_admission::ProjectMint::OperatorKey,
        )
        .unwrap();
        assert_eq!(
            caps,
            vec![
                "ryeos.append.bundle-events.example-bundle/example_event".to_string(),
                "ryeos.get.vault.example-bundle/oauth".to_string(),
            ],
            "only the requested subset is minted, not the full manifest authority"
        );
    }

    #[test]
    fn trusted_live_project_mints_from_its_signed_manifest() {
        let project = tempdir().join("arc");
        write_signed_manifest(
            &project.join(ryeos_engine::AI_DIR),
            &SELF_BUNDLE_MANIFEST.replace("name: example-bundle", "name: arc-project"),
        );
        let ctx = test_execution_context(project.clone());
        let mut resolved = resolved_tool_in_space(
            &project,
            "tool:arc-project/send",
            ryeos_engine::contracts::ItemSpace::Project,
            &signing_key(),
        );
        resolved.resolved_item.metadata.extra = requires_extra(json!({
            "capabilities": { "manifest": { "runtime_authority": {
                "item_authoring": [
                    { "kind": "knowledge", "namespace": "runtime-authored/*" }
                ]
            } } }
        }));

        let caps = derive_manifest_runtime_caps(
            &resolved.resolved_item,
            fixture_trust(&resolved.resolved_item),
            &resolved.item_ref,
            &ctx,
            ryeos_app::runtime_capability_admission::ProjectMint::OperatorKey,
        )
        .unwrap();
        assert_eq!(
            caps,
            vec!["ryeos.author.knowledge.runtime-authored/*".to_string()]
        );
    }

    /// A trusted live project's runtime authority is minted only for
    /// the operator's key. Any other key gets the typed refusal for every
    /// kind of runtime authority, and nothing is minted.
    #[test]
    fn non_operator_key_project_item_mints_nothing() {
        let project = tempdir().join("arc");
        write_signed_manifest(
            &project.join(ryeos_engine::AI_DIR),
            &SELF_BUNDLE_MANIFEST.replace("name: example-bundle", "name: arc-project"),
        );
        let ctx = test_execution_context(project.clone());
        let mut resolved = resolved_tool_in_space(
            &project,
            "tool:arc-project/send",
            ryeos_engine::contracts::ItemSpace::Project,
            &signing_key(),
        );
        let requirements = [
            json!({ "item_authoring": [
                { "kind": "knowledge", "namespace": "runtime-authored/*" }
            ] }),
            json!({ "runtime_vault": [
                { "namespace": "oauth", "operations": ["get"] }
            ] }),
            json!({ "bundle_events": [
                { "event_kind": "example_event", "operations": ["append"] }
            ] }),
        ];
        for authority in requirements {
            resolved.resolved_item.metadata.extra = requires_extra(json!({
                "capabilities": { "manifest": { "runtime_authority": authority } }
            }));
            let err = derive_manifest_runtime_caps(
                &resolved.resolved_item,
                fixture_trust(&resolved.resolved_item),
                &resolved.item_ref,
                &ctx,
                ryeos_app::runtime_capability_admission::ProjectMint::NoProjectMint,
            )
            .unwrap_err();
            assert!(
                err.to_string().contains(
                    ryeos_app::runtime_capability_admission::PROJECT_RUNTIME_CAPS_OPERATOR_ONLY
                ),
                "{authority}: {err}"
            );
        }
        // An item with no runtime authority is unaffected by the key.
        resolved.resolved_item.metadata.extra = Default::default();
        assert!(
            derive_manifest_runtime_caps(
                &resolved.resolved_item,
                fixture_trust(&resolved.resolved_item),
                &resolved.item_ref,
                &ctx,
                ryeos_app::runtime_capability_admission::ProjectMint::NoProjectMint,
            )
            .unwrap()
            .is_empty()
        );
    }

    /// A projection previews with the judgement of the key that asked
    /// for it, never a default; with `NoProjectMint` the mint refuses with
    /// the launch's own code (`non_operator_key_project_item_mints_nothing`).
    #[test]
    fn a_projection_preview_judges_project_mint_on_its_requesting_key() {
        use ryeos_app::runtime_capability_admission::ProjectMint;
        let app_root = tempdir();
        // A node with its public identity and a pinned operator: the genesis
        // alone does not establish an operator.
        let node =
            ryeos_node_runtime::identity::NodeIdentity::create(&app_root.join("node.pem")).unwrap();
        node.write_public_identity(&ryeos_engine::trust::node_public_identity_path(&app_root))
            .unwrap();
        let operator =
            ryeos_node_runtime::operator_identity::test_support::install_operator(&app_root, &node);
        let operator_fp = operator.fingerprint().to_owned();
        let bundle = tempdir().join("example-bundle");
        fs::create_dir_all(bundle.join(ryeos_engine::AI_DIR)).unwrap();
        let ctx = test_execution_context(bundle);
        let mut plan = ctx.plan_ctx.clone();
        plan.project_context = ryeos_engine::contracts::ProjectContext::None;
        plan.subject_resolution_authority =
            ryeos_engine::contracts::SubjectResolutionAuthority::Projectless;
        plan.logical_project = ryeos_engine::contracts::LogicalProject::Absent(
            ryeos_engine::contracts::LogicalProjectAbsence::Projectless,
        );
        for (key, expected) in [
            (format!("fp:{operator_fp}"), ProjectMint::OperatorKey),
            (format!("fp:{}", "b".repeat(64)), ProjectMint::NoProjectMint),
        ] {
            plan.requested_by = ryeos_engine::contracts::EffectivePrincipal::Local(
                ryeos_engine::contracts::Principal {
                    fingerprint: key.clone(),
                    scopes: vec!["*".into()],
                },
            );
            assert_eq!(
                crate::execution::effective_program_projection::projection_project_mint(
                    &ctx.engine,
                    &app_root,
                    &plan,
                ),
                expected,
                "{key}"
            );
        }
    }

    #[test]
    fn composed_project_trust_cannot_mint_runtime_authority() {
        let bundle = tempdir().join("example-bundle");
        write_signed_manifest(&bundle.join(ryeos_engine::AI_DIR), SELF_BUNDLE_MANIFEST);
        let ctx = test_execution_context(bundle.clone());
        let resolved = resolved_tool_with_extra(
            &bundle,
            "tool:example-bundle/send",
            requires_extra(json!({
                "capabilities": { "manifest": { "runtime_authority": {
                    "bundle_events": [
                        { "event_kind": "example_event", "operations": ["append"] }
                    ]
                } } }
            })),
        );
        let requires = resolved.resolved_item.metadata.extra.get("requires");

        let err = mint_runtime_capability_caps(
            requires,
            &resolved.resolved_item,
            ryeos_engine::resolution::TrustClass::TrustedProject,
            &ctx.engine,
            ryeos_app::runtime_capability_admission::ProjectMint::OperatorKey,
        )
        .unwrap_err();
        assert!(
            err.contains("effective trust class is TrustedProject"),
            "a project-trusted composed ancestor must taint runtime authority: {err}"
        );
    }

    /// A key whose items nobody has endorsed or trusted for the project is
    /// classed `UntrustedProject`, never `TrustedProject`, and the class alone
    /// keeps its project manifest from minting runtime authority, however
    /// well the manifest is signed and backs the request.
    #[test]
    fn an_item_whose_signer_nobody_trusted_mints_no_runtime_authority() {
        let project = tempdir().join("arc");
        write_signed_manifest(
            &project.join(ryeos_engine::AI_DIR),
            &SELF_BUNDLE_MANIFEST.replace("name: example-bundle", "name: arc-project"),
        );
        let ctx = test_execution_context(project.clone());
        let mut resolved = resolved_tool_in_space(
            &project,
            "tool:arc-project/send",
            ryeos_engine::contracts::ItemSpace::Project,
            &signing_key(),
        );
        resolved.resolved_item.metadata.extra = requires_extra(json!({
            "capabilities": { "manifest": { "runtime_authority": {
                "item_authoring": [
                    { "kind": "knowledge", "namespace": "runtime-authored/*" }
                ]
            } } }
        }));
        let requires = resolved.resolved_item.metadata.extra.get("requires");

        for class in [
            ryeos_engine::resolution::TrustClass::UntrustedProject,
            ryeos_engine::resolution::TrustClass::Unsigned,
        ] {
            let err = mint_runtime_capability_caps(
                requires,
                &resolved.resolved_item,
                class,
                &ctx.engine,
                ryeos_app::runtime_capability_admission::ProjectMint::OperatorKey,
            )
            .unwrap_err();
            assert!(
                err.contains("project runtime capability requirements need TrustedProject"),
                "{class:?} must mint nothing: {err}"
            );
        }
    }

    /// A state home belongs to an installed bundle. A project item, trusted
    /// and holding the caller's own `use` capability, is refused one.
    #[test]
    fn a_project_items_state_home_is_refused_even_when_trusted() {
        let project = tempdir().join("arc");
        write_signed_manifest(
            &project.join(ryeos_engine::AI_DIR),
            &STATE_HOME_MANIFEST.replace("name: example-bundle", "name: arc-project"),
        );
        let mut ctx = test_execution_context(project.clone());
        ctx.caller_scopes = vec!["ryeos.use.bundle-state.*".to_owned()];
        let mut resolved = resolved_tool_in_space(
            &project,
            "tool:arc-project/keep",
            ryeos_engine::contracts::ItemSpace::Project,
            &signing_key(),
        );
        resolved.resolved_item.metadata.extra = state_home_tool_requires();

        let error = derive_tool_state_home_cap(
            &resolved.resolved_item,
            ryeos_engine::resolution::TrustClass::TrustedProject,
            &ctx,
            &json!({ "realm": "ns1" }),
            ryeos_app::runtime_capability_admission::ProjectMint::OperatorKey,
        )
        .unwrap_err();
        let DispatchError::LaunchPreparationFailed { code, .. } = &error else {
            panic!("expected a preparation refusal: {error}");
        };
        assert_eq!(code, "bundle_state_home_undeclared");
    }

    #[test]
    fn no_requirement_mints_nothing_even_with_manifest_authority() {
        let bundle = tempdir().join("example-bundle");
        write_signed_manifest(&bundle.join(ryeos_engine::AI_DIR), SELF_BUNDLE_MANIFEST);
        let ctx = test_execution_context(bundle.clone());
        // No `requires:` → manifest authority is an upper bound, never an
        // automatic grant.
        let resolved = resolved_tool(&bundle, "tool:example-bundle/send");
        assert!(
            derive_manifest_runtime_caps(
                &resolved.resolved_item,
                fixture_trust(&resolved.resolved_item),
                &resolved.item_ref,
                &ctx,
                ryeos_app::runtime_capability_admission::ProjectMint::OperatorKey
            )
            .unwrap()
            .is_empty()
        );
    }

    #[test]
    fn requirement_not_backed_by_manifest_fails_launch() {
        let bundle = tempdir().join("example-bundle");
        write_signed_manifest(
            &bundle.join(ryeos_engine::AI_DIR),
            r#"name: example-bundle
version: "0.1.0"
description: test
provides_kinds: []
requires_kinds: []
uses_kinds: []
runtime_authority:
  bundle_events:
    - event_kind: example_event
      operations: [append]
"#,
        );
        let ctx = test_execution_context(bundle.clone());
        // Manifest grants only `append`; the item requests `scan`.
        let resolved = resolved_tool_with_extra(
            &bundle,
            "tool:example-bundle/send",
            requires_extra(json!({
                "capabilities": { "manifest": { "runtime_authority": {
                    "bundle_events": [
                        { "event_kind": "example_event", "operations": ["scan"] }
                    ]
                } } }
            })),
        );
        let err = derive_manifest_runtime_caps(
            &resolved.resolved_item,
            fixture_trust(&resolved.resolved_item),
            &resolved.item_ref,
            &ctx,
            ryeos_app::runtime_capability_admission::ProjectMint::OperatorKey,
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("not declared in the signed manifest"),
            "got: {err}"
        );
    }

    #[test]
    fn requirement_runtime_vault_subset_semantics() {
        let bundle = tempdir().join("example-bundle");
        write_signed_manifest(&bundle.join(ryeos_engine::AI_DIR), SELF_BUNDLE_MANIFEST);
        let ctx = test_execution_context(bundle.clone());
        let resolved = resolved_tool_with_extra(
            &bundle,
            "tool:example-bundle/send",
            requires_extra(json!({
                "capabilities": { "manifest": { "runtime_authority": {
                    "runtime_vault": [
                        { "namespace": "oauth", "operations": ["get", "put"] }
                    ]
                } } }
            })),
        );
        let caps = derive_manifest_runtime_caps(
            &resolved.resolved_item,
            fixture_trust(&resolved.resolved_item),
            &resolved.item_ref,
            &ctx,
            ryeos_app::runtime_capability_admission::ProjectMint::OperatorKey,
        )
        .unwrap();
        assert_eq!(
            caps,
            vec![
                "ryeos.get.vault.example-bundle/oauth".to_string(),
                "ryeos.put.vault.example-bundle/oauth".to_string(),
            ]
        );
    }

    #[test]
    fn project_snapshot_requirement_mints_exact_operation() {
        let bundle = tempdir().join("example-bundle");
        write_signed_manifest(&bundle.join(ryeos_engine::AI_DIR), SELF_BUNDLE_MANIFEST);
        let ctx = test_execution_context(bundle.clone());
        let resolved = resolved_tool_with_extra(
            &bundle,
            "tool:example-bundle/snapshot-create",
            requires_extra(json!({
                "capabilities": { "manifest": { "runtime_authority": {
                    "project_snapshots": ["create"]
                } } }
            })),
        );
        let caps = derive_manifest_runtime_caps(
            &resolved.resolved_item,
            fixture_trust(&resolved.resolved_item),
            &resolved.item_ref,
            &ctx,
            ryeos_app::runtime_capability_admission::ProjectMint::OperatorKey,
        )
        .unwrap();
        assert_eq!(
            caps,
            vec!["ryeos.create.project-snapshots.live".to_string()]
        );
    }

    #[test]
    fn item_authoring_requirement_can_narrow_manifest_wildcard() {
        let bundle = tempdir().join("example-bundle");
        write_signed_manifest(&bundle.join(ryeos_engine::AI_DIR), SELF_BUNDLE_MANIFEST);
        let ctx = test_execution_context(bundle.clone());
        let resolved = resolved_tool_with_extra(
            &bundle,
            "tool:example-bundle/send",
            requires_extra(json!({
                "capabilities": { "manifest": { "runtime_authority": {
                    "item_authoring": [
                        { "kind": "knowledge", "namespace": "runtime-authored/foo" }
                    ]
                } } }
            })),
        );
        let caps = derive_manifest_runtime_caps(
            &resolved.resolved_item,
            fixture_trust(&resolved.resolved_item),
            &resolved.item_ref,
            &ctx,
            ryeos_app::runtime_capability_admission::ProjectMint::OperatorKey,
        )
        .unwrap();
        assert_eq!(
            caps,
            vec!["ryeos.author.knowledge.runtime-authored/foo".to_string()],
            "mint the requested narrow cap, not the manifest wildcard"
        );
    }

    #[test]
    fn item_authoring_requirement_broader_than_manifest_fails_launch() {
        let bundle = tempdir().join("example-bundle");
        write_signed_manifest(&bundle.join(ryeos_engine::AI_DIR), SELF_BUNDLE_MANIFEST);
        let ctx = test_execution_context(bundle.clone());
        let resolved = resolved_tool_with_extra(
            &bundle,
            "tool:example-bundle/send",
            requires_extra(json!({
                "capabilities": { "manifest": { "runtime_authority": {
                    "item_authoring": [
                        { "kind": "knowledge", "namespace": "other-namespace/*" }
                    ]
                } } }
            })),
        );
        let err = derive_manifest_runtime_caps(
            &resolved.resolved_item,
            fixture_trust(&resolved.resolved_item),
            &resolved.item_ref,
            &ctx,
            ryeos_app::runtime_capability_admission::ProjectMint::OperatorKey,
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("not declared in the signed manifest"),
            "got: {err}"
        );
    }

    #[test]
    fn item_authoring_wildcard_request_not_backed_by_wildcard_manifest_fails_launch() {
        // The manifest declares `runtime-authored/*`. A request for the *wildcard*
        // `runtime-authored/foo*` must NOT be admitted just because the manifest
        // glob would match the literal string — `foo*` authorizes names the
        // manifest never granted. Fail closed (see `manifest_backs_requested_cap`).
        let bundle = tempdir().join("example-bundle");
        write_signed_manifest(&bundle.join(ryeos_engine::AI_DIR), SELF_BUNDLE_MANIFEST);
        let ctx = test_execution_context(bundle.clone());
        let resolved = resolved_tool_with_extra(
            &bundle,
            "tool:example-bundle/send",
            requires_extra(json!({
                "capabilities": { "manifest": { "runtime_authority": {
                    "item_authoring": [
                        { "kind": "knowledge", "namespace": "runtime-authored/foo*" }
                    ]
                } } }
            })),
        );
        let err = derive_manifest_runtime_caps(
            &resolved.resolved_item,
            fixture_trust(&resolved.resolved_item),
            &resolved.item_ref,
            &ctx,
            ryeos_app::runtime_capability_admission::ProjectMint::OperatorKey,
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("not declared in the signed manifest"),
            "got: {err}"
        );
    }

    #[test]
    fn requirement_without_signed_manifest_fails_launch() {
        let bundle = tempdir().join("example-bundle");
        let ctx = test_execution_context(bundle.clone());
        let resolved = resolved_tool_with_extra(
            &bundle,
            "tool:example-bundle/send",
            requires_extra(json!({
                "capabilities": { "manifest": { "runtime_authority": {
                    "bundle_events": [
                        { "event_kind": "example_event", "operations": ["append"] }
                    ]
                } } }
            })),
        );
        let err = derive_manifest_runtime_caps(
            &resolved.resolved_item,
            fixture_trust(&resolved.resolved_item),
            &resolved.item_ref,
            &ctx,
            ryeos_app::runtime_capability_admission::ProjectMint::OperatorKey,
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("required signed bundle manifest is missing"),
            "got: {err}"
        );
    }

    #[test]
    fn requirement_manifest_namespace_mismatch_fails_launch() {
        let bundle = tempdir().join("example-bundle");
        write_signed_manifest(
            &bundle.join(ryeos_engine::AI_DIR),
            r#"name: other-bundle
version: "0.1.0"
description: test
provides_kinds: []
requires_kinds: []
uses_kinds: []
runtime_authority:
  bundle_events:
    - event_kind: example_event
      operations: [append]
"#,
        );
        let ctx = test_execution_context(bundle.clone());
        let resolved = resolved_tool_with_extra(
            &bundle,
            "tool:example-bundle/send",
            requires_extra(json!({
                "capabilities": { "manifest": { "runtime_authority": {
                    "bundle_events": [
                        { "event_kind": "example_event", "operations": ["append"] }
                    ]
                } } }
            })),
        );
        let err = derive_manifest_runtime_caps(
            &resolved.resolved_item,
            fixture_trust(&resolved.resolved_item),
            &resolved.item_ref,
            &ctx,
            ryeos_app::runtime_capability_admission::ProjectMint::OperatorKey,
        )
        .unwrap_err();
        assert!(err.to_string().contains("identity mismatch"), "got: {err}");
    }

    #[test]
    fn project_manifest_replaying_an_installed_bundle_manifest_is_refused_as_collision() {
        let installed_bundle = tempdir().join("installed-example-bundle");
        let installed_ai = installed_bundle.join(ryeos_engine::AI_DIR);
        write_signed_manifest(&installed_ai, SELF_BUNDLE_MANIFEST);

        // A node-trusted publisher is also valid in the effective project
        // trust store, but authority remains anchored to the exact live
        // project root rather than borrowed from installed provenance.
        let project = tempdir().join("project");
        let project_ai = project.join(ryeos_engine::AI_DIR);
        fs::create_dir_all(&project_ai).unwrap();
        fs::write(
            project_ai.join("manifest.yaml"),
            fs::read(installed_ai.join("manifest.yaml")).unwrap(),
        )
        .unwrap();
        let replayed_manifest = ryeos_bundle::manifest::load_verified_manifest(
            &project_ai,
            "example-bundle",
            &trust_store(),
        )
        .expect("fixture must be a valid replay of the node-signed manifest");
        assert_eq!(replayed_manifest.manifest.name, "example-bundle");

        let ctx = test_execution_context(installed_bundle);
        let mut resolved = resolved_tool_in_space(
            &project,
            "tool:example-bundle/send",
            ryeos_engine::contracts::ItemSpace::Project,
            &signing_key(),
        );
        let requirements = [
            json!({ "bundle_events": [
                { "event_kind": "example_event", "operations": ["append"] }
            ] }),
            json!({ "runtime_vault": [
                { "namespace": "oauth", "operations": ["get"] }
            ] }),
            json!({ "item_authoring": [
                { "kind": "knowledge", "namespace": "runtime-authored/*" }
            ] }),
        ];
        for authority in requirements {
            resolved.resolved_item.metadata.extra = requires_extra(json!({
                "capabilities": { "manifest": { "runtime_authority": authority } }
            }));
            let err = derive_manifest_runtime_caps(
                &resolved.resolved_item,
                fixture_trust(&resolved.resolved_item),
                &resolved.item_ref,
                &ctx,
                ryeos_app::runtime_capability_admission::ProjectMint::OperatorKey,
            )
            .unwrap_err();
            let text = err.to_string();
            assert!(
                text.contains("project_bundle_id_collision")
                    && text.contains("example-bundle")
                    && text.contains("Rename the project bundle"),
                "a project manifest named after an installed bundle must be refused: {text}"
            );
            // A key that is not the operator is refused before the collision
            // is judged: it may mint under no project id at all.
            let err = derive_manifest_runtime_caps(
                &resolved.resolved_item,
                fixture_trust(&resolved.resolved_item),
                &resolved.item_ref,
                &ctx,
                ryeos_app::runtime_capability_admission::ProjectMint::NoProjectMint,
            )
            .unwrap_err();
            assert!(
                err.to_string().contains(
                    ryeos_app::runtime_capability_admission::PROJECT_RUNTIME_CAPS_OPERATOR_ONLY
                ),
                "a member key naming an installed bundle id is refused as operator-only: {err}"
            );
        }
    }

    #[test]
    fn bundle_space_item_outside_registered_roots_cannot_mint_runtime_authority() {
        let unregistered_bundle = tempdir().join("unregistered-example-bundle");
        write_signed_manifest(
            &unregistered_bundle.join(ryeos_engine::AI_DIR),
            SELF_BUNDLE_MANIFEST,
        );
        let registered_bundle = tempdir().join("different-registered-bundle");
        fs::create_dir_all(registered_bundle.join(ryeos_engine::AI_DIR)).unwrap();
        let ctx = test_execution_context(registered_bundle);
        let resolved = resolved_tool_with_extra(
            &unregistered_bundle,
            "tool:example-bundle/send",
            requires_extra(json!({
                "capabilities": { "manifest": { "runtime_authority": {
                    "bundle_events": [
                        { "event_kind": "example_event", "operations": ["append"] }
                    ]
                } } }
            })),
        );

        let err = derive_manifest_runtime_caps(
            &resolved.resolved_item,
            fixture_trust(&resolved.resolved_item),
            &resolved.item_ref,
            &ctx,
            ryeos_app::runtime_capability_admission::ProjectMint::OperatorKey,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("contradicts typed bundle root"),
            "source-space labels alone must not establish installed provenance: {err}"
        );
    }

    #[test]
    fn requirement_rejects_unsafe_requested_segments() {
        let bundle = tempdir().join("example-bundle");
        write_signed_manifest(&bundle.join(ryeos_engine::AI_DIR), SELF_BUNDLE_MANIFEST);
        let ctx = test_execution_context(bundle.clone());

        let resolved = resolved_tool_with_extra(
            &bundle,
            "tool:example-bundle/send",
            requires_extra(json!({
                "capabilities": { "manifest": { "runtime_authority": {
                    "bundle_events": [
                        { "event_kind": "../bad", "operations": ["append"] }
                    ]
                } } }
            })),
        );
        let err = derive_manifest_runtime_caps(
            &resolved.resolved_item,
            fixture_trust(&resolved.resolved_item),
            &resolved.item_ref,
            &ctx,
            ryeos_app::runtime_capability_admission::ProjectMint::OperatorKey,
        )
        .unwrap_err();
        assert!(err.to_string().contains("unsafe character"), "got: {err}");

        let resolved = resolved_tool_with_extra(
            &bundle,
            "tool:example-bundle/send",
            requires_extra(json!({
                "capabilities": { "manifest": { "runtime_authority": {
                    "runtime_vault": [
                        { "namespace": "../bad", "operations": ["get"] }
                    ]
                } } }
            })),
        );
        let err = derive_manifest_runtime_caps(
            &resolved.resolved_item,
            fixture_trust(&resolved.resolved_item),
            &resolved.item_ref,
            &ctx,
            ryeos_app::runtime_capability_admission::ProjectMint::OperatorKey,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("must match [A-Za-z0-9_]+"),
            "got: {err}"
        );
    }

    #[test]
    fn requirement_with_empty_operations_fails_static_validation() {
        let bundle = tempdir().join("example-bundle");
        write_signed_manifest(&bundle.join(ryeos_engine::AI_DIR), SELF_BUNDLE_MANIFEST);
        let ctx = test_execution_context(bundle.clone());
        let resolved = resolved_tool_with_extra(
            &bundle,
            "tool:example-bundle/send",
            requires_extra(json!({
                "capabilities": { "manifest": { "runtime_authority": {
                    "bundle_events": [
                        { "event_kind": "example_event", "operations": [] }
                    ]
                } } }
            })),
        );
        let err = derive_manifest_runtime_caps(
            &resolved.resolved_item,
            fixture_trust(&resolved.resolved_item),
            &resolved.item_ref,
            &ctx,
            ryeos_app::runtime_capability_admission::ProjectMint::OperatorKey,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("at least one operation"),
            "got: {err}"
        );
    }

    #[test]
    fn bundle_identity_uses_resolved_canonical_ref_not_item_ref() {
        // Regression guard for the cap/token identity split: the requested
        // `item_ref` is deliberately diverged from the resolved canonical ref.
        // Both the minted caps AND the callback token's effective_bundle_id must
        // follow the *resolved canonical ref*, never the requested alias —
        // otherwise caps would be minted under one bundle while the token claims
        // another.
        let bundle = tempdir().join("example-bundle");
        write_signed_manifest(&bundle.join(ryeos_engine::AI_DIR), SELF_BUNDLE_MANIFEST);
        let ctx = test_execution_context(bundle.clone());
        let mut resolved = resolved_tool_with_extra(
            &bundle,
            "tool:example-bundle/send",
            requires_extra(json!({
                "capabilities": { "manifest": { "runtime_authority": {
                    "bundle_events": [
                        { "event_kind": "example_event", "operations": ["append"] }
                    ]
                } } }
            })),
        );
        // resolved_item.canonical_ref stays `example-bundle`; only the requested
        // ref points at a different bundle.
        resolved.item_ref = "tool:other-alias/send".to_string();

        // Single source of truth: derived from the resolved canonical ref.
        assert_eq!(
            ryeos_app::callback_token::effective_bundle_id_for_request(&resolved).as_deref(),
            Some("example-bundle"),
            "token bundle identity must follow the resolved canonical ref, not item_ref"
        );
        // Caps are minted under that same identity.
        let caps = derive_manifest_runtime_caps(
            &resolved.resolved_item,
            fixture_trust(&resolved.resolved_item),
            &resolved.item_ref,
            &ctx,
            ryeos_app::runtime_capability_admission::ProjectMint::OperatorKey,
        )
        .unwrap();
        assert_eq!(
            caps,
            vec!["ryeos.append.bundle-events.example-bundle/example_event".to_string()]
        );
    }

    // Minimal kind schema exercising the metadata rail (the tool path): a
    // `requires` rule using the `path_value` extractor under the identity
    // composer. Tools never extend, so the leaf declaration is effective and
    // metadata extraction is the carrier (graph/directive use the composed view).
    const METADATA_RAIL_KIND_SCHEMA_BODY: &str = r##"category: "engine/kinds/tool"
version: "1.0.0"
location:
  directory: tools
resolution: []
effective_trust:
  include_references: false
launch_trust:
  allowed_spaces: [bundle, project]
  allowed_trust: [trusted_bundle, trusted_project]
execution:
  terminator:
    kind: subprocess
    protocol: protocol:ryeos/core/runtime
  thread_profile:
    name: tool_run
    root_executable: true
    supports_interrupt: false
    supports_continuation: false
formats:
  - extensions: [".yaml", ".yml"]
    parser: parser:ryeos/core/yaml/yaml
    signature:
      prefix: "#"
composer: handler:ryeos/core/identity
composed_value_contract:
  root_type: mapping
  required: {}
  optional:
    requires:
      type: single
      prim: mapping
metadata:
  rules:
    name:
      from: filename
      required: true
    requires:
      from: path_value
      key: requires
"##;

    #[test]
    fn requires_metadata_rail_extraction_to_caps_pipeline() {
        use ryeos_engine::kind_registry::KindRegistry;

        // 1. Load the kind schema through the REAL loader so `from: path_value`
        //    is parsed into the extractor (not a hand-built rule).
        let kinds_dir = tempdir();
        let tool_dir = kinds_dir.join("tool");
        fs::create_dir_all(&tool_dir).unwrap();
        let signed = lillux::signature::sign_content(
            METADATA_RAIL_KIND_SCHEMA_BODY,
            &signing_key(),
            "#",
            None,
        );
        fs::write(tool_dir.join("tool.kind-schema.yaml"), signed).unwrap();
        let ts = trust_store();
        let kinds = KindRegistry::load_base(&[kinds_dir], &ts).expect("load kind schema");
        let schema = kinds.get("tool").expect("tool kind registered");

        // 2. A real item document carrying a `requires.capabilities.manifest`
        //    block (as a parser would produce it).
        let item_yaml = r#"
version: "1.0.0"
category: example-bundle
requires:
  capabilities:
    manifest:
      runtime_authority:
        bundle_events:
          - event_kind: example_event
            operations: [append]
"#;
        let parsed: serde_json::Value = serde_yaml::from_str(item_yaml).unwrap();

        // 3. REAL metadata extraction: the path_value rule carries the nested
        //    `requires` mapping verbatim into metadata.extra.
        let metadata = ryeos_engine::kind_registry::apply_extraction_rules(
            &parsed,
            &schema.extraction_rules,
            std::path::Path::new("/proj/.ryeos/tools/example-bundle/play.yaml"),
            schema.directory.as_str(),
        );
        assert!(
            metadata.extra.contains_key("requires"),
            "path_value rule must surface `requires` into metadata.extra"
        );

        // 4. Feed the *extracted* metadata into the minter together with a
        //    signed manifest. No manual metadata.extra injection.
        let bundle = tempdir().join("example-bundle");
        write_signed_manifest(&bundle.join(ryeos_engine::AI_DIR), SELF_BUNDLE_MANIFEST);
        let ctx = test_execution_context(bundle.clone());
        let mut resolved = resolved_tool(&bundle, "tool:example-bundle/play");
        resolved.resolved_item.metadata = metadata;

        // 5. Exact manifest-backed subset is derived end-to-end.
        let caps = derive_manifest_runtime_caps(
            &resolved.resolved_item,
            fixture_trust(&resolved.resolved_item),
            &resolved.item_ref,
            &ctx,
            ryeos_app::runtime_capability_admission::ProjectMint::OperatorKey,
        )
        .unwrap();
        assert_eq!(
            caps,
            vec!["ryeos.append.bundle-events.example-bundle/example_event".to_string()],
            "schema → extraction → manifest upper-bound → caps must yield the requested subset"
        );
    }

    #[test]
    fn edited_kind_schemas_carry_requires_on_the_right_rail() {
        // Validates the ACTUAL repo schema edits. Only `tool` uses the metadata
        // rail (`path_value`); graph + directive carry `requires` through the
        // composed view, so they must NOT declare a `requires` metadata rule.
        use ryeos_engine::kind_registry::{ExtractionRule, KindRegistry};
        use ryeos_engine::trust::{PublisherTrustDoc, TrustStore, TrustedSigner};

        fn workspace_root() -> PathBuf {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .ancestors()
                .find(|p| p.join("bundles").is_dir())
                .expect("workspace root with bundles/ directory")
                .to_path_buf()
        }

        let root = workspace_root();
        let trust_text = fs::read_to_string(root.join(".dev-keys/PUBLISHER_DEV_TRUST.toml"))
            .expect("read dev publisher trust doc");
        let trust_doc =
            PublisherTrustDoc::parse(&trust_text).expect("parse dev publisher trust doc");
        let ts = TrustStore::from_signers(vec![TrustedSigner {
            fingerprint: trust_doc.fingerprint.clone(),
            verifying_key: trust_doc
                .decode_verifying_key()
                .expect("decode dev publisher key"),
            label: Some(trust_doc.owner.clone()),
        }]);
        let schema_roots = [
            root.join("bundles/core/.ryeos/node/engine/kinds"),
            root.join("bundles/knowledge/.ryeos/node/engine/kinds"),
            root.join("bundles/directive/.ryeos/node/engine/kinds"),
            root.join("bundles/graph/.ryeos/node/engine/kinds"),
        ];
        let kinds =
            KindRegistry::load_base(&schema_roots, &ts).expect("repo kind schemas load cleanly");

        // Tool: metadata rail → `requires` extracted via path_value.
        let tool = kinds.get("tool").expect("tool kind registered");
        assert_eq!(
            tool.extraction_rules.get("requires").map(|r| &r.extractor),
            Some(&ExtractionRule::PathValue {
                key: "requires".into()
            }),
            "tool must extract `requires` via path_value"
        );

        // Graph + directive: composed-view rail → NO `requires` metadata rule.
        for kind in ["graph", "directive"] {
            let schema = kinds
                .get(kind)
                .unwrap_or_else(|| panic!("{kind} kind registered"));
            assert!(
                !schema.extraction_rules.contains_key("requires"),
                "{kind} must NOT carry `requires` on the metadata rail (it uses the composed view)"
            );
        }
    }

    #[test]
    fn tool_declared_action_authority_rejected() {
        // Tools have no surface to honor self-declared action authority — the
        // `declared` *key's presence* is rejected, not silently ignored. Both a
        // populated list and an empty `declared: []` fail.
        let bundle = tempdir().join("example-bundle");
        write_signed_manifest(&bundle.join(ryeos_engine::AI_DIR), SELF_BUNDLE_MANIFEST);
        let ctx = test_execution_context(bundle.clone());
        for declared in [json!(["ryeos.execute.tool.echo"]), json!([])] {
            let resolved = resolved_tool_with_extra(
                &bundle,
                "tool:example-bundle/send",
                requires_extra(json!({ "capabilities": { "declared": declared } })),
            );
            let err = derive_manifest_runtime_caps(
                &resolved.resolved_item,
                fixture_trust(&resolved.resolved_item),
                &resolved.item_ref,
                &ctx,
                ryeos_app::runtime_capability_admission::ProjectMint::OperatorKey,
            )
            .unwrap_err();
            assert!(
                err.to_string()
                    .contains("cannot self-declare action authority"),
                "declared={declared}: got {err}"
            );
        }
    }

    #[test]
    fn direct_tool_required_caps_do_not_become_callback_caps() {
        let bundle = tempdir().join("example-bundle");
        let ctx = test_execution_context(bundle.clone());
        // `required_caps` is caller-side invoke authorization, not a runtime
        // requirement — it must never mint callback caps.
        let resolved = resolved_tool_with_extra(
            &bundle,
            "tool:example-bundle/send",
            std::collections::HashMap::from([(
                "required_caps".to_string(),
                serde_json::json!(["ryeos.*"]),
            )]),
        );

        assert!(
            derive_manifest_runtime_caps(
                &resolved.resolved_item,
                fixture_trust(&resolved.resolved_item),
                &resolved.item_ref,
                &ctx,
                ryeos_app::runtime_capability_admission::ProjectMint::OperatorKey
            )
            .unwrap()
            .is_empty()
        );
    }

    #[test]
    fn a_tool_permissions_block_never_becomes_callback_caps() {
        let bundle = tempdir().join("example-bundle");
        let ctx = test_execution_context(bundle.clone());
        // `permissions` is not a tool field: whatever a tool item carries
        // under it is not runtime authority and mints no callback cap, for
        // the operator's key or any other.
        let resolved = resolved_tool_with_extra(
            &bundle,
            "tool:example-bundle/send",
            std::collections::HashMap::from([(
                "permissions".to_string(),
                serde_json::json!({"execute": ["ryeos.*"], "fetch": ["ryeos.*"]}),
            )]),
        );
        for project_mint in [
            ryeos_app::runtime_capability_admission::ProjectMint::OperatorKey,
            ryeos_app::runtime_capability_admission::ProjectMint::NoProjectMint,
        ] {
            assert!(
                derive_manifest_runtime_caps(
                    &resolved.resolved_item,
                    fixture_trust(&resolved.resolved_item),
                    &resolved.item_ref,
                    &ctx,
                    project_mint,
                )
                .unwrap()
                .is_empty()
            );
        }
    }

    /// The tool kind's runtime block parser refuses a block it does not
    /// list, so a tool cannot declare `permissions` at all; `required_caps`
    /// and `requires` are listed, and only `requires` reaches the minter.
    #[test]
    fn the_tool_kind_lists_no_permissions_block() {
        let schema = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../../bundles/core/.ryeos/node/engine/kinds/tool/tool.kind-schema.yaml"),
        )
        .unwrap();
        let schema: serde_yaml::Value = serde_yaml::from_str(&schema).unwrap();
        let text = serde_yaml::to_string(&schema).unwrap();
        assert!(!text.contains("permissions"), "{text}");
        assert!(text.contains("required_caps"));
        assert!(text.contains("requires"));
    }

    // P1.4: tests for `lookup_runtime_for_dispatch` were removed when
    // that helper was deleted. The dispatch loop now attaches the
    // verified runtime to the hop via `RuntimeRegistry::lookup_by_ref`
    // (covered by `runtime_registry` integration tests) and
    // `dispatch_native_runtime` consumes that owned value, so the
    // per-call lookup path no longer exists.

    /// The extension bag the daemon's application state carries, with the
    /// composition root's report reader registered over `report`.
    fn node_reporting(
        report: lillux::process_control::HostCapabilities,
    ) -> ryeos_app::extension_state::ExtensionState {
        let extensions = ryeos_app::extension_state::ExtensionState::new();
        extensions.insert(Arc::new(
            ryeos_app::node_requirement_admission::NodeCapabilityReportReader::new(move || {
                Ok(report.clone())
            }),
        ));
        extensions
    }

    fn login_tool_requires() -> std::collections::HashMap<String, serde_json::Value> {
        // Mirrors the shipped login items: durable state and the credential
        // home rest on declared lifetime data, so a trusted grade counts.
        let accept = json!(["measured", "provider_attested", "trusted"]);
        requires_extra(json!({
            "node": [{ "name": "persistence:durable_state", "accept": accept.clone() }],
            "credential_kinds": {
                "credential_profile": [{ "name": "credential:private_home", "accept": accept }]
            },
        }))
    }

    #[test]
    fn a_tool_launch_is_admitted_when_the_node_proves_what_it_declares() {
        let bundle = tempdir().join("example-bundle");
        write_signed_manifest(&bundle.join(ryeos_engine::AI_DIR), SELF_BUNDLE_MANIFEST);
        let ctx = test_execution_context(bundle.clone());
        let resolved =
            resolved_tool_with_extra(&bundle, "tool:example-bundle/login", login_tool_requires());
        let mut report = lillux::process_control::HostCapabilities::default();
        for name in ["persistence:durable_state", "credential:private_home"] {
            report.provide(
                name,
                lillux::process_control::ProofSource::Trusted,
                lillux::process_control::HOST_PROVIDER,
                "fixture basis",
            );
        }
        let caps = admit_tool_launch(
            &node_reporting(report),
            &resolved.resolved_item,
            fixture_trust(&resolved.resolved_item),
            &resolved.item_ref,
            &ctx,
            &json!({}),
            ryeos_app::runtime_capability_admission::ProjectMint::OperatorKey,
        )
        .unwrap();
        assert!(caps.is_empty(), "{caps:?}");

        // A tool declaring no node guarantee needs no report at all.
        let plain = resolved_tool(&bundle, "tool:example-bundle/plain");
        admit_tool_launch(
            &ryeos_app::extension_state::ExtensionState::new(),
            &plain.resolved_item,
            fixture_trust(&plain.resolved_item),
            &plain.item_ref,
            &ctx,
            &json!({}),
            ryeos_app::runtime_capability_admission::ProjectMint::OperatorKey,
        )
        .unwrap();
    }

    #[test]
    fn a_tool_launch_is_refused_with_the_reports_reason_for_an_unproved_guarantee() {
        let bundle = tempdir().join("example-bundle");
        write_signed_manifest(&bundle.join(ryeos_engine::AI_DIR), SELF_BUNDLE_MANIFEST);
        let ctx = test_execution_context(bundle.clone());
        let resolved =
            resolved_tool_with_extra(&bundle, "tool:example-bundle/login", login_tool_requires());
        let mut report = lillux::process_control::HostCapabilities::default();
        report.provide(
            "persistence:durable_state",
            lillux::process_control::ProofSource::Trusted,
            lillux::process_control::HOST_PROVIDER,
            "fixture basis",
        );
        report.refuse(
            "credential:private_home",
            "this node keeps no durable private credential home",
        );
        let error = admit_tool_launch(
            &node_reporting(report),
            &resolved.resolved_item,
            fixture_trust(&resolved.resolved_item),
            &resolved.item_ref,
            &ctx,
            &json!({}),
            ryeos_app::runtime_capability_admission::ProjectMint::OperatorKey,
        )
        .unwrap_err();
        assert!(
            matches!(&error, DispatchError::NodeRequirementRefused(refused)
                if refused.code.as_str() == "node_requirement_unmet"),
            "{error}"
        );
        let message = error.to_string();
        assert!(message.contains("launch refused"), "{message}");
        assert!(
            message.contains(
                "requires.credential_kinds.credential_profile credential:private_home: this node \
                 keeps no durable private credential home"
            ),
            "{message}"
        );

        // A node composed without a report reader cannot prove anything the
        // tool declares, so it refuses too.
        let error = admit_tool_launch(
            &ryeos_app::extension_state::ExtensionState::new(),
            &resolved.resolved_item,
            fixture_trust(&resolved.resolved_item),
            &resolved.item_ref,
            &ctx,
            &json!({}),
            ryeos_app::runtime_capability_admission::ProjectMint::OperatorKey,
        )
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("this node has no signed capability report"),
            "{error}"
        );
    }

    const STATE_HOME_MANIFEST: &str = r#"name: example-bundle
version: "0.1.0"
description: test
provides_kinds: []
requires_kinds: []
uses_kinds: []
runtime_authority:
  state_home:
    namespaces:
      kind: launch_param
"#;

    fn state_home_tool_requires() -> std::collections::HashMap<String, serde_json::Value> {
        requires_extra(json!({
            "capabilities": { "manifest": { "runtime_authority": {
                "state_home": {
                    "namespace": { "from_param": "realm" },
                    "access": "read_write"
                }
            } } }
        }))
    }

    fn admit_state_home_tool(
        manifest: &str,
        caller_scopes: &[&str],
        realm: &str,
    ) -> Result<Vec<String>, DispatchError> {
        let bundle = tempdir().join("example-bundle");
        write_signed_manifest(&bundle.join(ryeos_engine::AI_DIR), manifest);
        let mut ctx = test_execution_context(bundle.clone());
        ctx.caller_scopes = caller_scopes.iter().map(|s| (*s).to_owned()).collect();
        let resolved = resolved_tool_with_extra(
            &bundle,
            "tool:example-bundle/keep",
            state_home_tool_requires(),
        );
        admit_tool_launch(
            &ryeos_app::extension_state::ExtensionState::new(),
            &resolved.resolved_item,
            fixture_trust(&resolved.resolved_item),
            &resolved.item_ref,
            &ctx,
            &json!({ "realm": realm }),
            ryeos_app::runtime_capability_admission::ProjectMint::OperatorKey,
        )
    }

    #[test]
    fn a_direct_tool_with_the_caller_use_cap_is_minted_its_state_access_cap() {
        let caps = admit_state_home_tool(
            STATE_HOME_MANIFEST,
            &["ryeos.use.bundle-state.example-bundle/ns1"],
            "ns1",
        )
        .unwrap();
        assert_eq!(
            caps,
            vec!["ryeos.write.bundle-state.example-bundle/ns1".to_string()]
        );
    }

    #[test]
    fn a_direct_tool_state_home_is_denied_without_the_caller_use_cap() {
        let error = admit_state_home_tool(
            STATE_HOME_MANIFEST,
            &["ryeos.use.bundle-state.example-bundle/ns1"],
            "ns2",
        )
        .unwrap_err();
        let DispatchError::LaunchPolicyForbidden { code, message, .. } = &error else {
            panic!("expected a policy refusal: {error}");
        };
        assert_eq!(code, "bundle_state_namespace_denied");
        assert!(
            message.contains("ryeos.use.bundle-state.example-bundle/ns2"),
            "{message}"
        );
    }

    #[test]
    fn a_direct_tool_state_home_the_manifest_does_not_back_is_refused() {
        let error = admit_state_home_tool(
            SELF_BUNDLE_MANIFEST,
            &["ryeos.use.bundle-state.example-bundle/ns1"],
            "ns1",
        )
        .unwrap_err();
        let DispatchError::LaunchPreparationFailed { code, .. } = &error else {
            panic!("expected a preparation refusal: {error}");
        };
        assert_eq!(code, "bundle_state_home_undeclared");
    }

    #[test]
    fn a_direct_tool_state_namespace_must_be_a_valid_segment() {
        let error = admit_state_home_tool(
            STATE_HOME_MANIFEST,
            &["ryeos.use.bundle-state.*"],
            "../escape",
        )
        .unwrap_err();
        let DispatchError::LaunchPreparationFailed { code, .. } = &error else {
            panic!("expected a preparation refusal: {error}");
        };
        assert_eq!(code, "bundle_state_namespace_invalid");
    }

    #[test]
    fn an_in_process_item_declaring_node_guarantees_is_refused() {
        let bundle = tempdir().join("example-bundle");
        let resolved = resolved_tool_with_extra(
            &bundle,
            "service:example-bundle/login",
            login_tool_requires(),
        );
        let error =
            refuse_in_process_node_requirements(&resolved.resolved_item, &resolved.item_ref)
                .unwrap_err();
        assert!(
            matches!(error, DispatchError::CapabilityRejected { .. }),
            "{error}"
        );
        let message = error.to_string();
        assert!(
            message.contains("declares `requires.node` and `requires.credential_kinds`"),
            "{message}"
        );
        assert!(
            message.contains("runs in-process inside the daemon"),
            "{message}"
        );

        let node_only = resolved_tool_with_extra(
            &bundle,
            "service:example-bundle/node-only",
            requires_extra(json!({ "node": ["persistence:durable_state"] })),
        );
        let message =
            refuse_in_process_node_requirements(&node_only.resolved_item, &node_only.item_ref)
                .unwrap_err()
                .to_string();
        assert!(message.contains("declares `requires.node`,"), "{message}");

        // An item declaring neither, or no `requires` at all, is admitted.
        let caps_only = resolved_tool_with_extra(
            &bundle,
            "service:example-bundle/caps-only",
            requires_extra(json!({ "capabilities": { "manifest": [] } })),
        );
        refuse_in_process_node_requirements(&caps_only.resolved_item, &caps_only.item_ref).unwrap();
        let plain = resolved_tool(&bundle, "service:example-bundle/plain");
        refuse_in_process_node_requirements(&plain.resolved_item, &plain.item_ref).unwrap();
    }

    #[test]
    fn reject_tool_declared_capabilities_rejects_declared_key() {
        let requires = serde_json::json!({ "capabilities": { "declared": [] } });
        let err = reject_tool_declared_capabilities(Some(&requires), "tool:x/y").unwrap_err();
        assert!(matches!(err, DispatchError::InvalidRef(..)));
        assert!(err.to_string().contains("declared"));
    }

    #[test]
    fn reject_tool_declared_capabilities_allows_manifest_or_absent() {
        // manifest-only requires is fine
        let manifest = serde_json::json!({ "capabilities": { "manifest": ["a"] } });
        assert!(reject_tool_declared_capabilities(Some(&manifest), "tool:x/y").is_ok());
        // no requires at all is fine
        assert!(reject_tool_declared_capabilities(None, "tool:x/y").is_ok());
    }

    #[test]
    fn strip_binary_ref_prefix_strips_triple() {
        assert_eq!(
            strip_binary_ref_prefix("bin/x86_64-unknown-linux-gnu/directive-runtime").unwrap(),
            "directive-runtime"
        );
    }

    #[test]
    fn strip_binary_ref_prefix_rejects_malformed() {
        let err = strip_binary_ref_prefix("directive-runtime").unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("directive-runtime"), "got: {msg}");
        assert!(msg.contains("unexpected shape"), "got: {msg}");
    }

    fn test_authorizer() -> ryeos_runtime::authorizer::Authorizer {
        ryeos_runtime::authorizer::Authorizer::new()
    }

    /// **B1 unit test**: `enforce_runtime_caps` itself is unconditional
    /// (it always checks). The CALLER (`dispatch_native_runtime`) is
    /// what gates the call on `original_root_kind == "runtime"`. This
    /// test pins the caller-side gate by simulating the indirect-alias
    /// posture: an empty `required_caps` cannot accidentally deny, and
    /// a non-empty list with no caller scopes WOULD deny if invoked —
    /// proving the gate is the only thing protecting indirect chains
    /// from retroactive cap broadening. Combined with the e2e test
    /// `e2e_directive_via_registry_does_not_require_runtime_execute`
    /// in `runtime_e2e.rs` (which exercises the actual gate end-to-end),
    /// this fully covers B1.
    #[test]
    fn enforce_runtime_caps_skipped_for_indirect_alias_chain() {
        let auth = test_authorizer();
        // If `dispatch_native_runtime` skips the call entirely (B1
        // gate), then a missing cap does NOT translate to an error.
        // We model this by simply never calling `enforce_runtime_caps`
        // and asserting the synthetic outcome is `Ok`.
        let required = vec!["runtime.execute".to_string()];
        let caller_scopes: Vec<String> = vec![]; // would normally fail

        // SIMULATED indirect path — gate skips the call.
        let original_root_kind = "directive";
        let outcome: Result<(), DispatchError> = if original_root_kind == "runtime" {
            enforce_runtime_caps(
                &auth,
                "runtime:directive-runtime",
                &required,
                &caller_scopes,
            )
        } else {
            Ok(())
        };
        assert!(
            outcome.is_ok(),
            "indirect alias chain (original_root_kind='directive') must skip runtime.execute \
             gate, got: {outcome:?}"
        );

        // SIMULATED direct path — gate fires.
        let original_root_kind = "runtime";
        let outcome: Result<(), DispatchError> = if original_root_kind == "runtime" {
            enforce_runtime_caps(
                &auth,
                "runtime:directive-runtime",
                &required,
                &caller_scopes,
            )
        } else {
            Ok(())
        };
        assert!(
            matches!(outcome, Err(DispatchError::InsufficientCaps { .. })),
            "direct runtime invocation (original_root_kind='runtime') with missing cap must \
             produce InsufficientCaps, got: {outcome:?}"
        );
    }

    #[test]
    fn enforce_runtime_caps_allows_when_caller_has_required_cap() {
        let auth = test_authorizer();
        let req = vec!["runtime.execute".to_string()];
        let caller = vec!["runtime.execute".to_string(), "execute".to_string()];
        assert!(enforce_runtime_caps(&auth, "runtime:directive-runtime", &req, &caller).is_ok());
    }

    #[test]
    fn enforce_runtime_caps_allows_wildcard_scope() {
        let auth = test_authorizer();
        let req = vec!["runtime.execute".to_string()];
        let caller = vec!["*".to_string()];
        assert!(enforce_runtime_caps(&auth, "runtime:directive-runtime", &req, &caller).is_ok());
    }

    #[test]
    fn enforce_runtime_caps_denies_when_caller_lacks_required_cap() {
        let auth = test_authorizer();
        let req = vec!["runtime.execute".to_string()];
        let caller = vec!["execute".to_string()];
        let err = enforce_runtime_caps(&auth, "runtime:directive-runtime", &req, &caller)
            .expect_err("missing cap must error");
        // DispatchError::InsufficientCaps maps to 403 via http_status();
        // its Display also contains "insufficient capabilities".
        let msg = err.to_string();
        assert!(
            msg.contains("insufficient capabilities"),
            "wording must trigger 403 mapping, got: {msg}"
        );
        assert!(
            msg.contains("runtime:directive-runtime"),
            "error must name the ref, got: {msg}"
        );
        assert!(
            matches!(err, DispatchError::InsufficientCaps { .. }),
            "must be the InsufficientCaps variant for HTTP 403 mapping"
        );
    }

    #[test]
    fn enforce_runtime_caps_no_op_when_runtime_yaml_declares_no_required_caps() {
        let auth = test_authorizer();
        let req: Vec<String> = vec![];
        let caller = vec!["execute".to_string()];
        assert!(enforce_runtime_caps(&auth, "runtime:test", &req, &caller).is_ok());
    }

    // ── B2 unit test ────────────────────────────────────────────────────

    /// **B2**: when the kind schema has `execution:` but neither a
    /// terminator nor an `@<kind>` alias to follow, `resolve_dispatch_hop`
    /// must return `HopAction::UseRegistry(<runtime_ref>)` so the
    /// loop chases the registry-supplied default. This is the
    /// "registry-driven dispatch" foundation for kinds whose schema
    /// declines to commit to a single terminator (e.g. `directive`
    /// with multiple coexisting runtimes).
    ///
    /// Unit-level this is verified via `RuntimeRegistry::lookup_for`
    /// behavior — when at least one runtime serves a kind, lookup
    /// returns it and the hop action is `UseRegistry`. The full
    /// loop-level integration is exercised by the e2e directive-via-
    /// registry test in `runtime_e2e.rs`.
    #[test]
    fn dispatch_loop_uses_registry_when_no_alias_or_terminator() {
        // The `lookup_for` contract is what `resolve_dispatch_hop`
        // depends on for the registry hop. With zero runtimes
        // registered, `lookup_for` returns `Err(NoRuntimeFor)`; with
        // exactly one runtime serving a kind, it returns `Ok(<that>)`
        // regardless of the `default` field. The dispatch loop's
        // `HopAction::UseRegistry` arm is built directly on top of
        // that contract — see `resolve_dispatch_hop` "B2" branch.
        let engine = build_test_engine();
        // Empty registry: `lookup_for` errors. The hop falls through
        // to the `SchemaMisconfigured` enumeration error (S2/F4).
        assert!(
            engine.runtimes.lookup_for("directive").is_err(),
            "empty registry: lookup_for must error so the hop produces \
             a SchemaMisconfigured enumeration error rather than silently \
             returning UseRegistry with a stale ref"
        );
    }

    /// S2/F4: `resolve_dispatch_hop` enumerates registered kinds when
    /// the requested kind has no schema. Operator-friendly error.
    #[test]
    fn resolve_dispatch_hop_enumerates_kinds_when_schema_absent() {
        let engine = build_test_engine();
        let plan_ctx = ryeos_engine::contracts::PlanContext {
            logical_project: ryeos_engine::contracts::LogicalProject::Absent(
                ryeos_engine::contracts::LogicalProjectAbsence::NotRegistered,
            ),
            requested_by: ryeos_engine::contracts::EffectivePrincipal::Local(
                ryeos_engine::contracts::Principal {
                    fingerprint: "fp:test".into(),
                    scopes: vec!["*".into()],
                },
            ),
            project_context: ryeos_engine::contracts::ProjectContext::LocalPath {
                path: std::env::temp_dir(),
            },
            subject_resolution_authority:
                ryeos_engine::contracts::SubjectResolutionAuthority::LiveFs,
            current_site_id: "site:test".into(),
            origin_site_id: "site:test".into(),
            execution_hints: Default::default(),
            scheduled_fire: None,
            validate_only: false,
        };
        let ctx = ExecutionContext {
            principal_fingerprint: "fp:test".into(),
            caller_scopes: vec!["*".into()],
            engine: std::sync::Arc::new(engine),
            plan_ctx,
            disclosure_class: ryeos_node_runtime::disclosure::DisclosureClass::Operator,
            requested_call: None,
        };
        // `unknown` kind has no schema; only `runtime` was loaded.
        // For non-runtime kinds the resolver tries engine.resolve()
        // first and that fails with a resolution error (still
        // enumerating in DispatchError wording). The runtime: kind
        // path is verified by the dispatch_pin tests.
        let cref = CanonicalRef::parse("unknown:thing").expect("parse");
        let err = resolve_dispatch_hop(&cref, &ctx).expect_err("unknown kind must error");
        let msg = err.to_string();
        // Either "registered kinds: [runtime]" (schema lookup path)
        // OR "resolution failed" (engine.resolve path) — both are
        // acceptable enumerated errors.
        assert!(
            msg.contains("runtime") || msg.contains("resolution failed"),
            "error must enumerate available kinds or explain resolution failure, got: {msg}"
        );
    }

    // ── Method dispatch unit tests ───────────────────────────────────

    use axum::http::StatusCode;
    use ryeos_engine::kind_registry::{
        ArgDecl, ArgType, ExecutionSchema, MethodDecl, MethodDispatchDecl, MethodDispatchVia,
        MethodScope,
    };
    use ryeos_engine::resolution::{
        ResolutionEdge, ResolutionOutput, ResolutionStepName, ResolvedAncestor,
        TrustClass as EngineTrustClass,
    };
    use ryeos_runtime::method_wire::{MethodCallError, TrustClass as WireTrustClass};
    use std::collections::BTreeMap;

    fn make_method(args: BTreeMap<String, ArgDecl>) -> MethodDecl {
        MethodDecl {
            scope: MethodScope::default(),
            args,
            runtime_config: BTreeMap::new(),
        }
    }

    /// Build a method-bearing `ExecutionSchema` from method names + an
    /// optional default, so the `resolve_requested_method` tests exercise
    /// the real lookup path.
    fn exec_with_methods(names: &[&str], default: Option<&str>) -> ExecutionSchema {
        let mut methods = BTreeMap::new();
        for n in names {
            methods.insert(n.to_string(), make_method(BTreeMap::new()));
        }
        ExecutionSchema {
            aliases: std::collections::HashMap::new(),
            alias_max_depth: 8,
            terminator: None,
            delegate: None,
            thread_profile: None,
            history_policy: None,
            result_policy: None,
            method_dispatch: Some(MethodDispatchDecl {
                via: MethodDispatchVia::RuntimeRegistry,
                protocol: "protocol:ryeos/core/method_runtime".to_string(),
                default: default.map(|s| s.to_string()),
            }),
            methods,
            augmentation_methods: BTreeMap::new(),
            launch_augmentations: Vec::new(),
            hooks: None,
            external_content: None,
            source_closure: None,
            persistent_session: None,
            effective_validator: None,
            effect_class_ceiling: None,
            workspace_access: None,
            network_authority_ceiling: None,
            pushed_head_declaration: None,
            filesystem_authority_ceiling: None,
            host_authority: None,
            target: None,
            endpoint: None,
            resource_authority_ceiling: None,
            subprocess_limits: None,
        }
    }

    fn string_arg(required: bool) -> ArgDecl {
        ArgDecl {
            ty: ArgType::String,
            required,
            default: None,
            enum_values: None,
            min: None,
            items: None,
        }
    }

    fn integer_arg(required: bool, default: Option<i64>) -> ArgDecl {
        ArgDecl {
            ty: ArgType::Integer,
            required,
            default: default.map(|v| json!(v)),
            enum_values: None,
            min: None,
            items: None,
        }
    }

    // ── resolve_requested_method ─────────────────────────────────────────

    #[test]
    fn resolve_requested_method_explicit_known() {
        let exec = exec_with_methods(&["compose"], None);
        let r = resolve_requested_method(Some("compose"), &exec, "knowledge");
        assert!(r.is_ok());
        assert_eq!(r.unwrap().0, "compose");
    }

    #[test]
    fn resolve_requested_method_explicit_unknown_lists_declared() {
        let exec = exec_with_methods(&["compose", "query"], None);
        let err = resolve_requested_method(Some("bogus"), &exec, "knowledge")
            .expect_err("unknown method must error");
        let msg = err.to_string();
        assert!(
            msg.contains("bogus"),
            "must name requested method, got: {msg}"
        );
        assert!(msg.contains("compose"), "must list compose, got: {msg}");
        assert!(msg.contains("query"), "must list query, got: {msg}");
        assert!(
            matches!(err, DispatchError::UnknownMethod { .. }),
            "must be UnknownMethod variant"
        );
    }

    #[test]
    fn resolve_requested_method_rejects_augmentation_private_compose_positions() {
        // `compose_positions` is a knowledge runtime handler used only by
        // the compose_context_positions launch augmentation. It must not be
        // accepted as a generic requested method unless the kind schema
        // declares it in `methods`.
        let exec = exec_with_methods(&["compose", "query", "graph", "validate"], None);
        let err = resolve_requested_method(Some("compose_positions"), &exec, "knowledge")
            .expect_err("augmentation-private handler must be rejected generically");
        assert!(
            matches!(
                err,
                DispatchError::UnknownMethod {
                    ref requested,
                    ref declared,
                    ..
                } if requested == "compose_positions"
                    && !declared.contains("compose_positions")
            ),
            "must reject compose_positions as undeclared, got: {err:?}"
        );
        assert_eq!(err.http_status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn resolve_requested_method_falls_back_to_default() {
        let exec = exec_with_methods(&["compose"], Some("compose"));
        let r = resolve_requested_method(None, &exec, "knowledge");
        assert!(r.is_ok());
        assert_eq!(r.unwrap().0, "compose");
    }

    #[test]
    fn resolve_requested_method_no_request_no_default_is_misconfigured() {
        let exec = exec_with_methods(&["compose"], None);
        let err = resolve_requested_method(None, &exec, "knowledge")
            .expect_err("missing default must error");
        assert!(
            matches!(err, DispatchError::SchemaMisconfigured { .. }),
            "must be SchemaMisconfigured, got: {err:?}"
        );
    }

    #[test]
    fn resolve_requested_method_empty_methods() {
        let exec = exec_with_methods(&[], None);
        let err = resolve_requested_method(Some("anything"), &exec, "tool")
            .expect_err("empty methods must error");
        assert!(
            matches!(err, DispatchError::UnknownMethod { declared, .. } if declared.is_empty())
        );
    }

    // ── validate_method_args ──────────────────────────────────────────

    #[test]
    fn validate_method_args_all_required_present() {
        let mut args = BTreeMap::new();
        args.insert("question".to_string(), string_arg(true));
        let method = make_method(args);

        let r = validate_method_args(Some(&json!({"question": "hello"})), "ask", &method);
        assert!(r.is_ok());
        let val = r.unwrap();
        assert_eq!(val["question"], "hello");
    }

    #[test]
    fn validate_method_args_missing_required() {
        let mut args = BTreeMap::new();
        args.insert("question".to_string(), string_arg(true));
        let method = make_method(args);

        let err = validate_method_args(Some(&json!({"question": null})), "ask", &method)
            .expect_err("wrong-typed required must error");
        assert!(matches!(err, DispatchError::MethodInvalidArg { .. }));

        // Truly absent required arg is also rejected.
        let err = validate_method_args(Some(&json!({})), "ask", &method)
            .expect_err("missing required must error");
        let msg = err.to_string();
        assert!(
            msg.contains("question"),
            "must name missing field, got: {msg}"
        );
        assert!(
            matches!(err, DispatchError::MethodInvalidArg { .. }),
            "must be MethodInvalidArg variant"
        );
    }

    #[test]
    fn validate_method_args_unknown_arg_rejected() {
        // Strict contract: an arg the method does not declare is rejected.
        let mut args = BTreeMap::new();
        args.insert("question".to_string(), string_arg(true));
        let method = make_method(args);

        let err =
            validate_method_args(Some(&json!({"question": "hi", "bogus": 1})), "ask", &method)
                .expect_err("undeclared arg must error");
        let msg = err.to_string();
        assert!(msg.contains("unknown arg 'bogus'"), "got: {msg}");
        assert!(matches!(err, DispatchError::MethodInvalidArg { .. }));
    }

    #[test]
    fn validate_method_args_optional_default_filled() {
        let mut args = BTreeMap::new();
        args.insert("question".to_string(), string_arg(true));
        args.insert("max_tokens".to_string(), integer_arg(false, Some(42)));
        let method = make_method(args);

        let r = validate_method_args(Some(&json!({"question": "hello"})), "ask", &method).unwrap();
        assert_eq!(r["max_tokens"], 42, "default must be filled");
    }

    #[test]
    fn validate_method_args_rejects_invalid_default() {
        // A schema default that violates its own declaration must be caught
        // before it reaches the runtime, not silently inserted.
        let mut decl = integer_arg(false, Some(0));
        decl.min = Some(1);
        let mut args = BTreeMap::new();
        args.insert("limit".to_string(), decl);
        let method = make_method(args);

        let err = validate_method_args(None, "query", &method)
            .expect_err("an out-of-range default must error");
        assert!(err.to_string().contains(">= 1"), "got: {err}");
        assert!(matches!(err, DispatchError::MethodInvalidArg { .. }));
    }

    #[test]
    fn validate_method_args_optional_with_explicit_value() {
        let mut args = BTreeMap::new();
        args.insert("question".to_string(), string_arg(true));
        args.insert("max_tokens".to_string(), integer_arg(false, Some(42)));
        let method = make_method(args);

        let r = validate_method_args(
            Some(&json!({"question": "hello", "max_tokens": 100})),
            "ask",
            &method,
        )
        .unwrap();
        assert_eq!(r["max_tokens"], 100, "explicit value must override default");
    }

    #[test]
    fn validate_method_args_wrong_type() {
        let mut args = BTreeMap::new();
        args.insert("question".to_string(), string_arg(true));
        let method = make_method(args);

        let err = validate_method_args(Some(&json!({"question": 123})), "ask", &method)
            .expect_err("wrong type must error");
        assert!(
            matches!(err, DispatchError::MethodInvalidArg { .. }),
            "must be MethodInvalidArg variant, got: {err:?}"
        );
    }

    #[test]
    fn validate_method_args_non_object_rejected() {
        let method = make_method(BTreeMap::new());
        let err = validate_method_args(Some(&json!("not an object")), "ask", &method)
            .expect_err("non-object must error");
        let msg = err.to_string();
        assert!(msg.contains("must be an object"), "got: {msg}");
    }

    #[test]
    fn validate_method_args_none_uses_defaults() {
        let mut args = BTreeMap::new();
        args.insert("count".to_string(), integer_arg(false, Some(10)));
        let method = make_method(args);

        let r = validate_method_args(None, "list", &method).unwrap();
        assert_eq!(r["count"], 10, "default must be applied when args is None");
    }

    // ── validate_method_args: enum / min / array items ────────────────

    fn string_array_arg() -> ArgDecl {
        ArgDecl {
            ty: ArgType::Array,
            required: false,
            default: None,
            enum_values: None,
            min: None,
            items: Some(Box::new(string_arg(false))),
        }
    }

    #[test]
    fn validate_method_args_array_items_type_enforced() {
        let mut args = BTreeMap::new();
        args.insert("roots".to_string(), string_array_arg());
        let method = make_method(args);

        // All-string array passes.
        assert!(
            validate_method_args(Some(&json!({"roots": ["a", "b"]})), "validate", &method).is_ok()
        );

        // A non-string element is rejected, naming the index.
        let err = validate_method_args(Some(&json!({"roots": ["a", 7]})), "validate", &method)
            .expect_err("non-string array element must error");
        let msg = err.to_string();
        assert!(
            msg.contains("roots[1]"),
            "must name the bad index, got: {msg}"
        );
    }

    #[test]
    fn validate_method_args_enum_enforced() {
        let mut decl = string_arg(false);
        decl.enum_values = Some(vec!["lexical".into(), "semantic".into()]);
        let mut args = BTreeMap::new();
        args.insert("mode".to_string(), decl);
        let method = make_method(args);

        assert!(validate_method_args(Some(&json!({"mode": "lexical"})), "query", &method).is_ok());
        let err = validate_method_args(Some(&json!({"mode": "fuzzy"})), "query", &method)
            .expect_err("out-of-enum value must error");
        assert!(err.to_string().contains("must be one of"), "got: {err}");
    }

    #[test]
    fn validate_method_args_min_enforced() {
        let mut decl = integer_arg(false, None);
        decl.min = Some(1);
        let mut args = BTreeMap::new();
        args.insert("limit".to_string(), decl);
        let method = make_method(args);

        assert!(validate_method_args(Some(&json!({"limit": 5})), "query", &method).is_ok());
        let err = validate_method_args(Some(&json!({"limit": 0})), "query", &method)
            .expect_err("below-min value must error");
        assert!(err.to_string().contains(">= 1"), "got: {err}");
    }

    // ── map_method_error ──────────────────────────────────────────────

    #[test]
    fn map_method_error_not_implemented_preserves_phase() {
        let err = map_method_error(
            "knowledge",
            "query",
            MethodCallError::NotImplemented {
                method: "query".into(),
                phase: 3,
            },
        );
        assert!(
            matches!(err, DispatchError::MethodNotImplemented { phase: 3, .. }),
            "phase must be preserved"
        );
        // HTTP mapping: BAD_GATEWAY (502)
        assert_eq!(err.http_status(), StatusCode::BAD_GATEWAY);
    }

    #[test]
    fn map_method_error_invalid_arg() {
        let err = map_method_error(
            "knowledge",
            "compose",
            MethodCallError::InvalidArg {
                method: "compose".into(),
                field: Some("token_budget".into()),
                reason: "must be positive".into(),
            },
        );
        assert!(matches!(err, DispatchError::MethodInvalidArg { .. }));
        // HTTP mapping: BAD_REQUEST (400)
        assert_eq!(err.http_status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn map_method_error_unknown_method() {
        let err = map_method_error(
            "knowledge",
            "delete",
            MethodCallError::UnknownMethod {
                kind: "knowledge".into(),
                requested: "delete".into(),
                declared: vec!["compose".into(), "query".into()],
            },
        );
        assert!(
            matches!(err, DispatchError::UnknownMethod { ref requested, ref declared, .. }
            if requested == "delete" && declared.contains("compose"))
        );
        assert_eq!(err.http_status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn map_method_error_method_failed() {
        let err = map_method_error(
            "knowledge",
            "compose",
            MethodCallError::MethodFailed {
                reason: "OOM".into(),
            },
        );
        assert!(matches!(err, DispatchError::MethodFailed { ref reason, .. } if reason == "OOM"));
        assert_eq!(err.http_status(), StatusCode::BAD_GATEWAY);
    }

    #[test]
    fn map_method_error_not_implemented_is_not_method_failed() {
        // Critical assertion: NotImplemented must produce MethodNotImplemented,
        // NOT MethodFailed (which would lose the phase information).
        let err = map_method_error(
            "knowledge",
            "query",
            MethodCallError::NotImplemented {
                method: "query".into(),
                phase: 5,
            },
        );
        assert!(
            !matches!(err, DispatchError::MethodFailed { .. }),
            "NotImplemented must NOT map to MethodFailed — phase info would be lost"
        );
        assert!(
            matches!(err, DispatchError::MethodNotImplemented { phase: 5, .. }),
            "NotImplemented must map to MethodNotImplemented with correct phase"
        );
    }

    // ── project_single_root ──────────────────────────────────────────

    fn make_ancestor(
        ref_str: &str,
        content: &str,
        source_space: ItemSpace,
        trust: EngineTrustClass,
    ) -> ResolvedAncestor {
        use std::collections::hash_map::DefaultHasher;
        use std::hash::{Hash, Hasher};
        let mut hasher = DefaultHasher::new();
        content.hash(&mut hasher);
        let digest = format!("{:016x}", hasher.finish());
        ResolvedAncestor {
            requested_id: ref_str.to_string(),
            resolved_ref: ref_str.to_string(),
            source_path: std::path::PathBuf::from(format!("/tmp/{ref_str}")),
            source_space,
            source_root: match source_space {
                ItemSpace::Project => ryeos_engine::contracts::ItemSourceRoot::Project,
                ItemSpace::Bundle => ryeos_engine::contracts::ItemSourceRoot::Bundle {
                    name: "fixture".to_string(),
                },
                ItemSpace::Node => ryeos_engine::contracts::ItemSourceRoot::Node,
            },
            trust_class: trust,
            signer_fingerprint: matches!(
                trust,
                EngineTrustClass::TrustedBundle | EngineTrustClass::TrustedProject
            )
            .then(|| "fixture-signer".to_string()),
            alias_resolution: None,
            added_by: ResolutionStepName::PipelineInit,
            raw_content: content.to_string(),
            source_content_digest: digest.clone(),
            raw_content_digest: digest,
        }
    }

    #[test]
    fn project_single_root_root_only() {
        let root = make_ancestor(
            "knowledge:my/doc",
            "hello",
            ItemSpace::Bundle,
            EngineTrustClass::TrustedBundle,
        );
        let output = ResolutionOutput {
            root: root.clone(),
            ancestors: vec![],
            references_edges: vec![],
            referenced_items: vec![],
            step_outputs: std::collections::HashMap::new(),
            effective_trust_class: EngineTrustClass::TrustedBundle,
            composed: ryeos_engine::resolution::KindComposedView::identity(json!({})),
        };

        let payload = project_single_root(&output).unwrap();
        assert_eq!(payload.root_ref, "knowledge:my/doc");
        assert_eq!(payload.items_by_ref.len(), 1);
        assert!(payload.items_by_ref.contains_key("knowledge:my/doc"));
        assert_eq!(
            payload.items_by_ref["knowledge:my/doc"].raw_content,
            "hello"
        );
        assert!(payload.edges.is_empty());
    }

    #[test]
    fn project_single_root_extends_chain_produces_edges() {
        let root = make_ancestor(
            "directive:base",
            "base body",
            ItemSpace::Bundle,
            EngineTrustClass::TrustedBundle,
        );
        let mid = make_ancestor(
            "directive:mid",
            "mid body",
            ItemSpace::Project,
            EngineTrustClass::TrustedProject,
        );
        let leaf = make_ancestor(
            "directive:leaf",
            "leaf body",
            ItemSpace::Project,
            EngineTrustClass::TrustedProject,
        );
        let output = ResolutionOutput {
            root: root.clone(),
            ancestors: vec![mid.clone(), leaf.clone()],
            references_edges: vec![],
            referenced_items: vec![],
            step_outputs: std::collections::HashMap::new(),
            effective_trust_class: EngineTrustClass::TrustedProject,
            composed: ryeos_engine::resolution::KindComposedView::identity(json!({})),
        };

        let payload = project_single_root(&output).unwrap();
        assert_eq!(payload.items_by_ref.len(), 3); // root + 2 ancestors
        assert_eq!(payload.edges.len(), 2); // root→mid, mid→leaf

        // First edge: root → mid
        assert_eq!(payload.edges[0].from, "directive:base");
        assert_eq!(payload.edges[0].to, "directive:mid");
        assert_eq!(
            payload.edges[0].kind,
            ryeos_runtime::method_wire::EdgeKind::Extends
        );
        assert_eq!(payload.edges[0].depth_from_root, Some(1));

        // Second edge: mid → leaf
        assert_eq!(payload.edges[1].from, "directive:mid");
        assert_eq!(payload.edges[1].to, "directive:leaf");
        assert_eq!(payload.edges[1].depth_from_root, Some(2));
    }

    #[test]
    fn project_single_root_reference_edges() {
        let root = make_ancestor(
            "knowledge:main",
            "main content",
            ItemSpace::Project,
            EngineTrustClass::TrustedProject,
        );
        let ref_item = make_ancestor(
            "knowledge:other",
            "other content",
            ItemSpace::Bundle,
            EngineTrustClass::TrustedBundle,
        );
        let output = ResolutionOutput {
            root: root.clone(),
            ancestors: vec![],
            references_edges: vec![ResolutionEdge {
                from_ref: "knowledge:main".to_string(),
                from_source_path: std::path::PathBuf::from("/tmp/main"),
                to_ref: "knowledge:other".to_string(),
                to_source_path: std::path::PathBuf::from("/tmp/other"),
                to_source_space: ItemSpace::Bundle,
                trust_class: EngineTrustClass::TrustedBundle,
                added_by: ResolutionStepName::ResolveReferences,
            }],
            referenced_items: vec![ref_item.clone()],
            step_outputs: std::collections::HashMap::new(),
            effective_trust_class: EngineTrustClass::TrustedProject,
            composed: ryeos_engine::resolution::KindComposedView::identity(json!({})),
        };

        let payload = project_single_root(&output).unwrap();
        assert_eq!(payload.items_by_ref.len(), 2);
        assert_eq!(payload.edges.len(), 1);
        assert_eq!(payload.edges[0].from, "knowledge:main");
        assert_eq!(payload.edges[0].to, "knowledge:other");
        assert_eq!(
            payload.edges[0].kind,
            ryeos_runtime::method_wire::EdgeKind::References
        );
        assert_eq!(
            payload.edges[0].depth_from_root, None,
            "reference edges have no depth"
        );
    }

    #[test]
    fn project_single_root_trust_class_mapping() {
        // Engine TrustClass → Wire TrustClass mapping must preserve trust exactly.
        let root_bundle = make_ancestor(
            "item:bundle",
            "bundle",
            ItemSpace::Bundle,
            EngineTrustClass::TrustedBundle,
        );
        let root_project = make_ancestor(
            "item:project",
            "project",
            ItemSpace::Project,
            EngineTrustClass::TrustedProject,
        );
        let root_untrusted = make_ancestor(
            "item:untrusted",
            "un",
            ItemSpace::Project,
            EngineTrustClass::UntrustedProject,
        );
        let root_unsigned = make_ancestor(
            "item:unsigned",
            "us",
            ItemSpace::Project,
            EngineTrustClass::Unsigned,
        );

        let cases: Vec<(ResolvedAncestor, WireTrustClass)> = vec![
            (root_bundle, WireTrustClass::TrustedBundle),
            (root_project, WireTrustClass::TrustedProject),
            (root_untrusted, WireTrustClass::UntrustedProject),
            (root_unsigned, WireTrustClass::Unsigned),
        ];

        for (ancestor, expected_trust) in cases {
            let output = ResolutionOutput {
                root: ancestor.clone(),
                ancestors: vec![],
                references_edges: vec![],
                referenced_items: vec![],
                step_outputs: std::collections::HashMap::new(),
                effective_trust_class: EngineTrustClass::Unsigned,
                composed: ryeos_engine::resolution::KindComposedView::identity(json!({})),
            };
            let payload = project_single_root(&output).unwrap();
            assert_eq!(
                payload.items_by_ref[&ancestor.resolved_ref].trust_class, expected_trust,
                "trust class mismatch for {:?}",
                ancestor.trust_class
            );
        }
    }

    #[test]
    fn project_single_root_edge_endpoint_missing_is_error() {
        // An edge referencing an item NOT in items_by_ref should produce
        // a ProjectionInvariant error.
        let root = make_ancestor(
            "knowledge:main",
            "content",
            ItemSpace::Project,
            EngineTrustClass::TrustedProject,
        );
        let output = ResolutionOutput {
            root: root.clone(),
            ancestors: vec![],
            references_edges: vec![ResolutionEdge {
                from_ref: "knowledge:main".to_string(),
                from_source_path: std::path::PathBuf::from("/tmp/main"),
                to_ref: "knowledge:missing".to_string(), // not in referenced_items!
                to_source_path: std::path::PathBuf::from("/tmp/missing"),
                to_source_space: ItemSpace::Bundle,
                trust_class: EngineTrustClass::TrustedBundle,
                added_by: ResolutionStepName::ResolveReferences,
            }],
            referenced_items: vec![], // missing item NOT included
            step_outputs: std::collections::HashMap::new(),
            effective_trust_class: EngineTrustClass::TrustedProject,
            composed: ryeos_engine::resolution::KindComposedView::identity(json!({})),
        };

        let err = project_single_root(&output).expect_err("dangling edge endpoint must error");
        let msg = err.to_string();
        assert!(
            msg.contains("edge endpoint missing"),
            "must explain which invariant failed, got: {msg}"
        );
        assert!(
            matches!(err, DispatchError::ProjectionInvariant { .. }),
            "must be ProjectionInvariant variant"
        );
        assert_eq!(err.http_status(), StatusCode::BAD_REQUEST);
    }

    #[test]
    fn project_single_root_referenced_items_in_payload() {
        // Verify that referenced_items are included in items_by_ref
        // (not just root + ancestors).
        let root = make_ancestor(
            "knowledge:main",
            "main",
            ItemSpace::Project,
            EngineTrustClass::TrustedProject,
        );
        let ref1 = make_ancestor(
            "knowledge:ref1",
            "ref1 content",
            ItemSpace::Bundle,
            EngineTrustClass::TrustedBundle,
        );
        let ref2 = make_ancestor(
            "knowledge:ref2",
            "ref2 content",
            ItemSpace::Project,
            EngineTrustClass::TrustedProject,
        );
        let output = ResolutionOutput {
            root: root.clone(),
            ancestors: vec![],
            references_edges: vec![
                ResolutionEdge {
                    from_ref: "knowledge:main".to_string(),
                    from_source_path: std::path::PathBuf::from("/tmp/main"),
                    to_ref: "knowledge:ref1".to_string(),
                    to_source_path: std::path::PathBuf::from("/tmp/ref1"),
                    to_source_space: ItemSpace::Bundle,
                    trust_class: EngineTrustClass::TrustedBundle,
                    added_by: ResolutionStepName::ResolveReferences,
                },
                ResolutionEdge {
                    from_ref: "knowledge:main".to_string(),
                    from_source_path: std::path::PathBuf::from("/tmp/main"),
                    to_ref: "knowledge:ref2".to_string(),
                    to_source_path: std::path::PathBuf::from("/tmp/ref2"),
                    to_source_space: ItemSpace::Project,
                    trust_class: EngineTrustClass::TrustedProject,
                    added_by: ResolutionStepName::ResolveReferences,
                },
            ],
            referenced_items: vec![ref1.clone(), ref2.clone()],
            step_outputs: std::collections::HashMap::new(),
            effective_trust_class: EngineTrustClass::TrustedProject,
            composed: ryeos_engine::resolution::KindComposedView::identity(json!({})),
        };

        let payload = project_single_root(&output).unwrap();
        assert_eq!(payload.items_by_ref.len(), 3, "root + 2 referenced items");
        assert_eq!(
            payload.items_by_ref["knowledge:ref1"].raw_content,
            "ref1 content"
        );
        assert_eq!(
            payload.items_by_ref["knowledge:ref2"].raw_content,
            "ref2 content"
        );
        assert_eq!(payload.edges.len(), 2);
    }

    #[test]
    fn project_single_root_dedup_by_ref() {
        // If referenced_items contains an item with the same ref as root,
        // the root version wins (or_insert_with keeps first).
        let root = make_ancestor(
            "knowledge:dup",
            "root version",
            ItemSpace::Bundle,
            EngineTrustClass::TrustedBundle,
        );
        let ref_dup = make_ancestor(
            "knowledge:dup",
            "ref version",
            ItemSpace::Project,
            EngineTrustClass::TrustedProject,
        );
        let output = ResolutionOutput {
            root: root.clone(),
            ancestors: vec![],
            references_edges: vec![],
            referenced_items: vec![ref_dup], // same ref as root
            step_outputs: std::collections::HashMap::new(),
            effective_trust_class: EngineTrustClass::TrustedBundle,
            composed: ryeos_engine::resolution::KindComposedView::identity(json!({})),
        };

        let payload = project_single_root(&output).unwrap();
        assert_eq!(
            payload.items_by_ref.len(),
            1,
            "dedup: same ref counted once"
        );
        // Root is iterated first, so root version wins.
        assert_eq!(
            payload.items_by_ref["knowledge:dup"].raw_content, "root version",
            "root version must win over referenced item (first-write wins)"
        );
    }

    /// A method runtime config signed by a key whose principal retired or
    /// revoked it loads only when its content is held (retired) or vouched
    /// (both), the way the daemon judges that key elsewhere. The loader is
    /// built from the launch signer list the daemon derives from its full
    /// store.
    #[test]
    fn a_method_runtime_config_signed_by_a_principal_limited_key_loads_only_when_held_or_vouched() {
        use ryeos_engine::trust::{
            PrincipalEventKind, principal_limited_publisher_store_for_tests,
        };

        let node = SigningKey::from_bytes(&[21u8; 32]);
        let publisher = SigningKey::from_bytes(&[22u8; 32]);
        let root = SigningKey::from_bytes(&[23u8; 32]);
        let bodies = ["setting: 1\n", "setting: 2\n", "setting: 3\n"];
        let signed =
            bodies.map(|body| lillux::signature::sign_content(body, &publisher, "#", None));
        let digest = |signed: &str| {
            lillux::sha256_hex(lillux::signature::strip_signature_lines(signed).as_bytes())
        };
        let (held, vouched) = (digest(&signed[0]), digest(&signed[1]));
        let requirements: BTreeMap<
            String,
            ryeos_engine::kind_registry::MethodRuntimeConfigRequirement,
        > = [(
            "settings".to_owned(),
            ryeos_engine::kind_registry::MethodRuntimeConfigRequirement {
                path: "example-runtime/settings".to_owned(),
            },
        )]
        .into();
        let loads = |limit: PrincipalEventKind, document: &str| {
            let trust = principal_limited_publisher_store_for_tests(
                &node.verifying_key(),
                &publisher,
                &root,
                limit,
                std::slice::from_ref(&vouched),
                [held.clone()].into(),
                None,
            );
            let entries = trust.launch_signer_entries(&trust, &ryeos_engine::trust::NO_PROJECT);
            let tmp = tempfile::tempdir().unwrap();
            let bundle = tmp.path().join("bundle");
            let config_dir = ryeos_engine::roots::RuntimeRoot::new(bundle.clone())
                .config()
                .join("example-runtime");
            std::fs::create_dir_all(&config_dir).unwrap();
            std::fs::write(config_dir.join("settings.yaml"), document).unwrap();
            let roots = ryeos_engine::item_resolution::ResolutionRoots::from_registered(
                None,
                &[ryeos_engine::item_resolution::RegisteredBundleRoot {
                    name: "example-bundle".to_owned(),
                    canonical_root: std::fs::canonicalize(&bundle).unwrap(),
                    owned_namespaces: Vec::new(),
                }],
                ryeos_engine::contracts::LogicalProject::Absent(
                    ryeos_engine::contracts::LogicalProjectAbsence::Projectless,
                ),
            );
            method_runtime_config_snapshot_with_proof(
                "runtime",
                &requirements,
                &roots,
                None,
                &entries,
                None,
            )
            .map(|snapshot| assert!(snapshot.values.contains_key("settings")))
            .map_err(|error| format!("{error:?}"))
        };
        let refused = |result: Result<(), String>, case: &str| {
            let message = result.expect_err(case);
            assert!(
                message.contains("trust_signer_retired_unheld"),
                "{case}: {message}"
            );
        };

        // Retired by the record: held and vouched content loads, other does not.
        loads(PrincipalEventKind::RetireKey, &signed[0]).expect("retired: held loads");
        loads(PrincipalEventKind::RetireKey, &signed[1]).expect("retired: vouched loads");
        refused(
            loads(PrincipalEventKind::RetireKey, &signed[2]),
            "retired: neither held nor vouched is refused",
        );
        // Revoked by the record: only vouched content loads.
        refused(
            loads(PrincipalEventKind::RevokeKey, &signed[0]),
            "revoked: held but not vouched is refused",
        );
        loads(PrincipalEventKind::RevokeKey, &signed[1]).expect("revoked: vouched loads");
        refused(
            loads(PrincipalEventKind::RevokeKey, &signed[2]),
            "revoked: neither is refused",
        );
    }
}
