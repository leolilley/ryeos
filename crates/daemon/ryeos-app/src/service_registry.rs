//! Typed service handler registry — data layer.
//!
//! Handler bodies and the build wiring (`build_service_registry`) stay in
//! `ryeosd::service_registry` because they reference per-endpoint handler
//! modules that live in the daemon. The shared types defined here are
//! the surface `AppState` needs to carry without pulling daemon-side
//! handler code into `ryeos-app`.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use anyhow::Result;
use serde_json::Value;

use crate::state::AppState;

/// Whether the service is available in live mode, standalone mode, or both.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServiceAvailability {
    /// Available via `/execute` when daemon is up AND via `run-service` when down.
    Both,
    /// Available only via `/execute` (needs running daemon to receive).
    DaemonOnly,
    /// Available only via `run-service` while the daemon is provably stopped;
    /// bundle replacement and destructive rebuilds need exclusive node state.
    StoppedNodeOnly,
}

use crate::handler_context::HandlerContext;
use ryeos_runtime::grant_check::Proof;

/// Type-erased async service handler function.
///
/// Each handler deserializes `params` into its own request struct,
/// executes, and serializes the response into a JSON value.
type HandlerFn = Arc<
    dyn Fn(
            Value,
            HandlerContext,
            Proof,
            Arc<AppState>,
        ) -> Pin<Box<dyn Future<Output = Result<Value>> + Send>>
        + Send
        + Sync,
>;

/// Raw fn-pointer form used by per-handler `DESCRIPTOR` constants.
///
/// Plain `fn` (not `Arc<dyn Fn>`) so each handler module can declare a
/// `pub const DESCRIPTOR: ServiceDescriptor` at module scope. The [`Proof`]
/// is the one the gate produced for this call; a handler cannot be reached
/// without one.
pub type RawHandlerFn = fn(
    Value,
    HandlerContext,
    Proof,
    Arc<AppState>,
) -> Pin<Box<dyn Future<Output = Result<Value>> + Send>>;

/// Single source of truth for a daemon-supported service.
///
/// Carries all metadata needed for registry build, availability check,
/// self-check, and gate tests.
#[derive(Clone, Copy)]
pub struct ServiceDescriptor {
    /// Canonical item ref, e.g. "service:bundle/install".
    pub service_ref: &'static str,
    /// Endpoint string the handler dispatches on, e.g. "bundle.install".
    pub endpoint: &'static str,
    /// Live / standalone availability.
    pub availability: ServiceAvailability,
    /// Type-erased async handler.
    pub handler: RawHandlerFn,
}

/// Registry mapping endpoint strings to service handlers.
///
/// Built at daemon startup. Dispatch is O(1) via HashMap lookup.
#[derive(Clone)]
pub struct ServiceRegistry {
    handlers: HashMap<String, HandlerFn>,
}

impl Default for ServiceRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl ServiceRegistry {
    /// Create an empty registry.
    pub fn new() -> Self {
        Self {
            handlers: HashMap::new(),
        }
    }

    /// Register a raw fn-pointer handler. Used by daemon's
    /// `build_service_registry()` when wiring `handlers::ALL` into the
    /// dispatch table.
    pub fn register_raw(&mut self, endpoint: &str, handler: RawHandlerFn) {
        self.handlers
            .insert(endpoint.to_string(), Arc::new(handler));
    }

    /// Look up a handler by endpoint. Returns `None` for unregistered
    /// endpoints.
    pub fn get(&self, endpoint: &str) -> Option<&HandlerFn> {
        self.handlers.get(endpoint)
    }

    /// Check whether a handler is registered for the given endpoint.
    pub fn has(&self, endpoint: &str) -> bool {
        self.handlers.contains_key(endpoint)
    }

    /// Return all registered endpoint names.
    pub fn endpoints(&self) -> Vec<&str> {
        self.handlers.keys().map(|s| s.as_str()).collect()
    }
}

/// Extract `endpoint` from a verified service item's metadata.
///
/// The kind schema's extraction rules put `endpoint` into
/// `ItemMetadata.extra["endpoint"]` as a JSON string.
pub fn extract_endpoint(metadata_extra: &HashMap<String, Value>) -> Result<String> {
    metadata_extra
        .get("endpoint")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string())
        .ok_or_else(|| anyhow::anyhow!("service YAML missing required field 'endpoint'"))
}

/// Extract `required_caps` from a verified service item's metadata.
///
/// The kind schema's extraction rules put `required_caps` into
/// `ItemMetadata.extra["required_caps"]` as a JSON array of strings.
pub fn extract_required_caps(metadata_extra: &HashMap<String, Value>) -> Vec<String> {
    metadata_extra
        .get("required_caps")
        .and_then(|v| v.as_array())
        .map(|seq| {
            seq.iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default()
}

/// Whether an effective item admitted to the Services registry requires a
/// compiled daemon handler.
///
/// `local_execute` is an authored offline bridge. It replaces a compiled
/// handler only when the item is unavailable to the live daemon. `both`
/// still requires a handler for its live surface, while `daemon_only` may not
/// contradict itself by also naming an offline bridge. Omitted availability
/// retains the signed service contract's `daemon_only` default.
pub fn requires_compiled_service_handler(composed: &Value) -> Result<bool> {
    let object = composed
        .as_object()
        .ok_or_else(|| anyhow::anyhow!("effective service value must be a mapping"))?;
    let availability = match object.get("availability") {
        None => "daemon_only",
        Some(Value::String(value)) => value.as_str(),
        Some(_) => anyhow::bail!("service field 'availability' must be a string"),
    };
    let local_execute = match object.get("local_execute") {
        None | Some(Value::Null) => None,
        Some(Value::String(value)) => Some(value.as_str()),
        Some(_) => anyhow::bail!("service field 'local_execute' must be a string"),
    };

    match availability {
        "daemon_only" if local_execute.is_some() => anyhow::bail!(
            "daemon_only service may not declare local_execute; use local, stopped_node, or both"
        ),
        "daemon_only" | "both" => Ok(true),
        "local" | "stopped_node" => Ok(local_execute.is_none()),
        other => anyhow::bail!(
            "service field 'availability' has invalid value '{other}'; expected daemon_only | local | stopped_node | both"
        ),
    }
}

/// The bounds a signed service item declares for its own handler under
/// `limits`: each a name and a positive integer. The executor hands them to
/// the handler with its context, so a bound is part of the signed definition
/// and no request can raise it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServiceLimits(std::collections::BTreeMap<String, u64>);

impl ServiceLimits {
    /// Limits holding exactly `bounds`, for handler tests that call a handler
    /// without its signed item.
    pub fn from_bounds<'a>(bounds: impl IntoIterator<Item = (&'a str, u64)>) -> Self {
        Self(
            bounds
                .into_iter()
                .map(|(name, bound)| (name.to_owned(), bound))
                .collect(),
        )
    }

    /// The named bound, or `None` when the item declares no such bound.
    pub fn get(&self, name: &str) -> Option<u64> {
        self.0.get(name).copied()
    }

    /// The names of every bound the item declares.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.0.keys().map(String::as_str)
    }
}

/// Extract `limits` from a verified service item's metadata. Absent means the
/// item declares no bound; anything other than a mapping of positive
/// integers is refused.
pub fn extract_service_limits(metadata_extra: &HashMap<String, Value>) -> Result<ServiceLimits> {
    let Some(value) = metadata_extra.get("limits") else {
        return Ok(ServiceLimits::default());
    };
    let Value::Object(map) = value else {
        anyhow::bail!("service YAML field 'limits' must be a mapping");
    };
    let mut limits = std::collections::BTreeMap::new();
    for (name, bound) in map {
        let bound = bound.as_u64().filter(|bound| *bound > 0).ok_or_else(|| {
            anyhow::anyhow!("service YAML limit '{name}' must be a positive integer")
        })?;
        limits.insert(name.clone(), bound);
    }
    Ok(ServiceLimits(limits))
}

/// Whether a verified service invocation should create a durable lifecycle
/// thread. Auditability remains the secure default.
pub fn extract_record_thread(metadata_extra: &HashMap<String, Value>) -> Result<bool> {
    match metadata_extra.get("record_thread") {
        None => Ok(true),
        Some(Value::Bool(value)) => Ok(*value),
        Some(_) => anyhow::bail!("service YAML field 'record_thread' must be a boolean"),
    }
}

/// A refusal of a service item's `issues_authority` field. There is no
/// default: an item that omits or misspells it is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IssuesAuthorityRefusal {
    Missing,
    Invalid,
}

impl IssuesAuthorityRefusal {
    /// Stable machine-readable refusal code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Missing => "service_issues_authority_missing",
            Self::Invalid => "service_issues_authority_invalid",
        }
    }
}

impl std::fmt::Display for IssuesAuthorityRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Missing => write!(
                f,
                "service item must declare `issues_authority: true | false`"
            ),
            Self::Invalid => write!(f, "service field 'issues_authority' must be a boolean"),
        }
    }
}

impl std::error::Error for IssuesAuthorityRefusal {}

/// Whether the service's handler can write authority (grants, pins, trust
/// records, policy, enrolment, endorsement). Absent values are refused.
pub fn extract_issues_authority(
    metadata_extra: &HashMap<String, Value>,
) -> Result<bool, IssuesAuthorityRefusal> {
    match metadata_extra.get("issues_authority") {
        None | Some(Value::Null) => Err(IssuesAuthorityRefusal::Missing),
        Some(Value::Bool(value)) => Ok(*value),
        Some(_) => Err(IssuesAuthorityRefusal::Invalid),
    }
}

/// A refusal of a service item's `requires_fresh_act` field. There is no
/// default: an item that omits or misspells it is refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequiresFreshActRefusal {
    Missing,
    Invalid,
}

impl RequiresFreshActRefusal {
    /// Stable machine-readable refusal code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Missing => "service_requires_fresh_act_missing",
            Self::Invalid => "service_requires_fresh_act_invalid",
        }
    }
}

impl std::fmt::Display for RequiresFreshActRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Missing => write!(
                f,
                "service item must declare `requires_fresh_act: true | false`"
            ),
            Self::Invalid => write!(f, "service field 'requires_fresh_act' must be a boolean"),
        }
    }
}

impl std::error::Error for RequiresFreshActRefusal {}

/// Code of the refusal a service that requires a fresh act answers with when
/// the call is not itself the act of the person it acts for.
pub const FRESH_REQUEST_REQUIRED: &str = "fresh_request_required";

/// Whether the service may be reached only by a call that is itself the act
/// of the person it acts for (`true`), not by a call made from inside a run.
/// The item's own field is the only source; absent values are refused.
pub fn extract_requires_fresh_act(
    metadata_extra: &HashMap<String, Value>,
) -> Result<bool, RequiresFreshActRefusal> {
    match metadata_extra.get("requires_fresh_act") {
        None | Some(Value::Null) => Err(RequiresFreshActRefusal::Missing),
        Some(Value::Bool(value)) => Ok(*value),
        Some(_) => Err(RequiresFreshActRefusal::Invalid),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StandaloneStateAccess {
    ReadWrite,
    ReadOnlyExisting,
    ProjectionRebuild,
}

/// State bootstrap contract authored by the verified service item. The
/// read-only variant opens only already-selected state and rejects mutation;
/// absence preserves ordinary standalone read/write service behavior.
pub fn extract_standalone_state_access(
    metadata_extra: &HashMap<String, Value>,
) -> Result<StandaloneStateAccess> {
    match metadata_extra.get("state_access") {
        None => Ok(StandaloneStateAccess::ReadWrite),
        Some(Value::String(value)) if value == "read_write" => Ok(StandaloneStateAccess::ReadWrite),
        Some(Value::String(value)) if value == "read_only_existing" => {
            Ok(StandaloneStateAccess::ReadOnlyExisting)
        }
        Some(Value::String(value)) if value == "projection_rebuild" => {
            Ok(StandaloneStateAccess::ProjectionRebuild)
        }
        Some(Value::String(other)) => anyhow::bail!(
            "service YAML field 'state_access' has invalid value '{other}'; expected read_write | read_only_existing | projection_rebuild"
        ),
        Some(_) => anyhow::bail!("service YAML field 'state_access' must be a string"),
    }
}

/// Whether a signed service's capability is met only by a grant entry that
/// names it exactly, so a wildcard entry never covers it.
pub fn extract_exact_grant(metadata_extra: &HashMap<String, Value>) -> Result<bool> {
    match metadata_extra.get("exact_grant") {
        None => Ok(false),
        Some(Value::Bool(value)) => Ok(*value),
        Some(_) => anyhow::bail!("service YAML field 'exact_grant' must be a boolean"),
    }
}

/// Whether a signed service declares itself side-effect-free for the UI source
/// lane. This is necessary but not sufficient admission: ordinary verified
/// services must also declare `state_access: read_only_existing`, while
/// session-local services remain constrained to their daemon-owned session
/// state. Clients cannot supply or override either fact.
pub fn extract_ui_read_only(metadata_extra: &HashMap<String, Value>) -> Result<bool> {
    match metadata_extra.get("ui_read_only") {
        None => Ok(false),
        Some(Value::Bool(value)) => Ok(*value),
        Some(_) => anyhow::bail!("service YAML field 'ui_read_only' must be a boolean"),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UiDispatchMode {
    Verified,
    SessionLocal,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UiResultEffect {
    SurfaceOpening,
    ResumeParticularViewSet,
    ResumeParticularSurface,
}

/// Renderer effect a signed service is allowed to return through compiled UI
/// dispatch. The dispatch layer validates and retains the effect; arbitrary
/// service JSON never acquires renderer-control semantics by field shape.
pub fn extract_ui_result_effect(
    metadata_extra: &HashMap<String, Value>,
) -> Result<Option<UiResultEffect>> {
    match metadata_extra.get("ui_result_effect") {
        None => Ok(None),
        Some(Value::String(value)) if value == "surface_opening" => {
            Ok(Some(UiResultEffect::SurfaceOpening))
        }
        Some(Value::String(value)) if value == "resume_particular_view_set" => {
            Ok(Some(UiResultEffect::ResumeParticularViewSet))
        }
        Some(Value::String(value)) if value == "resume_particular_surface" => {
            Ok(Some(UiResultEffect::ResumeParticularSurface))
        }
        Some(Value::String(other)) => anyhow::bail!(
            "service YAML field 'ui_result_effect' has invalid value '{other}'; expected surface_opening, resume_particular_view_set or resume_particular_surface"
        ),
        Some(_) => anyhow::bail!("service YAML field 'ui_result_effect' must be a string"),
    }
}

/// Browser dispatch mechanism declared by the signed service item. The normal
/// path is the generic verified executor; only session-state services opt into
/// direct descriptor dispatch so they retain the browser-session principal.
pub fn extract_ui_dispatch(metadata_extra: &HashMap<String, Value>) -> Result<UiDispatchMode> {
    match metadata_extra.get("ui_dispatch") {
        None => Ok(UiDispatchMode::Verified),
        Some(Value::String(value)) if value == "verified" => Ok(UiDispatchMode::Verified),
        Some(Value::String(value)) if value == "session_local" => Ok(UiDispatchMode::SessionLocal),
        Some(Value::String(other)) => anyhow::bail!(
            "service YAML field 'ui_dispatch' has invalid value '{other}'; expected verified | session_local"
        ),
        Some(_) => anyhow::bail!("service YAML field 'ui_dispatch' must be a string"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compiled_handler_requirement_follows_effective_service_contract() {
        assert!(
            requires_compiled_service_handler(&serde_json::json!({"endpoint": "daemon"})).unwrap()
        );
        assert!(
            requires_compiled_service_handler(&serde_json::json!({
                "endpoint": "both",
                "availability": "both",
                "local_execute": "tool:example/offline"
            }))
            .unwrap()
        );
        assert!(
            !requires_compiled_service_handler(&serde_json::json!({
                "endpoint": "local",
                "availability": "local",
                "local_execute": "tool:example/offline"
            }))
            .unwrap()
        );
        assert!(
            requires_compiled_service_handler(&serde_json::json!({
                "endpoint": "local-standalone",
                "availability": "local"
            }))
            .unwrap()
        );
        assert!(
            requires_compiled_service_handler(&serde_json::json!({
                "endpoint": "bad",
                "availability": "daemon_only",
                "local_execute": "tool:example/offline"
            }))
            .is_err()
        );
    }

    fn metadata_of(entries: &[(&str, Value)]) -> HashMap<String, Value> {
        entries
            .iter()
            .map(|(key, value)| ((*key).to_owned(), value.clone()))
            .collect()
    }

    #[test]
    fn requires_fresh_act_is_required_and_boolean() {
        for (value, code) in [
            (None, "service_requires_fresh_act_missing"),
            (Some(Value::Null), "service_requires_fresh_act_missing"),
            (
                Some(serde_json::json!("true")),
                "service_requires_fresh_act_invalid",
            ),
            (
                Some(serde_json::json!(1)),
                "service_requires_fresh_act_invalid",
            ),
        ] {
            let metadata = match value {
                Some(value) => metadata_of(&[("requires_fresh_act", value)]),
                None => HashMap::new(),
            };
            assert_eq!(
                extract_requires_fresh_act(&metadata).unwrap_err().code(),
                code
            );
        }
        for value in [true, false] {
            let metadata = metadata_of(&[("requires_fresh_act", serde_json::json!(value))]);
            assert_eq!(extract_requires_fresh_act(&metadata), Ok(value));
        }
    }

    #[test]
    fn service_issues_authority_missing_is_refused() {
        let refusal = extract_issues_authority(&HashMap::new()).unwrap_err();
        assert_eq!(refusal, IssuesAuthorityRefusal::Missing);
        assert_eq!(refusal.code(), "service_issues_authority_missing");
    }

    #[test]
    fn service_issues_authority_parses_booleans_and_refuses_other_types() {
        for value in [true, false] {
            let metadata = metadata_of(&[("issues_authority", serde_json::json!(value))]);
            assert_eq!(extract_issues_authority(&metadata), Ok(value));
        }
        let metadata = metadata_of(&[("issues_authority", serde_json::json!("true"))]);
        let refusal = extract_issues_authority(&metadata).unwrap_err();
        assert_eq!(refusal.code(), "service_issues_authority_invalid");
    }

    #[test]
    fn standalone_state_access_rejects_present_non_string() {
        let metadata = HashMap::from([("state_access".to_string(), serde_json::json!(false))]);
        let error = extract_standalone_state_access(&metadata).unwrap_err();
        assert!(error.to_string().contains("must be a string"));
    }

    #[test]
    fn ui_dispatch_rejects_present_non_string() {
        let metadata = HashMap::from([("ui_dispatch".to_string(), serde_json::json!({}))]);
        let error = extract_ui_dispatch(&metadata).unwrap_err();
        assert!(error.to_string().contains("must be a string"));
    }

    #[test]
    fn ui_result_effect_parses_the_three_declared_effects() {
        for (value, expected) in [
            ("surface_opening", UiResultEffect::SurfaceOpening),
            (
                "resume_particular_view_set",
                UiResultEffect::ResumeParticularViewSet,
            ),
            (
                "resume_particular_surface",
                UiResultEffect::ResumeParticularSurface,
            ),
        ] {
            let metadata =
                HashMap::from([("ui_result_effect".to_string(), serde_json::json!(value))]);
            assert_eq!(extract_ui_result_effect(&metadata).unwrap(), Some(expected));
        }
        assert_eq!(extract_ui_result_effect(&HashMap::new()).unwrap(), None);
    }

    #[test]
    fn ui_result_effect_refuses_retired_and_literal_spellings() {
        for value in ["admit_binding_attachment", "open_surface"] {
            let metadata =
                HashMap::from([("ui_result_effect".to_string(), serde_json::json!(value))]);
            let error = extract_ui_result_effect(&metadata).unwrap_err().to_string();
            assert!(error.contains("invalid value"), "{value}: {error}");
            assert!(
                error.contains("surface_opening")
                    && error.contains("resume_particular_view_set")
                    && error.contains("resume_particular_surface"),
                "{error}"
            );
        }
        let metadata = HashMap::from([("ui_result_effect".to_string(), serde_json::json!(1))]);
        assert!(extract_ui_result_effect(&metadata).is_err());
    }
}
