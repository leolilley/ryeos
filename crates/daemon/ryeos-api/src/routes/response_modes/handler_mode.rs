//! `handler` response mode — fixed route target owns the HTTP response.
//!
//! This mode is for bundle-declared public HTTP endpoints such as webhooks,
//! tracking pixels, redirects, and small HTML/text responses. It differs from
//! `execute` because the target is fixed in the signed route descriptor, and it
//! differs from `json` because the target result is interpreted as an HTTP
//! response envelope instead of always being framed as JSON.
//!
//! Route YAML supplies execution target via `response.source` and request/result
//! mapping via `response.source_config`. It must not supply `project_path`,
//! `item_ref`, or `parameters`; those are generic execution concepts, not route
//! handler identity.
//!
//! Each request runs under the route's fixed principal against a fresh
//! request-owned workspace. The workspace is the execution's project: the root
//! for resolution, runtime state and callbacks (item authoring, snapshots,
//! child spawn), and the only directory the route's live-write authority
//! covers. It is not where the tool's process is placed. A tool whose runtime
//! retains source content, as the script runtimes do, runs in a daemon-owned
//! admitted-input scratch under the node's execution cache; what it writes
//! there is discarded when the execution ends. Both directories are removed
//! after the request.
//!
//! Confinement of the tool's process depends on the node's isolation mode.
//! Under enforced isolation the sandbox grants it the scratch and nothing
//! else of the node, so it cannot reach the workspace, the installed bundles
//! or any other directory. Under direct-host or disabled isolation no sandbox
//! is applied: the process runs with the node account's file access and can
//! write the workspace, the node's installed bundles and anything else that
//! account can write. Integrity of what it touches then rests on signature
//! verification when items are loaded, not on confinement.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::body::Body;
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, Uri, header};
use axum::response::Response;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::route_error::{RouteConfigError, RouteDispatchError};
use crate::routes::compile::{
    CompiledResponseMode, CompiledRoute, ResponseMode, RouteDispatchContext,
};
use crate::routes::invocation::{
    RouteInvocationContext, RouteInvocationResult, attach_recorded_thread_header,
};
use crate::routes::invokers::dispatch_invocation::{
    CompiledDispatchInvoker, DispatchAuthority, FIXED_PRINCIPAL_REFUSAL, FixedPrincipalConfinement,
    PinnedDispatchSubject,
};
use crate::routes::secret_floor_gate::{
    CallerFloor, caller_floor, withhold_answer, withhold_error,
};
use ryeos_app::secret_floor::SecretFloor;
use ryeos_engine::canonical_ref::CanonicalRef;
use ryeos_engine::contracts::{EffectivePrincipal, PlanContext, Principal, ProjectContext};
use ryeos_engine::route_raw::{RawRequestBody, RawRouteSpec};

pub struct HandlerMode;

pub struct CompiledHandlerMode {
    source_ref: String,
    project_root: PathBuf,
    request_config: HandlerRequestConfig,
    result_config: HandlerResultConfig,
    request_body_mode: RawRequestBody,
    execution_principal_id: String,
    /// The route's fixed principal, minted from the verified installed route.
    route_handler: ryeos_app::route_handler_principal::RouteHandlerPrincipal,
    execution_scopes: Vec<String>,
    /// The signed route's `source_config.authority.operator_vault`.
    declares_operator_vault: bool,
    /// The directive refs the signed route lets its tool ask the daemon to run.
    dispatch_refs: Vec<String>,
    invoker: Arc<CompiledDispatchInvoker>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct HandlerSourceConfig {
    #[serde(default)]
    request: HandlerRequestConfig,
    #[serde(default)]
    result: HandlerResultConfig,
    #[serde(default)]
    authority: HandlerAuthorityConfig,
}

/// Authority the signed route asks for its fixed handler principal. It is a
/// request, not a grant: the route bundle's signed manifest is the upper
/// bound (`runtime_authority.operator_vault`).
#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct HandlerAuthorityConfig {
    /// Run the handler with the node operator's vault exposed, so its
    /// declared `required_secrets` can be delivered from it.
    #[serde(default)]
    operator_vault: bool,
    /// Exact `directive:` refs the handler's tool may ask the daemon to run
    /// through its callback channel.
    #[serde(default)]
    dispatch: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct HandlerRequestConfig {
    #[serde(default)]
    query: bool,
    #[serde(default)]
    path_params: bool,
    #[serde(default)]
    body: bool,
    #[serde(default)]
    headers: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct HandlerResultConfig {
    #[serde(default = "default_envelope_field")]
    envelope_field: String,
    #[serde(default = "default_response_bytes_max")]
    response_bytes_max: usize,
}

impl Default for HandlerResultConfig {
    fn default() -> Self {
        Self {
            envelope_field: default_envelope_field(),
            response_bytes_max: default_response_bytes_max(),
        }
    }
}

fn default_envelope_field() -> String {
    "response".to_string()
}

fn default_response_bytes_max() -> usize {
    1_048_576
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct HttpResponseEnvelope {
    #[serde(default)]
    status: Option<u16>,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    #[serde(default)]
    content_type: Option<String>,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    body_base64: Option<String>,
    #[serde(default)]
    json: Option<Value>,
}

#[derive(Debug, Serialize)]
struct RouteEnvelope {
    route: RouteEnvelopeRoute,
    request: RequestEnvelope,
    principal: PrincipalEnvelope,
}

#[derive(Debug, Serialize)]
struct RouteEnvelopeRoute {
    id: String,
}

#[derive(Debug, Serialize)]
struct RequestEnvelope {
    method: String,
    path: String,
    uri: String,
    raw_query: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    query: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    path_params: Option<BTreeMap<String, String>>,
    headers: BTreeMap<String, String>,
    body: BodyEnvelope,
}

#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum BodyEnvelope {
    None,
    Json { json: Value },
    Text { text: String },
    Base64 { base64: String },
}

#[derive(Debug, Serialize)]
struct PrincipalEnvelope {
    id: String,
    verified: bool,
    verifier: &'static str,
    metadata: BTreeMap<String, String>,
}

impl ResponseMode for HandlerMode {
    fn key(&self) -> &'static str {
        "handler"
    }

    fn compile(
        &self,
        raw: &RawRouteSpec,
    ) -> Result<Arc<dyn CompiledResponseMode>, RouteConfigError> {
        if raw.execute.is_some() {
            return Err(RouteConfigError::InvalidResponseSpec {
                id: raw.id.clone(),
                mode: self.key().into(),
                reason: "handler mode must not have a top-level 'execute' block".into(),
            });
        }
        if raw.response.status.is_some()
            || raw.response.content_type.is_some()
            || raw.response.body_b64.is_some()
        {
            return Err(RouteConfigError::InvalidResponseSpec {
                id: raw.id.clone(),
                mode: self.key().into(),
                reason: "handler mode must not set static-mode fields \
                    (status / content_type / body_b64); handler output comes from \
                    the target's response envelope"
                    .into(),
            });
        }

        let source_ref = raw.response.source.as_deref().ok_or_else(|| {
            RouteConfigError::InvalidSourceConfig {
                id: raw.id.clone(),
                src: self.key().into(),
                reason: "handler mode requires `response.source`".into(),
            }
        })?;
        let source_bundle_id = validate_handler_source(source_ref, &raw.id)?;

        let config: HandlerSourceConfig = if raw.response.source_config.is_null() {
            HandlerSourceConfig::default()
        } else {
            serde_json::from_value(raw.response.source_config.clone()).map_err(|err| {
                RouteConfigError::InvalidSourceConfig {
                    id: raw.id.clone(),
                    src: source_ref.into(),
                    reason: format!("invalid source_config: {err}"),
                }
            })?
        };
        validate_request_config(&config.request, raw)?;
        validate_result_config(&config.result, raw)?;

        let project_root = bundle_root_from_route_source(&raw.source_file).ok_or_else(|| {
            RouteConfigError::InvalidSourceConfig {
                id: raw.id.clone(),
                src: source_ref.into(),
                reason: format!(
                    "handler mode could not derive bundle root from route source file '{}'; \
                     route files must live under <bundle>/.ryeos/node/routes",
                    raw.source_file.display()
                ),
            }
        })?;
        let route_bundle_id = bundle_id_from_bundle_root(&project_root).ok_or_else(|| {
            RouteConfigError::InvalidSourceConfig {
                id: raw.id.clone(),
                src: source_ref.into(),
                reason: format!(
                    "handler mode could not derive bundle id from bundle root '{}'",
                    project_root.display()
                ),
            }
        })?;
        if route_bundle_id != source_bundle_id {
            return Err(RouteConfigError::InvalidSourceConfig {
                id: raw.id.clone(),
                src: source_ref.into(),
                reason: format!(
                    "handler source bundle '{}' must match route bundle '{}'",
                    source_bundle_id, route_bundle_id
                ),
            });
        }
        let route_handler =
            ryeos_app::route_handler_principal::RouteHandlerPrincipal::for_installed_route(
                &route_bundle_id,
                &raw.id,
            );
        let execution_principal_id = route_handler.principal_id();
        // Each execution's project is a workspace this route creates fresh
        // for each request and removes afterwards; the live project write
        // authority it holds therefore covers only that throwaway directory,
        // and dispatch requires it for every live execution. The tool's
        // process itself may be placed in a narrower daemon-owned scratch;
        // it is confined there only under enforced isolation.
        //
        // The principal holds the operator-vault capability only when the
        // signed route declares `authority.operator_vault`; each request then
        // also requires the route bundle's signed manifest to allow it.
        let declares_operator_vault = config.authority.operator_vault;
        let execution_scopes = handler_execution_scopes(
            handler_execute_scope(source_ref, &raw.id)?,
            declares_operator_vault,
        );
        let dispatch_refs =
            super::handler_dispatch::dispatch_refs(&config.authority.dispatch, &raw.id)?;

        Ok(Arc::new(CompiledHandlerMode {
            source_ref: source_ref.to_string(),
            project_root,
            request_config: config.request,
            result_config: config.result,
            request_body_mode: raw.request.body.clone(),
            execution_principal_id: execution_principal_id.clone(),
            route_handler,
            execution_scopes: execution_scopes.clone(),
            declares_operator_vault,
            dispatch_refs,
            invoker: Arc::new(CompiledDispatchInvoker {
                item_ref: source_ref.to_string(),
                authority: DispatchAuthority::FixedPrincipal {
                    fingerprint: execution_principal_id,
                    scopes: execution_scopes,
                },
            }),
        }))
    }
}

#[axum::async_trait]
impl CompiledResponseMode for CompiledHandlerMode {
    fn is_streaming(&self) -> bool {
        false
    }

    fn operator_vault_route_handler(
        &self,
    ) -> Option<ryeos_app::route_handler_principal::RouteHandlerPrincipal> {
        self.declares_operator_vault
            .then(|| self.route_handler.clone())
    }

    fn as_any(&self) -> &dyn std::any::Any {
        self
    }

    async fn handle(
        &self,
        compiled: &CompiledRoute,
        ctx: RouteDispatchContext,
    ) -> Result<Response, RouteDispatchError> {
        // The caller's secret floor, built once before anything runs: whoever
        // sent the request, the response or failure is served to them, so a
        // caller that is not the operator receives either only when it holds
        // none of the node's secrets.
        let floor = caller_floor(&ctx.state, Some(&ctx.principal))?;
        self.handle_request(compiled, ctx, floor.clone())
            .await
            .map_err(|error| {
                floor_handler_error(floor.as_deref(), &compiled.id, &self.source_ref, error)
            })
    }
}

impl CompiledHandlerMode {
    /// Run one request. Internal failures may carry paths and digests in
    /// their detail; `handle` replaces that detail with the fixed body before
    /// the response leaves the node.
    async fn handle_request(
        &self,
        compiled: &CompiledRoute,
        ctx: RouteDispatchContext,
        floor: CallerFloor,
    ) -> Result<Response, RouteDispatchError> {
        let anchored = assert_resolved_handler_source_anchored(
            &ctx,
            &self.source_ref,
            &self.project_root,
            &self.execution_principal_id,
            &self.execution_scopes,
        )
        .map_err(|error| {
            // The caller may be unauthenticated: the detailed reason, which
            // names bundle paths, is logged and the body stays terse.
            tracing::warn!(
                route = %compiled.id,
                source = %self.source_ref,
                %error,
                "handler route refused before dispatch"
            );
            RouteDispatchError::Forbidden(FIXED_PRINCIPAL_REFUSAL.to_owned())
        })?;

        // Decide the handler's project environment before any workspace or
        // dispatch exists. Refusal is the typed operator-vault 403.
        let environment = handler_route_environment(
            self.declares_operator_vault,
            anchored.declares_secrets,
            || {
                Ok(ryeos_bundle::manifest::load_verified_manifest(
                    &anchored.bundle_ai_dir,
                    &anchored.route_bundle,
                    &ctx.state.engine.node_trust_store,
                )?
                .manifest
                .runtime_authority
                .allows_operator_vault_routes())
            },
        )
        .map_err(|error| {
            tracing::warn!(
                route = %compiled.id,
                source = %self.source_ref,
                error = %format!("{error:#}"),
                "handler route refused operator-vault exposure"
            );
            crate::routes::response_modes::execute_mode::operator_vault_route_error(&error)
                .unwrap_or_else(|| {
                    RouteDispatchError::Forbidden(FIXED_PRINCIPAL_REFUSAL.to_owned())
                })
        })?;
        let pinned_subject = anchored.subject;

        let envelope = build_route_envelope(
            compiled,
            &ctx,
            &self.request_config,
            &self.request_body_mode,
        )?;
        let parameters = serde_json::to_value(envelope).map_err(|err| {
            RouteDispatchError::Internal(format!(
                "failed to encode handler request envelope: {err}"
            ))
        })?;

        // The bundle root is resolution authority, not a writable project.
        // Handler mode allocates a narrow request-owned workspace as the
        // execution's project and hands its guard to the dispatch provenance,
        // so the directory lives exactly as long as the execution and is
        // removed afterwards. The parent is
        // canonicalized first so the workspace path is canonical by
        // construction and the live-write authority, the provenance and the
        // guard all name the same directory.
        let temp_root = std::env::temp_dir().canonicalize().map_err(|error| {
            RouteDispatchError::Internal(format!(
                "handler route '{}': canonicalize temporary directory: {error}",
                compiled.id
            ))
        })?;
        let workspace = temp_root.join(format!(
            "ryeos-route-handler-{}-{:032x}",
            std::process::id(),
            rand::random::<u128>()
        ));
        std::fs::create_dir(&workspace).map_err(|error| {
            RouteDispatchError::Internal(format!(
                "create isolated handler workspace {}: {error}",
                workspace.display()
            ))
        })?;
        // Armed only once this request has created the directory, so a failed
        // create can never remove a directory some other owner holds.
        let workspace_guard = Arc::new(ryeos_app::temp_dir_guard::TempDirGuard::new(
            workspace.clone(),
        ));
        let pinned_workspace = lillux::PinnedDirectory::open(&workspace)
            .and_then(|directory| {
                directory.ok_or_else(|| anyhow::anyhow!("workspace vanished after creation"))
            })
            .map_err(|error| {
                RouteDispatchError::Internal(format!(
                    "open isolated handler workspace {}: {error:#}",
                    workspace.display()
                ))
            })?;
        pinned_workspace.set_mode(0o700).map_err(|error| {
            RouteDispatchError::Internal(format!(
                "protect isolated handler workspace {}: {error:#}",
                workspace.display()
            ))
        })?;
        std::fs::create_dir_all(workspace.join(ryeos_engine::AI_DIR)).map_err(|error| {
            RouteDispatchError::Internal(format!(
                "create isolated handler workspace {}: {error}",
                workspace.display()
            ))
        })?;
        // A route-declared handler takes no ref bindings from the request: the
        // route names its tool, so the binding map is always empty here.
        let input = json!({
            "project_path": workspace.to_string_lossy(),
            "ref_bindings": {},
            "parameters": parameters,
        });

        let inv_ctx = RouteInvocationContext {
            route_id: compiled.id.clone().into(),
            method: ctx.request_parts.method,
            uri: ctx.request_parts.uri,
            captures: BTreeMap::from_iter(ctx.captures),
            headers: ctx.request_parts.headers,
            body_raw: ctx.body_raw,
            input,
            principal: Some(ctx.principal),
            workspace_lifeline: Some(workspace_guard),
            launch_timings: None,
            state: ctx.state,
            publication: ctx.publication,
            webhook_dedupe: ctx.webhook_dedupe,
            arrival: crate::auth::RequestArrival::of(&ctx.request_parts.extensions),
        };

        // The confined entry point runs exactly the item the anchor check
        // pinned, with the live-write authority bound to this workspace (the
        // project callbacks write through). Dispatch resolves
        // in normal registered order, so when an earlier-sorting bundle ships
        // the same ref the route is refused rather than run with that item.
        let result = self
            .invoker
            .invoke_confined(
                inv_ctx,
                FixedPrincipalConfinement {
                    subject: pinned_subject,
                    workspace,
                    environment,
                    dispatch_refs: self.dispatch_refs.clone(),
                },
            )
            .await?;

        match result {
            RouteInvocationResult::Json { value, thread_id } => {
                let value = withhold_answer(floor.as_deref(), value)?;
                let handler_value = handler_output_value(&value);
                let response_value = handler_value
                    .get(&self.result_config.envelope_field)
                    .ok_or_else(|| {
                        RouteDispatchError::Internal(format!(
                            "handler '{}' returned no '{}' response envelope",
                            self.source_ref, self.result_config.envelope_field
                        ))
                    })?;
                let envelope: HttpResponseEnvelope = serde_json::from_value(response_value.clone())
                    .map_err(|err| {
                        RouteDispatchError::Internal(format!(
                            "handler '{}' returned invalid HTTP response envelope: {err}",
                            self.source_ref
                        ))
                    })?;
                let mut response = envelope_to_response(
                    envelope,
                    self.result_config.response_bytes_max,
                    floor.as_deref(),
                )?;
                attach_recorded_thread_header(&mut response, thread_id.as_deref())?;
                Ok(response)
            }
            _ => Err(RouteDispatchError::Internal(format!(
                "handler '{}' dispatch returned a non-JSON invocation result",
                self.source_ref
            ))),
        }
    }
}

/// The handler source a request admitted, with what the environment decision
/// needs: the route bundle, its `.ryeos` root, and whether the handler declares
/// required secrets.
struct AnchoredHandlerSource {
    subject: PinnedDispatchSubject,
    route_bundle: String,
    bundle_ai_dir: PathBuf,
    declares_secrets: bool,
}

/// The fixed handler principal's scopes: execute on its own source, live
/// write for its request workspace, and the operator-vault capability only
/// when the signed route declares it.
fn handler_execution_scopes(execute_scope: String, declares_operator_vault: bool) -> Vec<String> {
    let mut scopes = vec![execute_scope];
    if declares_operator_vault {
        scopes.push(ryeos_engine::execution_contract::OPERATOR_VAULT_CAPABILITY.to_string());
    }
    scopes.push(ryeos_engine::execution_contract::LIVE_PROJECT_WRITE_CAPABILITY.to_string());
    scopes
}

/// Select a handler route's project environment.
///
/// - A route that declares `authority.operator_vault` runs with the operator
///   vault exposed only if its bundle's signed manifest allows it
///   (`runtime_authority.operator_vault`); a route cannot self-grant beyond
///   what the node admitted for its bundle.
/// - An undeclared route whose handler declares required secrets would need
///   the operator vault (its request workspace has no other source), so it is
///   refused.
/// - Any other undeclared route runs with the project overlay alone.
///
/// Refusals are the typed [`OperatorVaultCapabilityRequired`], with the
/// reason as context for the daemon log.
///
/// [`OperatorVaultCapabilityRequired`]: ryeos_app::execution_policy::OperatorVaultCapabilityRequired
fn handler_route_environment(
    route_declares_operator_vault: bool,
    handler_declares_secrets: bool,
    manifest_allows_operator_vault: impl FnOnce() -> anyhow::Result<bool>,
) -> anyhow::Result<ryeos_app::execution_policy::LocalLiveEnvironment> {
    use ryeos_app::execution_policy::{LocalLiveEnvironment, OperatorVaultCapabilityRequired};
    if route_declares_operator_vault {
        return match manifest_allows_operator_vault() {
            Ok(true) => Ok(LocalLiveEnvironment::OverlayWithOperatorVault),
            Ok(false) => Err(anyhow::Error::new(OperatorVaultCapabilityRequired).context(
                "the route declares authority.operator_vault but its bundle's signed manifest \
                 does not allow runtime_authority.operator_vault",
            )),
            Err(error) => Err(anyhow::Error::new(OperatorVaultCapabilityRequired).context(
                format!(
                    "the route declares authority.operator_vault but its bundle's signed \
                     manifest could not be verified: {error:#}"
                ),
            )),
        };
    }
    if handler_declares_secrets {
        return Err(anyhow::Error::new(OperatorVaultCapabilityRequired).context(
            "the handler declares required secrets but its route does not declare \
             authority.operator_vault",
        ));
    }
    Ok(LocalLiveEnvironment::OverlayWithoutOperatorVault)
}

/// Resolve the handler source against exactly the route's own registered
/// bundle and pin it; another bundle shipping the same ref is never
/// consulted here.
fn assert_resolved_handler_source_anchored(
    ctx: &RouteDispatchContext,
    source_ref: &str,
    project_root: &Path,
    execution_principal_id: &str,
    execution_scopes: &[String],
) -> Result<AnchoredHandlerSource, RouteDispatchError> {
    let canonical_ref = CanonicalRef::parse(source_ref).map_err(|err| {
        RouteDispatchError::Internal(format!(
            "handler source '{source_ref}' is not a valid canonical ref: {err}"
        ))
    })?;
    let canonical_bundle_root = project_root.canonicalize().map_err(|error| {
        RouteDispatchError::Internal(format!(
            "handler source '{source_ref}': canonicalize route bundle root {}: {error}",
            project_root.display()
        ))
    })?;
    let route_bundle = ctx
        .state
        .engine
        .registered_bundle_name_at(&canonical_bundle_root)
        .ok_or_else(|| {
            RouteDispatchError::Internal(format!(
                "handler source '{source_ref}': route bundle root {} is not a registered bundle",
                canonical_bundle_root.display()
            ))
        })?
        .to_owned();
    let bundle_engine = ctx
        .state
        .engine
        .with_registered_bundle_selection(
            &route_bundle,
            ryeos_engine::item_resolution::RegisteredBundleSelection::Only,
        )
        .map_err(|err| {
            RouteDispatchError::Internal(format!(
                "handler source '{source_ref}': select route bundle '{route_bundle}': {err}"
            ))
        })?;
    let site_id = ctx.state.threads.site_id().to_string();
    let plan_ctx = PlanContext {
        logical_project: ryeos_engine::contracts::LogicalProject::Absent(
            ryeos_engine::contracts::LogicalProjectAbsence::Projectless,
        ),
        requested_by: EffectivePrincipal::Local(Principal {
            fingerprint: execution_principal_id.to_string(),
            scopes: execution_scopes.to_vec(),
        }),
        project_context: ProjectContext::None,
        subject_resolution_authority:
            ryeos_engine::contracts::SubjectResolutionAuthority::Projectless,
        current_site_id: site_id.clone(),
        origin_site_id: site_id,
        execution_hints: Default::default(),
        scheduled_fire: None,
        validate_only: false,
    };

    let resolved = bundle_engine
        .resolve(&plan_ctx, &canonical_ref)
        .map_err(|err| {
            RouteDispatchError::Internal(format!(
                "handler source '{source_ref}' resolution in route bundle '{route_bundle}' \
                 failed: {err}"
            ))
        })?;

    validate_resolved_handler_source_path(&resolved.source_path, project_root, source_ref)?;
    let subject = PinnedDispatchSubject::from_resolved(&resolved).map_err(|error| {
        RouteDispatchError::Internal(format!(
            "handler source '{source_ref}' could not be pinned: {error}"
        ))
    })?;
    Ok(AnchoredHandlerSource {
        subject,
        bundle_ai_dir: canonical_bundle_root.join(ryeos_engine::AI_DIR),
        route_bundle,
        declares_secrets: !resolved.metadata.required_secrets.is_empty(),
    })
}

fn handler_execute_scope(source_ref: &str, route_id: &str) -> Result<String, RouteConfigError> {
    let (kind, subject) =
        source_ref
            .split_once(':')
            .ok_or_else(|| RouteConfigError::InvalidSourceConfig {
                id: route_id.into(),
                src: source_ref.into(),
                reason: "handler source is not a valid canonical ref".into(),
            })?;
    Ok(ryeos_runtime::authorizer::canonical_cap(
        kind, subject, "execute",
    ))
}

fn validate_resolved_handler_source_path(
    source_path: &Path,
    project_root: &Path,
    source_ref: &str,
) -> Result<(), RouteDispatchError> {
    let expected_tools_root = project_root.join(ryeos_engine::AI_DIR).join("tools");
    if path_is_under(source_path, &expected_tools_root) {
        return Ok(());
    }

    Err(RouteDispatchError::Internal(format!(
        "handler source '{source_ref}' resolved to '{}' outside route bundle tools root '{}'",
        source_path.display(),
        expected_tools_root.display()
    )))
}

fn path_is_under(path: &Path, root: &Path) -> bool {
    match (path.canonicalize(), root.canonicalize()) {
        (Ok(path), Ok(root)) => path.starts_with(root),
        _ => path.starts_with(root),
    }
}

fn validate_handler_source(source_ref: &str, route_id: &str) -> Result<String, RouteConfigError> {
    let parsed = crate::routes::parsed_ref::ParsedItemRef::parse(source_ref).map_err(|err| {
        RouteConfigError::InvalidSourceConfig {
            id: route_id.into(),
            src: source_ref.into(),
            reason: format!("source '{source_ref}' is not a valid canonical ref: {err}"),
        }
    })?;
    if parsed.kind() != "tool" {
        return Err(RouteConfigError::InvalidSourceConfig {
            id: route_id.into(),
            src: source_ref.into(),
            reason: "handler mode currently requires a fixed `tool:` source".into(),
        });
    }
    let bare_id = source_ref.strip_prefix("tool:").unwrap_or_default();
    if !bare_id.contains('/') {
        return Err(RouteConfigError::InvalidSourceConfig {
            id: route_id.into(),
            src: source_ref.into(),
            reason: "handler mode requires a bundle-qualified tool ref, e.g. \
                `tool:ryeos-email/webhook/track_click`"
                .into(),
        });
    }
    let bundle_id = ryeos_app::callback_token::effective_bundle_id_from_item_ref(source_ref)
        .filter(|bundle| !bundle.is_empty())
        .ok_or_else(|| RouteConfigError::InvalidSourceConfig {
            id: route_id.into(),
            src: source_ref.into(),
            reason: "handler mode requires a bundle-qualified tool ref, e.g. \
                `tool:ryeos-email/webhook/track_click`"
                .into(),
        })?;
    ryeos_state::objects::validate_bundle_identifier("bundle_id", &bundle_id).map_err(|err| {
        RouteConfigError::InvalidSourceConfig {
            id: route_id.into(),
            src: source_ref.into(),
            reason: format!("{err:#}"),
        }
    })?;
    Ok(bundle_id)
}

fn validate_request_config(
    config: &HandlerRequestConfig,
    raw: &RawRouteSpec,
) -> Result<(), RouteConfigError> {
    if raw.request.body == RawRequestBody::ObjectsPutV1 {
        return Err(RouteConfigError::InvalidSourceConfig {
            id: raw.id.clone(),
            src: "handler".into(),
            reason: "objects_put_v1 is reserved for the exact objects/put JSON service route"
                .into(),
        });
    }
    for header in &config.headers {
        HeaderName::from_bytes(header.as_bytes()).map_err(|err| {
            RouteConfigError::InvalidSourceConfig {
                id: raw.id.clone(),
                src: "handler".into(),
                reason: format!("invalid request header name '{header}': {err}"),
            }
        })?;
    }
    if config.body && raw.request.body == RawRequestBody::None {
        return Err(RouteConfigError::InvalidSourceConfig {
            id: raw.id.clone(),
            src: "handler".into(),
            reason: "source_config.request.body is true but request.body is none".into(),
        });
    }
    Ok(())
}

fn validate_result_config(
    config: &HandlerResultConfig,
    raw: &RawRouteSpec,
) -> Result<(), RouteConfigError> {
    if config.envelope_field.trim().is_empty() {
        return Err(RouteConfigError::InvalidSourceConfig {
            id: raw.id.clone(),
            src: "handler".into(),
            reason: "source_config.result.envelope_field must not be empty".into(),
        });
    }
    if config.response_bytes_max == 0 {
        return Err(RouteConfigError::InvalidSourceConfig {
            id: raw.id.clone(),
            src: "handler".into(),
            reason: "source_config.result.response_bytes_max must be greater than zero".into(),
        });
    }
    Ok(())
}

pub(crate) fn bundle_root_from_route_source(source_file: &Path) -> Option<PathBuf> {
    let mut roots = Vec::new();
    for ai_dir in source_file.ancestors().filter(|path| {
        path.file_name().and_then(|name| name.to_str()) == Some(ryeos_engine::AI_DIR)
    }) {
        let relative = source_file.strip_prefix(ai_dir).ok()?;
        let mut components = relative.components();
        if components.next()?.as_os_str() == "node" && components.next()?.as_os_str() == "routes" {
            roots.push(ai_dir.parent()?.to_path_buf());
        }
    }
    match roots.as_slice() {
        [root] => Some(root.clone()),
        _ => None,
    }
}

fn bundle_id_from_bundle_root(bundle_root: &Path) -> Option<String> {
    bundle_root
        .file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty())
        .map(str::to_string)
}

fn handler_output_value(value: &Value) -> &Value {
    let dispatch_result = value.get("result").unwrap_or(value);
    dispatch_result.get("result").unwrap_or(dispatch_result)
}

fn build_route_envelope(
    compiled: &CompiledRoute,
    ctx: &RouteDispatchContext,
    config: &HandlerRequestConfig,
    body_mode: &RawRequestBody,
) -> Result<RouteEnvelope, RouteDispatchError> {
    let principal = &ctx.principal;
    let path = ctx.request_parts.uri.path().to_string();
    let (uri, raw_query) = request_uri_fields(&ctx.request_parts.uri, config.query);
    Ok(RouteEnvelope {
        route: RouteEnvelopeRoute {
            id: compiled.id.clone(),
        },
        request: RequestEnvelope {
            method: ctx.request_parts.method.to_string(),
            path,
            uri,
            raw_query,
            query: config
                .query
                .then(|| query_params_to_json(ctx.request_parts.uri.query())),
            path_params: config
                .path_params
                .then(|| BTreeMap::from_iter(ctx.captures.clone())),
            headers: collect_allowed_headers(&ctx.request_parts.headers, &config.headers),
            body: if config.body {
                body_envelope(body_mode, &ctx.body_raw)?
            } else {
                BodyEnvelope::None
            },
        },
        principal: PrincipalEnvelope {
            id: principal.id.clone(),
            verified: principal.verified,
            verifier: principal.verifier_key,
            metadata: principal.metadata.clone(),
        },
    })
}

fn request_uri_fields(uri: &Uri, include_query: bool) -> (String, Option<String>) {
    if include_query {
        (uri.to_string(), uri.query().map(str::to_string))
    } else {
        (uri.path().to_string(), None)
    }
}

fn collect_allowed_headers(headers: &HeaderMap, allowlist: &[String]) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for header in allowlist {
        let Ok(name) = HeaderName::from_bytes(header.as_bytes()) else {
            continue;
        };
        if let Some(value) = headers.get(&name).and_then(|value| value.to_str().ok()) {
            out.insert(name.as_str().to_string(), value.to_string());
        }
    }
    out
}

fn body_envelope(mode: &RawRequestBody, raw: &[u8]) -> Result<BodyEnvelope, RouteDispatchError> {
    match mode {
        RawRequestBody::None => Ok(BodyEnvelope::None),
        RawRequestBody::ObjectsPutV1 => Err(RouteDispatchError::BadRequest(
            "objects_put_v1 body profile is only valid for the objects/put JSON service route"
                .into(),
        )),
        RawRequestBody::Json => {
            let json = serde_json::from_slice(raw).map_err(|err| {
                RouteDispatchError::BadRequest(format!("invalid JSON body: {err}"))
            })?;
            Ok(BodyEnvelope::Json { json })
        }
        RawRequestBody::Text => {
            let text = std::str::from_utf8(raw)
                .map_err(|err| {
                    RouteDispatchError::BadRequest(format!("invalid UTF-8 body: {err}"))
                })?
                .to_string();
            Ok(BodyEnvelope::Text { text })
        }
        RawRequestBody::Raw => Ok(BodyEnvelope::Base64 {
            base64: base64::engine::general_purpose::STANDARD.encode(raw),
        }),
    }
}

fn query_params_to_json(query: Option<&str>) -> Value {
    let mut map = serde_json::Map::new();
    let Some(query) = query else {
        return Value::Object(map);
    };

    for (key, value) in form_urlencoded::parse(query.as_bytes()) {
        map.insert(key.into_owned(), Value::String(value.into_owned()));
    }

    Value::Object(map)
}

/// A handler route failure for the caller: internal detail concealed for
/// everyone, then, for a caller that is not the operator, the failure only
/// when its text and body hold none of the node's secrets.
fn floor_handler_error(
    floor: Option<&SecretFloor>,
    route_id: &str,
    source_ref: &str,
    error: RouteDispatchError,
) -> RouteDispatchError {
    withhold_error(floor, error.conceal_handler_detail(route_id, source_ref))
}

/// The HTTP response a handler's envelope describes. `floor` is the caller's
/// secret floor (`None` for the operator): a base64 body is judged decoded,
/// since its encoded text cannot show a secret.
fn envelope_to_response(
    envelope: HttpResponseEnvelope,
    response_bytes_max: usize,
    floor: Option<&SecretFloor>,
) -> Result<Response, RouteDispatchError> {
    let status_raw = envelope.status.unwrap_or(200);
    if !(200..=599).contains(&status_raw) {
        return Err(RouteDispatchError::Internal(format!(
            "handler response status must be in 200..=599; got {status_raw}"
        )));
    }
    let status = StatusCode::from_u16(status_raw).map_err(|err| {
        RouteDispatchError::Internal(format!("invalid handler response status: {err}"))
    })?;

    let body_fields = [
        envelope.json.is_some(),
        envelope.body.is_some(),
        envelope.body_base64.is_some(),
    ]
    .into_iter()
    .filter(|present| *present)
    .count();
    if body_fields > 1 {
        return Err(RouteDispatchError::Internal(
            "handler response envelope must set at most one of json/body/body_base64".into(),
        ));
    }
    if matches!(status_raw, 204 | 205 | 304) && body_fields > 0 {
        return Err(RouteDispatchError::Internal(
            "handler response envelope must not include a body for 204/205/304".into(),
        ));
    }
    if envelope.json.is_some() && envelope.content_type.is_some() {
        return Err(RouteDispatchError::Internal(
            "handler response envelope must not set content_type with json; JSON responses use application/json".into(),
        ));
    }
    if body_fields == 0 && envelope.content_type.is_some() {
        return Err(RouteDispatchError::Internal(
            "handler response envelope must not set content_type without body or body_base64"
                .into(),
        ));
    }
    if let Some(content_type) = &envelope.content_type {
        HeaderValue::from_str(content_type).map_err(|err| {
            RouteDispatchError::Internal(format!(
                "handler response contains invalid content_type: {err}"
            ))
        })?;
    }

    let mut builder = Response::builder().status(status);
    for (name, value) in envelope.headers {
        let name = HeaderName::from_bytes(name.as_bytes()).map_err(|err| {
            RouteDispatchError::Internal(format!(
                "handler response contains invalid header name: {err}"
            ))
        })?;
        validate_response_header(&name)?;
        let value = HeaderValue::from_str(&value).map_err(|err| {
            RouteDispatchError::Internal(format!(
                "handler response contains invalid header value for '{}': {err}",
                name.as_str()
            ))
        })?;
        builder = builder.header(name, value);
    }

    let body = if let Some(json_body) = envelope.json {
        builder = builder.header(header::CONTENT_TYPE, "application/json");
        let body = serde_json::to_vec(&json_body).map_err(|err| {
            RouteDispatchError::Internal(format!("failed to encode handler JSON response: {err}"))
        })?;
        validate_response_size(body.len(), response_bytes_max)?;
        Body::from(body)
    } else if let Some(body) = envelope.body {
        if let Some(content_type) = &envelope.content_type {
            builder = builder.header(header::CONTENT_TYPE, content_type);
        }
        validate_response_size(body.len(), response_bytes_max)?;
        Body::from(body)
    } else if let Some(body_base64) = envelope.body_base64 {
        if let Some(content_type) = &envelope.content_type {
            builder = builder.header(header::CONTENT_TYPE, content_type);
        }
        let body = base64::engine::general_purpose::STANDARD
            .decode(body_base64.as_bytes())
            .map_err(|err| {
                RouteDispatchError::Internal(format!(
                    "handler response body_base64 is invalid: {err}"
                ))
            })?;
        validate_response_size(body.len(), response_bytes_max)?;
        withhold_answer(
            floor,
            Value::String(String::from_utf8_lossy(&body).into_owned()),
        )?;
        Body::from(body)
    } else {
        Body::empty()
    };

    builder.body(body).map_err(|err| {
        RouteDispatchError::Internal(format!("failed to build handler response: {err}"))
    })
}

fn validate_response_size(len: usize, max: usize) -> Result<(), RouteDispatchError> {
    if len > max {
        return Err(RouteDispatchError::Internal(format!(
            "handler response body is {len} bytes, exceeding response_bytes_max {max}"
        )));
    }
    Ok(())
}

fn validate_response_header(name: &HeaderName) -> Result<(), RouteDispatchError> {
    const DENIED: &[&str] = &[
        "connection",
        "content-length",
        "content-type",
        "host",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "set-cookie",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
    ];
    if DENIED.contains(&name.as_str()) {
        return Err(RouteDispatchError::Internal(format!(
            "handler response header '{}' is not allowed",
            name.as_str()
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;
    use ryeos_engine::route_raw::{RawLimits, RawRequest, RawRequestBody, RawResponseSpec};
    use std::fs;

    #[test]
    fn handler_request_config_rejects_objects_put_profile() {
        let mut raw = raw_handler_route(Value::Null);
        raw.request.body = RawRequestBody::ObjectsPutV1;
        assert!(matches!(
            validate_request_config(&HandlerRequestConfig::default(), &raw),
            Err(RouteConfigError::InvalidSourceConfig { .. })
        ));
    }

    fn raw_handler_route(source_config: Value) -> RawRouteSpec {
        RawRouteSpec {
            id: "ryeos-email.track_click".into(),
            path: "/track/click".into(),
            methods: ["GET".to_string()].into_iter().collect(),
            auth: "none".into(),
            auth_config: None,
            limits: RawLimits::default(),
            response: RawResponseSpec {
                mode: "handler".into(),
                source: Some("tool:ryeos-email/webhook/track_click".into()),
                source_config,
                status: None,
                content_type: None,
                body_b64: None,
                frame_policy: false,
            },
            execute: None,
            request: RawRequest::default(),
            source_file: PathBuf::from("/tmp/ryeos-email/.ryeos/node/routes/click.yaml"),
            authority: None,
            required_caps: Vec::new(),
        }
    }

    #[test]
    fn compile_accepts_bundle_qualified_tool_source() {
        let raw = raw_handler_route(json!({
            "request": {
                "query": true,
                "headers": ["user-agent", "x-forwarded-for"]
            }
        }));

        HandlerMode.compile(&raw).unwrap();
    }

    #[test]
    fn compile_uses_fixed_route_handler_authority() {
        let raw = raw_handler_route(Value::Null);

        let compiled = HandlerMode.compile(&raw).unwrap();
        let handler = compiled
            .as_any()
            .downcast_ref::<CompiledHandlerMode>()
            .unwrap();

        assert_eq!(
            handler.execution_principal_id,
            "route-handler:ryeos-email:ryeos-email.track_click"
        );
        assert_eq!(
            handler.execution_scopes,
            vec![
                "ryeos.execute.tool.ryeos-email/webhook/track_click".to_string(),
                ryeos_engine::execution_contract::LIVE_PROJECT_WRITE_CAPABILITY.to_string(),
            ]
        );
        match &handler.invoker.authority {
            DispatchAuthority::FixedPrincipal {
                fingerprint,
                scopes,
            } => {
                assert_eq!(fingerprint, &handler.execution_principal_id);
                assert_eq!(scopes, &handler.execution_scopes);
            }
            DispatchAuthority::CallerPrincipal => {
                panic!("handler mode must not use caller authority")
            }
        }
    }

    #[test]
    fn a_route_declaring_directives_lends_its_principal_no_scope_for_them() {
        let compile = |source_config: Value| {
            let compiled = HandlerMode
                .compile(&raw_handler_route(source_config))
                .unwrap();
            let handler = compiled
                .as_any()
                .downcast_ref::<CompiledHandlerMode>()
                .unwrap();
            (
                handler.execution_scopes.clone(),
                handler.dispatch_refs.clone(),
            )
        };
        let (none_scopes, none_refs) = compile(json!({"authority": {}}));
        assert!(none_refs.is_empty());
        let (scopes, refs) = compile(json!({"authority": {"dispatch": ["directive:mail/triage"]}}));
        assert_eq!(refs, vec!["directive:mail/triage".to_string()]);
        assert_eq!(
            scopes, none_scopes,
            "a declared ref lends the principal no scope"
        );
        assert!(
            HandlerMode
                .compile(&raw_handler_route(
                    json!({"authority": {"dispatch": ["directive:mail/*"]}})
                ))
                .is_err()
        );
    }

    #[test]
    fn route_declared_operator_vault_is_the_only_way_its_principal_holds_the_capability() {
        let vault = ryeos_engine::execution_contract::OPERATOR_VAULT_CAPABILITY.to_string();
        let compiled_scopes = |source_config: Value| {
            let compiled = HandlerMode
                .compile(&raw_handler_route(source_config))
                .unwrap();
            let handler = compiled
                .as_any()
                .downcast_ref::<CompiledHandlerMode>()
                .unwrap();
            (
                handler.declares_operator_vault,
                handler.execution_scopes.clone(),
            )
        };

        for undeclared in [
            Value::Null,
            json!({"authority": {}}),
            json!({"authority": {"operator_vault": false}}),
        ] {
            let (declared, scopes) = compiled_scopes(undeclared);
            assert!(!declared);
            assert!(!scopes.contains(&vault), "{scopes:?}");
        }

        let (declared, scopes) = compiled_scopes(json!({"authority": {"operator_vault": true}}));
        assert!(declared);
        assert_eq!(
            scopes,
            vec![
                "ryeos.execute.tool.ryeos-email/webhook/track_click".to_string(),
                vault,
                ryeos_engine::execution_contract::LIVE_PROJECT_WRITE_CAPABILITY.to_string(),
            ]
        );

        // The authority block is closed: no other self-asserted authority.
        assert!(
            HandlerMode
                .compile(&raw_handler_route(json!({
                    "authority": {"capabilities": ["ryeos.use.vault.operator"]}
                })))
                .is_err()
        );
    }

    #[test]
    fn only_a_route_declaring_the_operator_vault_is_registered_to_receive_node_secrets() {
        let registry = ryeos_app::route_handler_principal::RouteHandlerRegistry::default();
        for undeclared in [
            Value::Null,
            json!({"authority": {}}),
            json!({"authority": {"operator_vault": false}}),
        ] {
            let compiled = HandlerMode.compile(&raw_handler_route(undeclared)).unwrap();
            assert!(compiled.operator_vault_route_handler().is_none());
            registry
                .replace(
                    compiled
                        .operator_vault_route_handler()
                        .into_iter()
                        .collect(),
                )
                .unwrap();
            assert!(!registry.is_registered("route-handler:ryeos-email:ryeos-email.track_click"));
        }
        let compiled = HandlerMode
            .compile(&raw_handler_route(
                json!({"authority": {"operator_vault": true}}),
            ))
            .unwrap();
        let route = compiled.operator_vault_route_handler().unwrap();
        assert_eq!(
            route.principal_id(),
            "route-handler:ryeos-email:ryeos-email.track_click"
        );
        registry.replace(vec![route]).unwrap();
        assert!(registry.is_registered("route-handler:ryeos-email:ryeos-email.track_click"));
    }

    #[test]
    fn handler_route_environment_requires_route_declaration_and_manifest_bound() {
        use ryeos_app::execution_policy::{LocalLiveEnvironment, OperatorVaultCapabilityRequired};
        let typed = |result: anyhow::Result<LocalLiveEnvironment>| {
            let error = result.expect_err("the route must be refused");
            assert_eq!(
                error.downcast_ref::<OperatorVaultCapabilityRequired>(),
                Some(&OperatorVaultCapabilityRequired),
                "{error:#}"
            );
            assert!(
                crate::routes::response_modes::execute_mode::operator_vault_route_error(&error)
                    .is_some()
            );
            format!("{error:#}")
        };

        // Declared and allowed by the signed manifest.
        assert_eq!(
            handler_route_environment(true, true, || Ok(true)).unwrap(),
            LocalLiveEnvironment::OverlayWithOperatorVault
        );
        // Declared but not allowed, or unverifiable: no self-grant.
        assert!(typed(handler_route_environment(true, true, || Ok(false))).contains("manifest"));
        assert!(
            typed(handler_route_environment(true, false, || {
                anyhow::bail!("required signed bundle manifest is missing")
            }))
            .contains("missing")
        );
        // Undeclared: a handler needing secrets would need the operator vault.
        let mut consulted = false;
        assert!(
            typed(handler_route_environment(false, true, || {
                consulted = true;
                Ok(true)
            }))
            .contains("does not declare")
        );
        assert!(
            !consulted,
            "an undeclared route never consults the manifest"
        );
        // Undeclared and secret-free: the project overlay alone.
        assert_eq!(
            handler_route_environment(false, false, || Ok(true)).unwrap(),
            LocalLiveEnvironment::OverlayWithoutOperatorVault
        );
    }

    #[test]
    fn compile_rejects_source_config_project_path() {
        let raw = raw_handler_route(json!({
            "project_path": "/tmp/ryeos-email",
            "request": { "query": true }
        }));

        let err = match HandlerMode.compile(&raw) {
            Ok(_) => panic!("expected project_path to be rejected"),
            Err(err) => err.to_string(),
        };
        assert!(err.contains("invalid source_config"), "got: {err}");
        assert!(err.contains("unknown field `project_path`"), "got: {err}");
    }

    #[test]
    fn compile_rejects_non_tool_source() {
        let mut raw = raw_handler_route(Value::Null);
        raw.response.source = Some("service:health/status".into());

        let err = match HandlerMode.compile(&raw) {
            Ok(_) => panic!("expected non-tool source to be rejected"),
            Err(err) => err.to_string(),
        };
        assert!(
            err.contains("requires a fixed `tool:` source"),
            "got: {err}"
        );
    }

    #[test]
    fn compile_rejects_unqualified_tool_source() {
        let mut raw = raw_handler_route(Value::Null);
        raw.response.source = Some("tool:track_click".into());

        let err = match HandlerMode.compile(&raw) {
            Ok(_) => panic!("expected unqualified tool source to be rejected"),
            Err(err) => err.to_string(),
        };
        assert!(err.contains("bundle-qualified tool ref"), "got: {err}");
    }

    #[test]
    fn compile_rejects_cross_bundle_source() {
        let mut raw = raw_handler_route(Value::Null);
        raw.response.source = Some("tool:other-bundle/webhook/track_click".into());

        let err = match HandlerMode.compile(&raw) {
            Ok(_) => panic!("expected cross-bundle source to be rejected"),
            Err(err) => err.to_string(),
        };
        assert!(err.contains("must match route bundle"), "got: {err}");
    }

    #[test]
    fn compile_rejects_route_source_outside_node_routes() {
        let mut raw = raw_handler_route(Value::Null);
        raw.source_file = PathBuf::from("/tmp/ryeos-email/.ryeos/routes/click.yaml");

        let err = match HandlerMode.compile(&raw) {
            Ok(_) => panic!("expected non-node route source to be rejected"),
            Err(err) => err.to_string(),
        };
        assert!(err.contains(".ryeos/node/routes"), "got: {err}");
    }

    #[test]
    fn compile_rejects_nested_node_routes_source() {
        let mut raw = raw_handler_route(Value::Null);
        raw.source_file = PathBuf::from(
            "/tmp/ryeos-email/.ryeos/node/routes/nested/.ryeos/node/routes/click.yaml",
        );

        let err = match HandlerMode.compile(&raw) {
            Ok(_) => panic!("expected nested route source to be rejected"),
            Err(err) => err.to_string(),
        };
        assert!(err.contains(".ryeos/node/routes"), "got: {err}");
    }

    #[test]
    fn handler_output_value_unwraps_inline_dispatch_result() {
        let value = json!({
            "thread": {"thread_id": "T-test"},
            "result": {
                "outcome_code": "success",
                "result": {
                    "response": {
                        "status": 200,
                        "json": {"ok": true}
                    }
                },
                "error": null,
                "artifacts": []
            }
        });

        assert_eq!(handler_output_value(&value)["response"]["json"]["ok"], true);
    }

    #[test]
    fn query_params_remain_strings() {
        let value = query_params_to_json(Some("id=00123&enabled=false&count=42"));

        assert_eq!(value["id"], "00123");
        assert_eq!(value["enabled"], "false");
        assert_eq!(value["count"], "42");
    }

    #[test]
    fn request_uri_fields_omit_query_when_disabled() {
        let uri: Uri = "/track/click?id=00123&secret=token".parse().unwrap();

        let (sanitized_uri, raw_query) = request_uri_fields(&uri, false);

        assert_eq!(sanitized_uri, "/track/click");
        assert_eq!(raw_query, None);
    }

    #[test]
    fn request_uri_fields_include_query_when_enabled() {
        let uri: Uri = "/track/click?id=00123&secret=token".parse().unwrap();

        let (sanitized_uri, raw_query) = request_uri_fields(&uri, true);

        assert_eq!(sanitized_uri, "/track/click?id=00123&secret=token");
        assert_eq!(raw_query.as_deref(), Some("id=00123&secret=token"));
    }

    #[test]
    fn resolved_handler_source_path_accepts_bundle_tool() {
        let temp = tempfile::tempdir().unwrap();
        let bundle_root = temp.path().join("ryeos-email");
        let tool_path = bundle_root
            .join(ryeos_engine::AI_DIR)
            .join("tools")
            .join("ryeos-email/webhook/track_click.py");
        fs::create_dir_all(tool_path.parent().unwrap()).unwrap();
        fs::write(&tool_path, "# tool\n").unwrap();

        validate_resolved_handler_source_path(
            &tool_path,
            &bundle_root,
            "tool:ryeos-email/webhook/track_click",
        )
        .unwrap();
    }

    #[test]
    fn resolved_handler_source_path_rejects_external_winner() {
        let temp = tempfile::tempdir().unwrap();
        let bundle_root = temp.path().join("ryeos-email");
        let system_tool = temp
            .path()
            .join("system")
            .join(ryeos_engine::AI_DIR)
            .join("tools")
            .join("ryeos-email/webhook/track_click.py");
        fs::create_dir_all(system_tool.parent().unwrap()).unwrap();
        fs::write(&system_tool, "# shadowing system tool\n").unwrap();

        let err = validate_resolved_handler_source_path(
            &system_tool,
            &bundle_root,
            "tool:ryeos-email/webhook/track_click",
        )
        .unwrap_err()
        .to_string();

        assert!(
            err.contains("outside route bundle tools root"),
            "got: {err}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn resolved_handler_source_path_rejects_symlink_escape() {
        let temp = tempfile::tempdir().unwrap();
        let bundle_root = temp.path().join("ryeos-email");
        let external_dir = temp.path().join("external");
        let external_tool = external_dir.join("track_click.py");
        fs::create_dir_all(&external_dir).unwrap();
        fs::write(&external_tool, "# escaped tool\n").unwrap();

        let tools_root = bundle_root.join(ryeos_engine::AI_DIR).join("tools");
        fs::create_dir_all(&tools_root).unwrap();
        let symlink_path = tools_root.join("track_click.py");
        std::os::unix::fs::symlink(&external_tool, &symlink_path).unwrap();

        let err = validate_resolved_handler_source_path(
            &symlink_path,
            &bundle_root,
            "tool:ryeos-email/webhook/track_click",
        )
        .unwrap_err()
        .to_string();

        assert!(
            err.contains("outside route bundle tools root"),
            "got: {err}"
        );
    }

    #[tokio::test]
    async fn response_envelope_builds_redirect() {
        let response = envelope_to_response(
            HttpResponseEnvelope {
                status: Some(302),
                headers: [("Location".to_string(), "https://example.com".to_string())]
                    .into_iter()
                    .collect(),
                content_type: None,
                body: None,
                body_base64: None,
                json: None,
            },
            default_response_bytes_max(),
            None,
        )
        .unwrap();

        assert_eq!(response.status(), StatusCode::FOUND);
        assert_eq!(
            response.headers().get(header::LOCATION).unwrap(),
            "https://example.com"
        );
    }

    #[tokio::test]
    async fn response_envelope_builds_pixel_body() {
        let response = envelope_to_response(
            HttpResponseEnvelope {
                status: Some(200),
                headers: BTreeMap::new(),
                content_type: Some("image/gif".into()),
                body: None,
                body_base64: Some("R0lGODlhAQABAAAAACw=".into()),
                json: None,
            },
            default_response_bytes_max(),
            None,
        )
        .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get(header::CONTENT_TYPE).unwrap(),
            "image/gif"
        );
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        assert!(!bytes.is_empty());
    }

    #[test]
    fn response_envelope_rejects_set_cookie() {
        let err = envelope_to_response(
            HttpResponseEnvelope {
                status: Some(200),
                headers: [("Set-Cookie".to_string(), "a=b".to_string())]
                    .into_iter()
                    .collect(),
                content_type: None,
                body: None,
                body_base64: None,
                json: None,
            },
            default_response_bytes_max(),
            None,
        )
        .unwrap_err()
        .to_string();

        assert!(err.contains("not allowed"), "got: {err}");
    }

    #[test]
    fn response_envelope_rejects_hop_by_hop_headers() {
        for denied in ["Keep-Alive", "Proxy-Authorization", "Transfer-Encoding"] {
            let err = envelope_to_response(
                HttpResponseEnvelope {
                    status: Some(200),
                    headers: [(denied.to_string(), "x".to_string())]
                        .into_iter()
                        .collect(),
                    content_type: None,
                    body: None,
                    body_base64: None,
                    json: None,
                },
                default_response_bytes_max(),
                None,
            )
            .unwrap_err()
            .to_string();

            assert!(err.contains("not allowed"), "header {denied} got: {err}");
        }
    }

    #[test]
    fn response_envelope_rejects_content_type_with_json() {
        let err = envelope_to_response(
            HttpResponseEnvelope {
                status: Some(200),
                headers: BTreeMap::new(),
                content_type: Some("application/vnd.custom+json".into()),
                body: None,
                body_base64: None,
                json: Some(json!({"ok": true})),
            },
            default_response_bytes_max(),
            None,
        )
        .unwrap_err()
        .to_string();

        assert!(
            err.contains("must not set content_type with json"),
            "got: {err}"
        );
    }

    #[test]
    fn response_envelope_rejects_oversized_body() {
        let err = envelope_to_response(
            HttpResponseEnvelope {
                status: Some(200),
                headers: BTreeMap::new(),
                content_type: Some("text/plain".into()),
                body: Some("too large".into()),
                body_base64: None,
                json: None,
            },
            4,
            None,
        )
        .unwrap_err()
        .to_string();

        assert!(err.contains("exceeding response_bytes_max"), "got: {err}");
    }

    #[test]
    fn a_decoded_body_holding_a_secret_is_refused_to_a_non_operator_only() {
        use base64::Engine as _;
        const SECRET: &str = "sk-live-0123456789";
        let floor = SecretFloor::from_values(vec![SECRET.to_owned()]);
        let envelope = || HttpResponseEnvelope {
            status: Some(200),
            headers: BTreeMap::new(),
            content_type: Some("text/plain".into()),
            body: None,
            body_base64: Some(
                base64::engine::general_purpose::STANDARD.encode(format!("token {SECRET}")),
            ),
            json: None,
        };
        let refused = envelope_to_response(envelope(), default_response_bytes_max(), Some(&floor))
            .unwrap_err();
        match refused {
            RouteDispatchError::Structured { code, body, .. } => {
                assert_eq!(code, "secret_floor_withheld");
                assert!(!body.to_string().contains(SECRET));
            }
            other => panic!("not the typed refusal: {other}"),
        }
        assert!(envelope_to_response(envelope(), default_response_bytes_max(), None).is_ok());
    }

    #[test]
    fn a_handler_route_failure_with_a_secret_is_refused_to_a_non_operator() {
        const SECRET: &str = "sk-live-0123456789";
        let floor = SecretFloor::from_values(vec![SECRET.to_owned()]);
        let structured = || RouteDispatchError::Structured {
            code: "handler_refused".to_owned(),
            status: 400,
            body: serde_json::json!({"detail": format!("token {SECRET}")}),
            thread_id: None,
        };
        assert!(matches!(
            floor_handler_error(Some(&floor), "route", "source", structured()),
            RouteDispatchError::Structured { code, .. } if code == "secret_floor_withheld"
        ));
        // Internal detail is concealed for everyone, the operator included.
        match floor_handler_error(
            None,
            "route",
            "source",
            RouteDispatchError::Internal(format!("path /x {SECRET}")),
        ) {
            RouteDispatchError::Internal(detail) => assert!(!detail.contains(SECRET)),
            _ => panic!("internal detail was not concealed"),
        }
        // The operator receives any other failure whole.
        match floor_handler_error(None, "route", "source", structured()) {
            RouteDispatchError::Structured { body, .. } => {
                assert!(body.to_string().contains(SECRET));
            }
            _ => panic!("the operator's failure was changed"),
        }
    }

    #[test]
    fn a_handler_answer_with_a_secret_is_refused_to_a_non_operator_whole() {
        const SECRET: &str = "sk-live-0123456789";
        let floor = SecretFloor::from_values(vec![SECRET.to_owned()]);
        let answer = json!({"result": {"response": {"json": {"k": format!("v {SECRET}")}}}});
        assert!(matches!(
            withhold_answer(Some(&floor), answer.clone()),
            Err(RouteDispatchError::Structured { code, .. }) if code == "secret_floor_withheld"
        ));
        assert_eq!(withhold_answer(None, answer.clone()).unwrap(), answer);
    }
}
