//! `ui.launch.mint` — mint a launch token bound to a session.
//!
//! Called by the web launcher binary with a verified signed caller. Creates
//! the exact signed surface/view closure into a session-bound binding and
//! and returns a short-lived idempotent activation token plus its local URL.

use std::sync::Arc;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use ryeos_api::registry::ServiceDescriptor;
use ryeos_app::handler_context::HandlerContext;
use ryeos_app::handler_error::HandlerError;
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;
use ryeos_node_runtime::node_policy::sections::read_disclosure::ReadDisclosurePolicy;

use crate::browser_session::{LaunchContext, SessionTiming};
use crate::compiled_binding::{
    BindingCompileContext, CompiledUiDispatchClass, CompiledUiTarget, SessionCompiledUiBinding,
};
use crate::handlers::ui_invocations_dispatch::prepare_item_ref;
use crate::state::get_ui_state;

const UI_LAUNCH_MINT_CAP: &str = "ryeos.execute.service.ui/launch/mint";

pub(crate) fn binding_request_bounds(
    state: &AppState,
) -> Result<ryeos_client_base::ui::UiBindingRequestBounds> {
    let maximum = state
        .node_config
        .routes
        .iter()
        .find(|route| {
            route.response.source.as_deref()
                == Some(super::ui_invocations_dispatch::DESCRIPTOR.service_ref)
        })
        .map(|route| route.limits.body_bytes_max)
        .ok_or_else(|| HandlerError::Internal("UI binding dispatch route is absent".into()))?;
    Ok(ryeos_client_base::ui::UiBindingRequestBounds {
        max_request_bytes: maximum,
        max_input_bytes: maximum,
        max_seat_append_bytes: state
            .node_config
            .routes
            .iter()
            .find(|route| {
                route.response.source.as_deref()
                    == Some(super::ui_seat::APPEND_DESCRIPTOR.service_ref)
            })
            .map(|route| route.limits.body_bytes_max)
            .ok_or_else(|| HandlerError::Internal("UI seat append route is absent".into()))?,
    })
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub ui_binding_contract_revision: String,
    pub root_ref: String,
    #[serde(default)]
    pub project_path: Option<String>,
    #[serde(default)]
    pub user_principal_id: Option<String>,
    /// Capability patterns that narrow the session below the node's session
    /// ceiling. A minter can only ask for less authority, never more.
    #[serde(default)]
    pub scopes: Option<Vec<String>>,
}

#[derive(Debug, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Response {
    pub ui_binding_contract_revision: &'static str,
    pub token: String,
    pub launch_url: String,
    pub session_id: String,
    /// The authority the session actually holds: the minter's scopes, the
    /// node's session ceiling and the requested narrowing, intersected.
    pub granted_caps: Vec<String>,
    pub attachment: ryeos_client_base::ui::UiBindingAttachment,
}

pub async fn handle(req: Request, ctx: HandlerContext, state: Arc<AppState>) -> Result<Value> {
    let _timing = crate::phase_timing::PhaseTimer::start("launch_mint", "total");
    require_current_binding_contract(&req.ui_binding_contract_revision)?;

    // Require a verified signed caller. Hosted principal launches bind
    // principal storage to this caller's fingerprint.
    if !ctx.is_present() || !ctx.verified {
        return Err(HandlerError::Forbidden(
            "ui.launch.mint requires verified signed caller".into(),
        )
        .into());
    }
    // A peer node's key (a request from an origin site that no node
    // forwarded) never opens a browser session, whatever scopes its grant
    // holds.
    if ctx.facts.origin_site.is_some() && ctx.facts.forwarded_by.is_none() {
        return Err(HandlerError::Forbidden(
            "a remote_node key cannot open a browser session".into(),
        )
        .into());
    }
    if !ctx
        .scopes
        .iter()
        .any(|scope| ryeos_state::capability::grant_matches(scope, UI_LAUNCH_MINT_CAP))
    {
        return Err(
            HandlerError::Forbidden(format!("{UI_LAUNCH_MINT_CAP} capability required")).into(),
        );
    }
    let authorized_project = req
        .project_path
        .as_deref()
        .map(|project_path| {
            super::ui_projects::authorize_launch_project(&ctx, &state, project_path)
        })
        .transpose()?;
    let registered_project_id = authorized_project
        .as_ref()
        .and_then(|(_, registered_project_id)| registered_project_id.clone());
    let project_authority = authorized_project.map(|(authority, _)| Arc::new(authority));

    let user_principal_id = match req.user_principal_id.clone() {
        Some(principal) => {
            ryeos_app::principal::principal_storage_key(&principal)
                .map_err(|err| HandlerError::BadRequest(format!("{err:#}")))?;
            if principal != ctx.fingerprint {
                return Err(HandlerError::Forbidden(
                    "user_principal_id must match verified caller".into(),
                )
                .into());
            }
            Some(principal)
        }
        None => {
            // A session without hosted-principal storage is the local UI lane.
            // Establish that fact at mint time; later compiled dispatch may
            // trust the retained principal but never reinterpret a cookie as
            // local-operator authority.
            ryeos_app::operator_authority::require_local_configured_operator(&state, &ctx)
                .map_err(|_| {
                    HandlerError::Forbidden("configured local operator required".into())
                })?;
            None
        }
    };

    let session_policy = state.node_policy.require::<
        ryeos_node_runtime::node_policy::sections::ui_browser_sessions::UiBrowserSessionPolicy,
    >()?;
    let granted_caps = effective_session_caps(&ctx.scopes, session_policy, req.scopes.as_deref())?;
    // Every compile and admission after this point sees the session's
    // grant, never the minter's own scopes.
    let mut session_ctx = ctx.clone();
    session_ctx.scopes = granted_caps.clone();

    let (compiled_binding, presentation) = {
        let _timing = crate::phase_timing::PhaseTimer::start("launch_mint", "binding_compile");
        compile_session_binding(&req, &session_ctx, &state, project_authority.as_deref())?
    };
    // The seat may open only the Surfaces its session policy names: the
    // root, when it is a Surface, and every Surface a presentation opens at
    // start.
    let seat_key = user_principal_id.as_deref().unwrap_or(&ctx.fingerprint);
    for surface_ref in minted_surfaces(&compiled_binding, &presentation) {
        crate::session_surface_policy::require_surface_admitted(&state, seat_key, &surface_ref)?;
    }
    // A presentation root opens under the same policy as a Surface.
    if !compiled_binding
        .binding
        .surface
        .canonical_ref
        .starts_with("surface:")
    {
        crate::session_surface_policy::require_surface_admitted(
            &state,
            seat_key,
            &compiled_binding.binding.surface.canonical_ref,
        )?;
    }
    let _project_registry_gate = match (
        registered_project_id.as_deref(),
        project_authority.as_deref(),
    ) {
        (Some(registered_project_id), Some(project_authority)) => Some(
            super::ui_projects::lock_launch_project_registration(
                &ctx,
                &state,
                registered_project_id,
                project_authority.path(),
            )
            .await?,
        ),
        (None, _) => None,
        (Some(_), None) => {
            return Err(HandlerError::Internal(
                "registered launch project has no retained directory authority".into(),
            )
            .into());
        }
    };
    // The project the seat states, judged now from the seat key's live
    // registration. It rides the descriptor as display data; later acts
    // judge the project again in their own checks.
    let seat_project = crate::seat_project::resolve_for_binding(&state, &compiled_binding)?;
    // The configured local operator's own seat: a launch naming no hosted
    // principal, signed by the configured operator key on this mint's own
    // context. Set here and nowhere else; each dispatch judges it again.
    let operator_seat = if user_principal_id.is_none()
        && ryeos_app::operator_authority::require_local_configured_operator(&state, &ctx).is_ok()
    {
        crate::browser_session::OperatorSeat::LocalOperatorSeat
    } else {
        crate::browser_session::OperatorSeat::NotOperatorSeat
    };
    let launch_ctx = LaunchContext {
        compiled_binding: std::sync::Arc::new(compiled_binding),
        presentation,
        granted_caps: granted_caps.clone(),
        timing: SessionTiming::from_policy(session_policy),
        user_principal_id,
        operator_seat,
        project_authority,
        registered_project_id,
        seat_project,
    };

    let (session_id, token, attachment) = get_ui_state(&state)
        .expect("UiState not set")
        .browser_sessions
        .mint_token(
            launch_ctx,
            usize::try_from(session_policy.max_live_binding_attachments_per_session)?,
            state.node_policy.generation_digest(),
        )?;

    let bind = &state.config.bind;
    let launch_path = launch_path_for_token(&state, &token)?;
    let launch_url = session_policy.launch_url(bind, &launch_path);

    let response = Response {
        ui_binding_contract_revision: crate::UI_BINDING_CONTRACT_REVISION,
        token,
        launch_url,
        session_id,
        granted_caps,
        attachment: attachment.public_descriptor(binding_request_bounds(&state)?),
    };

    serde_json::to_value(response).map_err(Into::into)
}

/// The grant a new browser session holds: the minter's scopes intersected
/// with the node's signed session ceiling, then with the minter's own
/// requested narrowing when it supplied one. A result with no capability is
/// refused, since such a session could do nothing.
/// The Surfaces a mint opens: the root binding's own Surface when it is one,
/// and each Surface a shared presentation opens at start.
fn minted_surfaces(
    compiled: &crate::compiled_binding::SessionCompiledUiBinding,
    presentation: &ryeos_client_base::presentation::UiCompositionPresentation,
) -> Vec<String> {
    let mut surfaces = Vec::new();
    let root = &compiled.binding.surface.canonical_ref;
    if root.starts_with("surface:") {
        surfaces.push(root.clone());
    }
    if let ryeos_client_base::presentation::UiCompositionDefinition::SharedPresentation { config } =
        &presentation.definition
    {
        surfaces.extend(
            config
                .shared_presentation
                .initial_surfaces
                .iter()
                .map(|seed| seed.surface.clone()),
        );
    }
    surfaces
}

pub(crate) fn effective_session_caps(
    minter_scopes: &[String],
    policy: &ryeos_node_runtime::node_policy::sections::ui_browser_sessions::UiBrowserSessionPolicy,
    requested: Option<&[String]>,
) -> Result<Vec<String>> {
    use crate::session_authority::intersect_capabilities;

    let mut granted = intersect_capabilities(minter_scopes, &policy.session_scopes);
    if let Some(requested) = requested {
        for scope in requested {
            ryeos_runtime::authorizer::validate_scope_pattern(scope).map_err(|reason| {
                HandlerError::BadRequest(format!("invalid scopes entry: {reason}"))
            })?;
        }
        granted = intersect_capabilities(&granted, requested);
    }
    if granted.is_empty() {
        return Err(HandlerError::Forbidden(
            "no capability remains after intersecting the caller's scopes with the node's \
             browser-session ceiling (ui_browser_sessions.session_scopes) and the requested \
             scopes; widen the request within the ceiling, or have the node operator add the \
             capability to session_scopes"
                .into(),
        )
        .into());
    }
    Ok(granted)
}

pub(crate) fn compile_session_binding(
    req: &Request,
    ctx: &HandlerContext,
    state: &AppState,
    project_authority: Option<&lillux::PinnedDirectory>,
) -> Result<(
    SessionCompiledUiBinding,
    ryeos_client_base::presentation::UiCompositionPresentation,
)> {
    use ryeos_engine::canonical_ref::CanonicalRef;
    use ryeos_engine::contracts::SubjectResolutionAuthority;
    use ryeos_engine::engine::EffectiveItemRequest;

    let project_path = match project_authority {
        Some(authority) => authority.descriptor_path()?,
        None => state.config.app_root.clone(),
    };
    let canonical_project_root =
        project_authority.map(|authority| authority.path().to_string_lossy().into_owned());
    let prepared = prepare_item_ref(
        ctx,
        state,
        &project_path,
        project_authority
            .map(lillux::PinnedDirectory::try_clone)
            .transpose()?,
    )?;
    let root_ref = CanonicalRef::parse(&req.root_ref)
        .map_err(|error| HandlerError::BadRequest(format!("invalid root ref: {error}")))?;
    let project_subject = project_authority.map(|_| project_path.as_path());

    prepared
        .exec_ctx
        .engine
        .with_checked_bundle_generation(|generation| -> Result<_> {
            let request = EffectiveItemRequest {
                logical_project: prepared.exec_ctx.plan_ctx.signer_project().clone(),
                expected_kind: Some(root_ref.kind.clone()),
                item_ref: root_ref,
                project_root: project_authority.map(|_| project_path.clone()),
                subject_resolution_authority: SubjectResolutionAuthority::for_live_project_root(
                    project_subject,
                ),
            };
            let composition = resolve_composition(
                generation,
                Some(state),
                request,
                project_subject,
                project_authority,
            )?;
            let project_authoring = load_project_authoring_config(generation)?;
            let seat_reads = state.node_policy.require::<ReadDisclosurePolicy>()?;
            let forms = crate::compiled_binding::kind_forms(&prepared.exec_ctx.engine.kinds)?;
            let binding = SessionCompiledUiBinding::compile(
                BindingCompileContext {
                    contract_revision: crate::UI_BINDING_CONTRACT_REVISION,
                    principal_id: &ctx.fingerprint,
                    signer_project: prepared.exec_ctx.plan_ctx.signer_project(),
                    caller_scopes: &ctx.scopes,
                    project_root: canonical_project_root.as_deref(),
                    node_policy_generation_digest: state.node_policy.generation_digest(),
                    identities: composition.identities.clone(),
                    project_source_ceiling: &project_authoring.sources,
                    seat_reads,
                    forms: &forms,
                },
                &composition.compile_body,
                |target_ref| compile_target(generation, &prepared, target_ref),
            )
            .map_err(crate::compiled_binding::view_shape_refusal_to_handler)?;
            let sanitized = binding.sanitize_effective_surface(&composition.compile_body)?;
            let presentation = composition.into_presentation(sanitized)?;
            Ok((binding, presentation))
        })
}

/// One resolved composition root: the identity closure retained by the
/// binding, the value the binding compiler reads, and the typed declaration
/// the browser presentation is built from.
struct ResolvedComposition {
    identities: ryeos_api::surface_views::EmbeddedSurfaceIdentity,
    compile_body: Value,
    declaration: CompositionDeclaration,
}

enum CompositionDeclaration {
    Surface,
    SharedPresentation(ryeos_client_base::presentation::SharedPresentationConfig),
}

impl ResolvedComposition {
    /// Build the browser presentation from the sanitized compile body. A
    /// Surface decodes as an effective Surface; a shared-presentation Config
    /// keeps its own declaration and takes only the sanitized View closure.
    fn into_presentation(
        self,
        sanitized: Value,
    ) -> Result<ryeos_client_base::presentation::UiCompositionPresentation> {
        use ryeos_client_base::presentation::{UiCompositionDefinition, UiCompositionPresentation};
        match self.declaration {
            CompositionDeclaration::Surface => Ok(
                UiCompositionPresentation::from_effective_surface(sanitized)?,
            ),
            CompositionDeclaration::SharedPresentation(config) => {
                let views = match sanitized.get("views") {
                    Some(views) => serde_json::from_value(views.clone())
                        .context("decode sanitized shared presentation Views")?,
                    None => Default::default(),
                };
                Ok(UiCompositionPresentation {
                    definition: UiCompositionDefinition::SharedPresentation { config },
                    views,
                })
            }
        }
    }
}

/// Admission of one resolved `view_set` item body: the single composition
/// validator the saved personal templates also use.
fn admit_view_set(body: &Value) -> std::result::Result<(), String> {
    ryeos_client_base::surface::view_sets::parse_view_set_item(body).map(|_| ())
}

/// One checked-generation composition boundary selected by the root's kind.
/// A Surface embeds its View closure into its own body. A shared-presentation
/// Config has its own validated declaration and an exact View closure and is
/// never composed as a Surface. Any other kind is refused.
///
/// `admission` carries the node policy that bounds and validates a Config at
/// admission; revalidation of an already-admitted binding passes `None` and
/// relies on the effective definition digest to detect any change.
fn resolve_composition(
    generation: &ryeos_engine::engine::CheckedEngineGeneration<'_>,
    admission: Option<&AppState>,
    request: ryeos_engine::engine::EffectiveItemRequest,
    project_root: Option<&std::path::Path>,
    project_content: Option<&lillux::PinnedDirectory>,
) -> Result<ResolvedComposition> {
    use ryeos_client_base::presentation::{
        PresentationReferenceKind, SharedPresentationConfig, SharedPresentationLimits,
    };

    if project_root.is_some() != project_content.is_some() {
        return Err(HandlerError::Internal(
            "project binding lost its retained content authority".into(),
        )
        .into());
    }
    match request.item_ref.kind.as_str() {
        "surface" => {
            let mut surface = match project_content {
                Some(content) => {
                    generation.effective_item_under_project_authority(request, content)?
                }
                None => generation.effective_item(request)?,
            };
            let embedded = match (project_root, project_content) {
                (Some(root), Some(content)) => ryeos_api::surface_views::embed_effective_surface_views_in_generation_under_project_authority(
                    generation,
                    root,
                    content,
                    &mut surface,
                    &admit_view_set,
                ),
                _ => ryeos_api::surface_views::embed_effective_surface_views_in_generation(
                    generation,
                    None,
                    &mut surface,
                    &admit_view_set,
                ),
            };
            for (view_ref, reason) in &embedded.failures {
                tracing::warn!(%view_ref, %reason, "view binding degraded during composition resolution");
            }
            Ok(ResolvedComposition {
                identities: embedded.identity,
                compile_body: surface.composed_value,
                declaration: CompositionDeclaration::Surface,
            })
        }
        "config" => {
            // The shell's presentation config decides the mount, the dialogs
            // and the initial Surfaces, and nothing marks its author. The
            // config kind lets a project overlay a bundle item, so this root
            // is resolved with no project in the resolution roots: only an
            // installed bundle can supply it, at mint and at revalidation
            // alike. The Views it names still resolve under the project.
            let request = ryeos_engine::engine::EffectiveItemRequest {
                project_root: None,
                subject_resolution_authority:
                    ryeos_engine::contracts::SubjectResolutionAuthority::for_live_project_root(
                        None,
                    ),
                ..request
            };
            let root = match admission {
                Some(state) => {
                    let policy = state.node_policy.require::<
                        ryeos_node_runtime::node_policy::sections::ui_browser_sessions::UiBrowserSessionPolicy,
                    >()?;
                    let maximum = usize::try_from(policy.shared_presentation.max_declaration_bytes)?;
                    generation.effective_item_with_content_bounds(request, None, maximum, maximum)?
                }
                None => generation.effective_item(request)?,
            };
            if root.trust_class != ryeos_engine::resolution::TrustClass::TrustedBundle {
                return Err(HandlerError::Forbidden(format!(
                    "shell presentation config `{}` is not a verified bundle item",
                    root.canonical_ref
                ))
                .into());
            }
            let config: SharedPresentationConfig =
                serde_json::from_value(root.composed_value.clone())
                    .context("decode shared presentation Config")?;
            if let Some(state) = admission {
                let policy = state.node_policy.require::<
                    ryeos_node_runtime::node_policy::sections::ui_browser_sessions::UiBrowserSessionPolicy,
                >()?;
                let bounds = &policy.shared_presentation;
                config
                    .shared_presentation
                    .validate(
                        SharedPresentationLimits {
                            max_declaration_bytes: usize::try_from(bounds.max_declaration_bytes)?,
                            max_dialogs: usize::try_from(bounds.max_dialogs)?,
                            max_initial_surfaces: usize::try_from(bounds.max_initial_surfaces)?,
                            max_label_bytes: usize::try_from(bounds.max_label_bytes)?,
                            max_mount_id_bytes: usize::try_from(bounds.max_mount_id_bytes)?,
                        },
                        |kind, item_ref| {
                            let reference =
                                ryeos_engine::canonical_ref::CanonicalRef::parse(item_ref)
                                    .map_err(|error| error.to_string())?;
                            let expected = match kind {
                                PresentationReferenceKind::View => "view",
                                PresentationReferenceKind::Surface => "surface",
                            };
                            if reference.kind != expected {
                                return Err(format!(
                                    "presentation reference must have kind {expected}"
                                ));
                            }
                            Ok(())
                        },
                    )
                    .map_err(HandlerError::BadRequest)?;
            }
            let view_refs = config
                .shared_presentation
                .referenced_views()
                .into_iter()
                .map(str::to_owned)
                .collect();
            let embedded = ryeos_api::surface_views::resolve_effective_ui_view_closure_in_generation(
                generation,
                project_root,
                project_content.map(|content| {
                    content as &dyn ryeos_engine::project_content::AuthoritativeProjectContent
                }),
                &root,
                view_refs,
            )
            .map_err(anyhow::Error::msg)?;
            for (view_ref, reason) in &embedded.failures {
                tracing::warn!(%view_ref, %reason, "view binding degraded during composition resolution");
            }
            let compile_body = serde_json::json!({
                "capabilities": serde_json::to_value(&config.shared_presentation.capabilities)?,
                "views": embedded.values,
            });
            Ok(ResolvedComposition {
                identities: embedded.identity,
                compile_body,
                declaration: CompositionDeclaration::SharedPresentation(config),
            })
        }
        other => Err(HandlerError::BadRequest(format!(
            "effective item kind mismatch: UI composition root must be surface or config, got {other}"
        ))
        .into()),
    }
}

pub fn revalidate_binding_authority(
    generation: &ryeos_engine::engine::CheckedEngineGeneration<'_>,
    compiled: &SessionCompiledUiBinding,
    resolution_root: Option<&std::path::Path>,
    project_content: Option<&lillux::PinnedDirectory>,
) -> Result<()> {
    use ryeos_engine::canonical_ref::CanonicalRef;
    use ryeos_engine::contracts::SubjectResolutionAuthority;
    use ryeos_engine::engine::EffectiveItemRequest;

    let project_root = resolution_root;
    let item_ref = CanonicalRef::parse(&compiled.binding.surface.canonical_ref)?;
    let request = EffectiveItemRequest {
        // The identity the binding was minted under; signer standing is
        // re-checked against the current trust store by the resolution.
        logical_project: compiled.binding.signer_project.clone(),
        expected_kind: Some(item_ref.kind.clone()),
        item_ref,
        project_root: project_root.map(std::path::Path::to_path_buf),
        subject_resolution_authority: SubjectResolutionAuthority::for_live_project_root(
            project_root,
        ),
    };
    let current =
        resolve_composition(generation, None, request, project_root, project_content)?.identities;
    // A binding with a project-authored member was compiled under the node's
    // project-authoring list. A list that has since changed, or gone, makes
    // that binding stale exactly as a changed surface or view does.
    let ceiling_changed = !compiled.binding.project_source_ceiling_digest.is_empty()
        && crate::compiled_binding::project_source_ceiling_digest(
            &load_project_authoring_config(generation)?.sources,
        )? != compiled.binding.project_source_ceiling_digest;
    if ceiling_changed {
        return Err(HandlerError::Structured {
            code: "ui_binding_stale".to_string(),
            status: 409,
            body: serde_json::json!({
                "code": "ui_binding_stale",
                "error": "the node's project-authoring source list changed after session mint",
                "retryable": false,
                "remediation": "mint a new UI session"
            }),
        }
        .into());
    }
    if current.surface != compiled.binding.surface
        || current.views != compiled.binding.views
        || current.view_sets != compiled.binding.view_sets
    {
        return Err(HandlerError::Structured {
            code: "ui_binding_stale".to_string(),
            status: 409,
            body: serde_json::json!({
                "code": "ui_binding_stale",
                "error": "the effective surface, view or view-set authority changed after session mint",
                "retryable": false,
                "remediation": "mint a new UI session"
            }),
        }
        .into());
    }
    Ok(())
}

/// Whether items of `kind` are executed in-process by the daemon's service
/// registry, as its signed kind schema declares.
pub(crate) fn kind_terminates_in_service_registry(
    kinds: &ryeos_engine::kind_registry::KindRegistry,
    kind: &str,
) -> bool {
    kinds
        .get(kind)
        .and_then(|schema| schema.execution())
        .and_then(|execution| execution.terminator.as_ref())
        .is_some_and(|terminator| {
            matches!(
                terminator,
                ryeos_engine::kind_registry::TerminatorDecl::InProcess {
                    registry: ryeos_engine::kind_registry::InProcessRegistryKind::Services,
                    ..
                }
            )
        })
}

/// Signed bundle-space config naming the read services an item authored in
/// project space may bind as sources.
pub const PROJECT_AUTHORING_CONFIG_REF: &str = "config:ryeos/ui/project-authoring";
const PROJECT_AUTHORING_CONFIG_PATH: &str = "ryeos/ui/project-authoring.yaml";

/// The node's source ceiling for project-authored UI.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectAuthoringConfig {
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    /// Capability patterns, one per allowed read service. Each names one
    /// service exactly: a wildcard is refused, so the list is the whole
    /// answer to what project-authored UI may read.
    pub sources: Vec<String>,
}

impl ProjectAuthoringConfig {
    pub fn from_value(value: Value) -> std::result::Result<Self, String> {
        let config: Self = serde_json::from_value(value)
            .map_err(|error| format!("{PROJECT_AUTHORING_CONFIG_REF} is invalid: {error}"))?;
        for source in &config.sources {
            if source.is_empty() || source.contains('*') {
                return Err(format!(
                    "{PROJECT_AUTHORING_CONFIG_REF} lists `{source}`; each entry must name one service exactly"
                ));
            }
        }
        Ok(config)
    }
}

/// Resolve and verify the project-authoring ceiling inside one checked
/// generation. Only installed bundles can supply the config and it must
/// verify as trusted; a project file of the same path is never read. A node
/// with no such config installed lists nothing, so project-authored UI there
/// binds no source at all: absence never widens.
pub fn load_project_authoring_config(
    generation: &ryeos_engine::engine::CheckedEngineGeneration<'_>,
) -> Result<ProjectAuthoringConfig> {
    let value = generation
        .load_trusted_bundle_config(PROJECT_AUTHORING_CONFIG_PATH)
        .map_err(|error| {
            HandlerError::Internal(format!("load {PROJECT_AUTHORING_CONFIG_REF}: {error}"))
        })?;
    match value {
        Some(value) => {
            Ok(ProjectAuthoringConfig::from_value(value).map_err(HandlerError::Internal)?)
        }
        None => Ok(ProjectAuthoringConfig {
            category: None,
            version: None,
            description: None,
            sources: Vec::new(),
        }),
    }
}

pub(crate) fn compile_target(
    generation: &ryeos_engine::engine::CheckedEngineGeneration<'_>,
    prepared: &crate::handlers::ui_invocations_dispatch::PreparedInvocation,
    target_ref: &str,
) -> Result<CompiledUiTarget> {
    use ryeos_app::service_registry::{
        StandaloneStateAccess, UiDispatchMode, extract_required_caps,
        extract_standalone_state_access, extract_ui_dispatch, extract_ui_read_only,
        extract_ui_result_effect,
    };
    use ryeos_engine::canonical_ref::CanonicalRef;
    use ryeos_engine::engine::EffectiveItemRequest;

    let item_ref = CanonicalRef::parse(target_ref)
        .with_context(|| format!("invalid binding target ref `{target_ref}`"))?;
    // Only a kind whose signed schema terminates in the daemon's service
    // registry is a UI target. The kind is judged before anything is
    // resolved, so a project tool, directive or graph named by a view is
    // never read, at session mint or again at dispatch.
    if !kind_terminates_in_service_registry(&prepared.exec_ctx.engine.kinds, &item_ref.kind) {
        return Err(crate::compiled_binding::UiTargetRefusal::NotAService {
            target_ref: target_ref.to_string(),
            kind: item_ref.kind.clone(),
        }
        .into());
    }
    let request = EffectiveItemRequest {
        logical_project: prepared.exec_ctx.plan_ctx.logical_project.clone(),
        item_ref: item_ref.clone(),
        expected_kind: Some(item_ref.kind.clone()),
        project_root: Some(prepared.project.effective_path.clone()),
        subject_resolution_authority: prepared
            .exec_ctx
            .plan_ctx
            .subject_resolution_authority
            .clone(),
    };
    let effective = match prepared.project_content.as_ref() {
        Some(content) => generation.effective_item_under_project_authority(request, content)?,
        None => generation.effective_item(request)?,
    };
    if !effective.trusted {
        anyhow::bail!("binding target `{target_ref}` is not trusted");
    }
    let verified = match prepared.project_content.as_ref() {
        Some(content) => generation.resolve_verified_under_project_authority(
            &prepared.exec_ctx.plan_ctx,
            &item_ref,
            &prepared.project.effective_path,
            content,
        )?,
        None => generation.verify(
            &prepared.exec_ctx.plan_ctx,
            generation.resolve(&prepared.exec_ctx.plan_ctx, &item_ref)?,
        )?,
    };
    let metadata = &verified.resolved.metadata.extra;
    let dispatch_class = match extract_ui_dispatch(metadata)? {
        UiDispatchMode::Verified => CompiledUiDispatchClass::Verified,
        UiDispatchMode::SessionLocal => CompiledUiDispatchClass::SessionLocal,
    };
    let result_effect = extract_ui_result_effect(metadata)?.map(|effect| match effect {
        ryeos_app::service_registry::UiResultEffect::SurfaceOpening => {
            crate::compiled_binding::CompiledUiResultEffect::SurfaceOpening
        }
        ryeos_app::service_registry::UiResultEffect::ResumeParticularViewSet => {
            crate::compiled_binding::CompiledUiResultEffect::ResumeParticularViewSet
        }
        ryeos_app::service_registry::UiResultEffect::ResumeParticularSurface => {
            crate::compiled_binding::CompiledUiResultEffect::ResumeParticularSurface
        }
    });
    let declared_source_safe = extract_ui_read_only(metadata)?;
    require_result_effect_lane(
        target_ref,
        result_effect.is_some(),
        effective.trust_class,
        dispatch_class,
        declared_source_safe,
    )?;
    let source_safe = match dispatch_class {
        CompiledUiDispatchClass::Verified => {
            declared_source_safe
                && extract_standalone_state_access(metadata)?
                    == StandaloneStateAccess::ReadOnlyExisting
        }
        CompiledUiDispatchClass::SessionLocal => declared_source_safe,
    };
    let parameter_schema = metadata
        .get("schema")
        .and_then(Value::as_object)
        .map(|schema| {
            schema
                .iter()
                .map(|(name, value)| {
                    Ok((
                        name.clone(),
                        value
                            .as_str()
                            .with_context(|| format!("target schema `{name}` is not a string"))?
                            .to_string(),
                    ))
                })
                .collect::<Result<std::collections::BTreeMap<_, _>>>()
        })
        .transpose()?
        .unwrap_or_default();
    Ok(CompiledUiTarget {
        identity: ryeos_api::surface_views::EffectiveUiItemIdentity {
            chain: Vec::new(),
            canonical_ref: effective.canonical_ref,
            effective_definition_digest: effective.effective_definition_digest,
            effective_trust_class: effective.trust_class,
        },
        required_caps: extract_required_caps(metadata),
        source_safe,
        dispatch_class,
        result_effect,
        parameter_schema,
    })
}

/// A declared session transition runs on the unrecorded daemon-service lane,
/// so it is admitted only on a trusted-bundle, session-local service that is
/// not also a read-only source. Anything else that declares one is refused
/// when the target compiles, whatever else resolved for the ref.
fn require_result_effect_lane(
    target_ref: &str,
    declares_effect: bool,
    trust_class: ryeos_engine::resolution::TrustClass,
    dispatch_class: CompiledUiDispatchClass,
    declared_read_only: bool,
) -> Result<()> {
    if !declares_effect {
        return Ok(());
    }
    if trust_class != ryeos_engine::resolution::TrustClass::TrustedBundle {
        anyhow::bail!(
            "binding target `{target_ref}` declares a session transition but is not a trusted bundle service"
        );
    }
    if dispatch_class != CompiledUiDispatchClass::SessionLocal {
        anyhow::bail!(
            "binding target `{target_ref}` declares a session transition but is not session-local"
        );
    }
    if declared_read_only {
        anyhow::bail!(
            "binding target `{target_ref}` declares a session transition and is read-only"
        );
    }
    Ok(())
}

fn require_current_binding_contract(advertised: &str) -> std::result::Result<(), HandlerError> {
    if advertised != crate::UI_BINDING_CONTRACT_REVISION {
        return Err(HandlerError::BadRequest(format!(
            "UI binding contract mismatch: launcher advertised '{}', daemon requires '{}'",
            advertised,
            crate::UI_BINDING_CONTRACT_REVISION
        )));
    }
    Ok(())
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:ui/launch/mint",
    endpoint: "ui.launch.mint",
    availability: ServiceAvailability::DaemonOnly,
    handler: |params, ctx, _proof, state| {
        Box::pin(async move {
            let req: Request = ryeos_app::handler_error::parse_request(params)?;
            handle(req, ctx, state).await
        })
    },
};

fn launch_path_for_token(state: &AppState, token: &str) -> Result<String> {
    launch_path_from_routes(&state.node_config.routes, token)
}

fn launch_path_from_routes(
    routes: &[ryeos_engine::route_raw::RawRouteSpec],
    token: &str,
) -> Result<String> {
    let route = routes
        .iter()
        .find(|route| {
            route.response.source.as_deref() == Some(super::ui_launch::DESCRIPTOR.service_ref)
        })
        .context("no route configured for service:ui/launch")?;

    let token_template = route
        .response
        .source_config
        .get("token")
        .and_then(|value| value.as_str())
        .context("ui.launch route source_config.token must reference a path capture")?;

    let capture = path_capture_name(token_template)
        .context("ui.launch route source_config.token must be ${path.<name>}")?;
    let placeholder = format!("{{{capture}}}");
    if !route.path.contains(&placeholder) {
        anyhow::bail!(
            "ui.launch route path '{}' does not declare token capture '{}'; source_config.token = '{}'",
            route.path,
            capture,
            token_template
        );
    }

    Ok(route.path.replace(&placeholder, token))
}

fn path_capture_name(template: &str) -> Option<&str> {
    let rest = template.trim().strip_prefix("${path.")?;
    rest.strip_suffix('}')
}

#[cfg(test)]
mod tests {
    use ryeos_engine::route_raw::{
        RawLimits, RawRequest, RawRequestBody, RawResponseSpec, RawRouteSpec,
    };

    use super::*;

    fn make_launch_route(path: &str, token_template: &str) -> RawRouteSpec {
        RawRouteSpec {
            id: "ui/launch".into(),
            path: path.into(),
            methods: ["GET".into()].into_iter().collect(),
            auth: "none".into(),
            auth_config: None,
            limits: RawLimits::default(),
            response: RawResponseSpec {
                mode: "json".into(),
                source: Some(super::super::ui_launch::DESCRIPTOR.service_ref.into()),
                source_config: serde_json::json!({ "token": token_template }),
                status: None,
                content_type: None,
                body_b64: None,
                frame_policy: false,
            },
            execute: None,
            request: RawRequest {
                body: RawRequestBody::None,
            },
            source_file: std::path::PathBuf::from("/test/ui_launch.yaml"),
            authority: None,
            public: false,
            required_caps: Vec::new(),
        }
    }

    #[test]
    fn launch_path_is_rendered_from_route_snapshot() {
        let routes = vec![make_launch_route(
            "/custom/launch/{secret}",
            "${path.secret}",
        )];

        let path = launch_path_from_routes(&routes, "abc-123").unwrap();
        assert_eq!(path, "/custom/launch/abc-123");
    }

    #[test]
    fn launch_path_rejects_route_without_declared_capture() {
        let routes = vec![make_launch_route(
            "/custom/launch/{other}",
            "${path.secret}",
        )];

        let err =
            launch_path_from_routes(&routes, "abc-123").expect_err("route mismatch must fail");
        assert!(err.to_string().contains("does not declare token capture"));
    }

    #[test]
    fn launch_mint_has_no_caller_authored_posture() {
        let req: Request = serde_json::from_value(serde_json::json!({
            "ui_binding_contract_revision": crate::UI_BINDING_CONTRACT_REVISION,
            "root_ref": "surface:ryeos/ui/base"
        }))
        .unwrap();

        assert_eq!(req.root_ref, "surface:ryeos/ui/base");
        for forbidden in [
            serde_json::json!({
                "ui_binding_contract_revision": crate::UI_BINDING_CONTRACT_REVISION,
                "root_ref": "surface:ryeos/ui/base",
                "read_only": true
            }),
            serde_json::json!({
                "ui_binding_contract_revision": crate::UI_BINDING_CONTRACT_REVISION,
                "root_ref": "surface:ryeos/ui/base",
                "mode": "operate"
            }),
        ] {
            assert!(serde_json::from_value::<Request>(forbidden).is_err());
        }
    }

    fn ceiling_policy(
        session_scopes: &[&str],
    ) -> ryeos_node_runtime::node_policy::sections::ui_browser_sessions::UiBrowserSessionPolicy
    {
        use ryeos_node_runtime::node_policy::sections::ui_browser_sessions::{
            SeatPolicy, SharedPresentationPolicyLimits, UiBrowserSessionPolicy,
        };
        UiBrowserSessionPolicy {
            schema: 8,
            session_ttl_secs: 28800,
            session_idle_secs: 3600,
            launch_token_ttl_secs: 60,
            session_scopes: session_scopes.iter().map(|s| (*s).to_owned()).collect(),
            max_session_bootstrap_bytes: 4194304,
            max_live_binding_attachments_per_session: 16,
            max_presentations_per_session: 16,
            max_surface_instances_per_presentation: 16,
            max_art_grants: 256,
            shared_presentation: SharedPresentationPolicyLimits {
                max_declaration_bytes: 65536,
                max_dialogs: 16,
                max_initial_surfaces: 16,
                max_label_bytes: 128,
                max_mount_id_bytes: 64,
            },
            seat: SeatPolicy {
                kind: "seat_session".into(),
                max_replay_frame_events: 64,
                max_replay_frame_bytes: 4194304,
            },
            public_origin: None,
            frame_ancestors: Vec::new(),
            page_origins: Vec::new(),
            preflight_max_age_secs: 600,
        }
    }

    fn scopes(values: &[&str]) -> Vec<String> {
        values.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn minted_session_caps_are_narrowed() {
        let policy = ceiling_policy(&["ryeos.execute.service.ui/*"]);
        // The local operator holds `*`; the session gets the ceiling.
        assert_eq!(
            effective_session_caps(&scopes(&["*"]), &policy, None).unwrap(),
            scopes(&["ryeos.execute.service.ui/*"])
        );
        // Authority outside the ceiling never reaches the session.
        assert_eq!(
            effective_session_caps(
                &scopes(&[
                    "ryeos.execute.service.ui/seat/open",
                    "ryeos.execute.service.identity/authorize-key",
                ]),
                &policy,
                None,
            )
            .unwrap(),
            scopes(&["ryeos.execute.service.ui/seat/open"])
        );
    }

    /// The shipped standard profile's ceiling lists the three thread acts
    /// beside the services that carry them. A seat holds an act only when the
    /// minting key's names hold it: the operator's `*` gives all three, a key
    /// that holds the services alone gives none, and its seat is refused each
    /// act at the gate.
    #[test]
    fn a_seat_holds_a_thread_act_only_when_its_minting_key_does() {
        let text = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../../bundles/.ryeos/node/init/profiles/standard.yaml"),
        )
        .unwrap();
        let profile: serde_yaml::Value = serde_yaml::from_str(&text).unwrap();
        let ceiling: Vec<String> = profile["policies"]["ui_browser_sessions"]["session_scopes"]
            .as_sequence()
            .unwrap()
            .iter()
            .map(|name| name.as_str().unwrap().to_owned())
            .collect();
        let policy = ceiling_policy(&ceiling.iter().map(String::as_str).collect::<Vec<_>>());
        let acts = |caps: Vec<String>| -> Vec<String> {
            caps.into_iter()
                .filter(|cap| cap.starts_with("ryeos.act."))
                .collect()
        };
        let mut all = acts(effective_session_caps(&scopes(&["*"]), &policy, None).unwrap());
        all.sort();
        assert_eq!(
            all,
            scopes(&[
                "ryeos.act.thread.decline",
                "ryeos.act.thread.followup",
                "ryeos.act.thread.interrupt",
            ])
        );
        assert!(
            acts(effective_session_caps(&scopes(&["ryeos.execute.*"]), &policy, None).unwrap())
                .is_empty()
        );
    }

    #[test]
    fn mint_request_can_only_narrow_below_the_ceiling() {
        let policy = ceiling_policy(&["ryeos.execute.service.ui/*"]);
        let narrowed = effective_session_caps(
            &scopes(&["*"]),
            &policy,
            Some(&scopes(&["ryeos.execute.service.ui/seat/*"])),
        )
        .unwrap();
        assert_eq!(narrowed, scopes(&["ryeos.execute.service.ui/seat/*"]));
        // Asking for more than the ceiling yields only what the ceiling allows.
        let widened =
            effective_session_caps(&scopes(&["*"]), &policy, Some(&scopes(&["*"]))).unwrap();
        assert_eq!(widened, scopes(&["ryeos.execute.service.ui/*"]));
    }

    #[test]
    fn mint_refuses_an_empty_effective_grant_and_bad_requested_scopes() {
        let policy = ceiling_policy(&["ryeos.execute.service.ui/*"]);
        let error = effective_session_caps(
            &scopes(&["ryeos.execute.service.identity/authorize-key"]),
            &policy,
            None,
        )
        .unwrap_err();
        assert!(format!("{error:#}").contains("session_scopes"), "{error:#}");
        let error = effective_session_caps(&scopes(&["*"]), &policy, Some(&scopes(&["ui.read"])))
            .unwrap_err();
        assert!(format!("{error:#}").contains("invalid scopes"), "{error:#}");
    }

    #[test]
    fn mint_request_scopes_field_is_optional_and_typed() {
        let req: Request = serde_json::from_value(serde_json::json!({
            "ui_binding_contract_revision": crate::UI_BINDING_CONTRACT_REVISION,
            "root_ref": "surface:ryeos/ui/base",
            "scopes": ["ryeos.execute.service.ui/*"]
        }))
        .unwrap();
        assert_eq!(req.scopes, Some(scopes(&["ryeos.execute.service.ui/*"])));
        assert!(
            serde_json::from_value::<Request>(serde_json::json!({
                "ui_binding_contract_revision": crate::UI_BINDING_CONTRACT_REVISION,
                "root_ref": "surface:ryeos/ui/base",
                "scopes": "ryeos.execute.service.ui/*"
            }))
            .is_err()
        );
    }

    #[test]
    fn every_launcher_body_decodes_as_the_mint_request() {
        use ryeos_client_base::presentation::launch_mint_body;

        for (root_ref, project_path, user_principal_id) in [
            ("config:ryeos/ui/terminal-presentation", None, None),
            ("config:ryeos/ui/presentation", Some("/work/project"), None),
            (
                "surface:ryeos/ui/assistant-observe",
                None,
                Some("fp:operator"),
            ),
        ] {
            let body = launch_mint_body(root_ref, project_path, user_principal_id);
            let req: Request = serde_json::from_value(body)
                .unwrap_or_else(|error| panic!("client mint body for {root_ref} refused: {error}"));
            assert_eq!(
                req.ui_binding_contract_revision,
                crate::UI_BINDING_CONTRACT_REVISION
            );
            assert_eq!(req.root_ref, root_ref);
            assert_eq!(req.project_path.as_deref(), project_path);
            assert_eq!(req.user_principal_id.as_deref(), user_principal_id);
            require_current_binding_contract(&req.ui_binding_contract_revision)
                .expect("launchers speak the daemon's binding contract");
        }
    }

    #[test]
    fn launch_mint_requires_the_exact_binding_contract_revision() {
        let missing = serde_json::from_value::<Request>(serde_json::json!({
            "root_ref": "surface:ryeos/ui/base"
        }));
        assert!(missing.is_err(), "old launchers must fail request decoding");

        let current: Request = serde_json::from_value(serde_json::json!({
            "ui_binding_contract_revision": crate::UI_BINDING_CONTRACT_REVISION,
            "root_ref": "surface:ryeos/ui/base"
        }))
        .unwrap();
        assert_eq!(
            current.ui_binding_contract_revision,
            crate::UI_BINDING_CONTRACT_REVISION
        );
        assert!(require_current_binding_contract("ryeos.ui.binding.v2").is_err());
        assert!(require_current_binding_contract(crate::UI_BINDING_CONTRACT_REVISION).is_ok());
    }

    #[test]
    fn a_session_transition_is_admitted_only_on_a_trusted_session_local_writer() {
        use ryeos_engine::resolution::TrustClass;
        let lane = |declares, trust, class, read_only| {
            require_result_effect_lane("service:x", declares, trust, class, read_only)
        };
        assert!(
            lane(
                true,
                TrustClass::TrustedBundle,
                CompiledUiDispatchClass::SessionLocal,
                false
            )
            .is_ok()
        );
        // No declaration: nothing about the lane applies.
        for trust in [TrustClass::TrustedProject, TrustClass::Unsigned] {
            assert!(
                lane(false, trust, CompiledUiDispatchClass::Verified, true).is_ok(),
                "a service without a declaration keeps its own lane"
            );
        }
        for trust in [
            TrustClass::TrustedProject,
            TrustClass::TrustedNode,
            TrustClass::UntrustedProject,
            TrustClass::Unsigned,
        ] {
            assert!(
                lane(true, trust, CompiledUiDispatchClass::SessionLocal, false).is_err(),
                "{trust:?} must not reach the lane"
            );
        }
        assert!(
            lane(
                true,
                TrustClass::TrustedBundle,
                CompiledUiDispatchClass::Verified,
                false
            )
            .is_err()
        );
        assert!(
            lane(
                true,
                TrustClass::TrustedBundle,
                CompiledUiDispatchClass::SessionLocal,
                true
            )
            .is_err()
        );
    }
}
