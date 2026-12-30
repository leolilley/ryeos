//! Seat caller authentication for ryeos-ui services.
//!
//! Signed UI sources are invoked either by a signed client or through an exact
//! entry in a daemon-compiled browser-session binding. A browser cookie is
//! transport identity only: it cannot call source services directly and
//! thereby bypass the compiled source coordinate and parameter contract.

use ryeos_app::handler_context::HandlerContext;
use ryeos_app::handler_error::HandlerError;
use ryeos_app::state::AppState;

use crate::browser_session::AdmittedBindingAttachment;
use crate::state::get_ui_state;

/// An exact project traversal coordinate whose descriptor owner remains alive
/// for at least as long as the pathname.  The path is intentionally not
/// exposed without this owner: `/proc/self/fd/N` becomes ambient and unsafe as
/// soon as the directory descriptor is dropped and the number can be reused.
#[derive(Debug, Clone)]
pub struct RetainedProjectAccess {
    authority: std::sync::Arc<lillux::PinnedDirectory>,
    descriptor_path: std::path::PathBuf,
}

impl RetainedProjectAccess {
    pub fn path(&self) -> &std::path::Path {
        &self.descriptor_path
    }

    pub fn try_clone_directory(&self) -> anyhow::Result<lillux::PinnedDirectory> {
        self.authority.try_clone()
    }

    /// The retained project directory itself. Reads through it traverse from
    /// the held descriptor; its `path()` is the identity it was bound to and
    /// is never to be reopened as a pathname.
    pub fn directory(&self) -> &lillux::PinnedDirectory {
        self.authority.as_ref()
    }

    /// The retained directory as project-content authority: every project
    /// read through it traverses from the held descriptor.
    pub fn content_authority(
        &self,
    ) -> &dyn ryeos_engine::project_content::AuthoritativeProjectContent {
        self.authority.as_ref()
    }
}

/// Resolve `item_ref` over `roots`. When the roots' project space is this
/// retained access's descriptor path, project candidates are judged by the
/// retained directory owner: the descriptor pathname is a magic link that
/// no-follow pathname traversal refuses, and it is never existence authority.
/// Without retained access, resolution walks the roots' pathnames.
/// At most `max_bytes` of the item source at `path`, with the source's full
/// length. A source beneath `access` is read through its retained directory
/// owner, never by reopening the descriptor pathname; any other source, such
/// as a bundle item, is read by its own pathname.
pub(crate) fn read_item_source(
    path: &std::path::Path,
    access: Option<&RetainedProjectAccess>,
    max_bytes: usize,
) -> Option<(Vec<u8>, u64)> {
    if let Some(access) = access
        && let Ok(relative) = path.strip_prefix(&access.descriptor_path)
    {
        let file = access
            .authority
            .open_pinned_regular_descendant(relative, false)
            .ok()??;
        let size = file.size().ok()?;
        return Some((file.read_prefix(max_bytes).ok()?, size));
    }
    let file = std::fs::File::open(path).ok()?;
    let size = file.metadata().ok()?.len();
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(&mut std::io::Read::take(file, max_bytes as u64), &mut bytes)
        .ok()?;
    Some((bytes, size))
}

/// The whole UTF-8 item source at `path`, read as [`read_item_source`] reads
/// it. A source over the engine's item-source bound reads as absent.
pub(crate) fn read_whole_item_source(
    path: &std::path::Path,
    access: Option<&RetainedProjectAccess>,
) -> Option<String> {
    let limit = ryeos_engine::item_resolution::MAX_ITEM_SOURCE_BYTES;
    let (bytes, size) = read_item_source(path, access, limit as usize)?;
    if size > limit || bytes.len() as u64 != size {
        return None;
    }
    String::from_utf8(bytes).ok()
}

/// Enumerate `kind`'s refs over `roots`, with project-space candidates listed
/// by the retained directory owner exactly as [`resolve_item_for_access`]
/// judges them. An unreadable corpus enumerates nothing, as for
/// [`ryeos_engine::item_resolution::enumerate_kind_refs`].
pub(crate) fn enumerate_kind_refs_for_access(
    roots: &ryeos_engine::item_resolution::ResolutionRoots,
    schema: &ryeos_engine::kind_registry::KindSchema,
    kind: &str,
    access: Option<&RetainedProjectAccess>,
) -> Vec<ryeos_engine::canonical_ref::CanonicalRef> {
    match access {
        Some(access) => ryeos_engine::item_resolution::enumerate_kind_refs_under_project_authority(
            roots,
            schema,
            kind,
            &access.descriptor_path,
            access.authority.as_ref(),
        )
        .unwrap_or_default(),
        None => ryeos_engine::item_resolution::enumerate_kind_refs(roots, schema, kind),
    }
}

pub(crate) fn resolve_item_for_access(
    roots: &ryeos_engine::item_resolution::ResolutionRoots,
    schema: &ryeos_engine::kind_registry::KindSchema,
    item_ref: &ryeos_engine::canonical_ref::CanonicalRef,
    access: Option<&RetainedProjectAccess>,
) -> Result<ryeos_engine::item_resolution::ResolutionResult, ryeos_engine::error::EngineError> {
    match access {
        Some(access) => ryeos_engine::item_resolution::resolve_item_full_under_project_authority(
            roots,
            schema,
            item_ref,
            &access.descriptor_path,
            access.authority.as_ref(),
        ),
        None => ryeos_engine::item_resolution::resolve_item_full(roots, schema, item_ref),
    }
}

fn validate_attachment_project(
    attachment: &AdmittedBindingAttachment,
) -> Result<Option<&std::sync::Arc<lillux::PinnedDirectory>>, HandlerError> {
    // The attachment's query identity is a copy derived from the compiled
    // binding at admission; the compiled binding's own project root stays
    // the identity the directory authority must answer to.
    let compiled_root = attachment.compiled_binding.binding.project_root.as_deref();
    if attachment.project_query_identity.as_deref() != compiled_root {
        return Err(HandlerError::Forbidden(
            "project authority contradicts the compiled project identity".into(),
        ));
    }
    match (attachment.project_authority.as_ref(), compiled_root) {
        (None, None) => Ok(None),
        (Some(authority), Some(project_root)) => {
            authority
                .ensure_path_binding()
                .map_err(|_| HandlerError::Forbidden("project authority changed".into()))?;
            if authority.path() != std::path::Path::new(project_root) {
                return Err(HandlerError::Forbidden(
                    "project authority contradicts the compiled project identity".into(),
                ));
            }
            Ok(Some(authority))
        }
        _ => Err(HandlerError::Forbidden(
            "project authority contradicts the compiled project identity".into(),
        )),
    }
}

pub(crate) fn attachment_project_access(
    attachment: &AdmittedBindingAttachment,
) -> Result<Option<RetainedProjectAccess>, HandlerError> {
    validate_attachment_project(attachment)?
        .map(|authority| {
            Ok(RetainedProjectAccess {
                authority: authority.clone(),
                descriptor_path: authority
                    .descriptor_path()
                    .map_err(|error| HandlerError::Internal(format!("{error:#}")))?,
            })
        })
        .transpose()
}

pub(crate) fn attachment_project_query_identity(
    attachment: &AdmittedBindingAttachment,
) -> Result<Option<std::path::PathBuf>, HandlerError> {
    Ok(validate_attachment_project(attachment)?.map(|authority| authority.path().to_path_buf()))
}

tokio::task_local! {
    /// Daemon-retained authority for one compiled UI dispatch. This sideband
    /// is scoped by `ui.invocations.dispatch`; it is neither serialized into
    /// a request nor reconstructible from a browser cookie.
    static COMPILED_UI_DISPATCH: CompiledUiDispatchContext;
}

#[derive(Clone)]
struct CompiledUiDispatchContext {
    attachment: std::sync::Arc<AdmittedBindingAttachment>,
    browser_session_id: Option<String>,
    producer: Option<ryeos_client_base::ui::UiPresentationProducer>,
    /// Whether this dispatch runs a source that a project-authored view or
    /// Surface declared. Set by dispatch from the retained compiled binding.
    project_authored_source: bool,
    /// The session's operator-seat field, copied from the session the
    /// dispatch owner resolved; `NotOperatorSeat` outside a session.
    operator_seat: crate::browser_session::OperatorSeat,
}

pub async fn with_compiled_ui_attachment<F>(
    attachment: std::sync::Arc<AdmittedBindingAttachment>,
    future: F,
) -> F::Output
where
    F: std::future::Future,
{
    COMPILED_UI_DISPATCH
        .scope(
            CompiledUiDispatchContext {
                attachment,
                browser_session_id: None,
                producer: None,
                project_authored_source: false,
                operator_seat: crate::browser_session::OperatorSeat::NotOperatorSeat,
            },
            future,
        )
        .await
}

/// Run `future` as the dispatch of a source that a project-authored item
/// declared on `attachment`. Reads made inside it are held to the session's
/// own live project.
pub async fn with_project_authored_compiled_ui_source<F>(
    attachment: std::sync::Arc<AdmittedBindingAttachment>,
    future: F,
) -> F::Output
where
    F: std::future::Future,
{
    COMPILED_UI_DISPATCH
        .scope(
            CompiledUiDispatchContext {
                attachment,
                browser_session_id: None,
                producer: None,
                project_authored_source: true,
                operator_seat: crate::browser_session::OperatorSeat::NotOperatorSeat,
            },
            future,
        )
        .await
}

/// Whether the current task is the dispatch of a source that a
/// project-authored item declared. False outside a compiled UI dispatch.
pub(crate) fn compiled_ui_source_is_project_authored() -> bool {
    COMPILED_UI_DISPATCH
        .try_with(|context| context.project_authored_source)
        .unwrap_or(false)
}

/// Whether a seat counts as the configured local operator's for this call:
/// it was minted as the operator's own seat, and its principal is the
/// configured operator key now. Being an active operator signer is not
/// enough, so a seat opened before the operator was reconfigured stops
/// holding at its next call.
pub(crate) fn operator_seat_holds(
    state: &AppState,
    seat: crate::browser_session::OperatorSeat,
    principal_id: &str,
) -> Result<bool, HandlerError> {
    if seat != crate::browser_session::OperatorSeat::LocalOperatorSeat {
        return Ok(false);
    }
    let operator =
        ryeos_node_runtime::operator_identity::OperatorPublicIdentity::load(&state.config.app_root)
            .map_err(|error| {
                HandlerError::Internal(format!("load configured local operator: {error:#}"))
            })?;
    Ok(operator.is_key(principal_id))
}

/// The operator-seat field of the session the current compiled dispatch was
/// resolved in; `NotOperatorSeat` outside a session-scoped dispatch.
fn compiled_ui_operator_seat() -> crate::browser_session::OperatorSeat {
    COMPILED_UI_DISPATCH
        .try_with(|context| context.operator_seat)
        .unwrap_or_default()
}

pub fn compiled_ui_attachment() -> Option<std::sync::Arc<AdmittedBindingAttachment>> {
    COMPILED_UI_DISPATCH
        .try_with(|context| context.attachment.clone())
        .ok()
}

/// Retain the authenticated transport association without replacing the
/// durable principal used by verified execution. Only the dispatch owner can
/// establish this scope after resolving the attachment in the browser session.
#[cfg(test)]
pub(crate) async fn with_compiled_ui_session<F>(
    session: &crate::browser_session::BrowserSession,
    attachment: std::sync::Arc<AdmittedBindingAttachment>,
    producer: Option<ryeos_client_base::ui::UiPresentationProducer>,
    future: F,
) -> F::Output
where
    F: std::future::Future,
{
    with_compiled_ui_source_session(session, attachment, producer, false, future).await
}

/// [`with_compiled_ui_session`] for a dispatch whose bound entry may be a
/// source a project-authored item declared. `project_authored_source` comes
/// from the retained compiled binding.
pub(crate) async fn with_compiled_ui_source_session<F>(
    session: &crate::browser_session::BrowserSession,
    attachment: std::sync::Arc<AdmittedBindingAttachment>,
    producer: Option<ryeos_client_base::ui::UiPresentationProducer>,
    project_authored_source: bool,
    future: F,
) -> F::Output
where
    F: std::future::Future,
{
    COMPILED_UI_DISPATCH
        .scope(
            CompiledUiDispatchContext {
                attachment,
                browser_session_id: Some(session.session_id.clone()),
                producer,
                project_authored_source,
                operator_seat: session.operator_seat,
            },
            future,
        )
        .await
}

/// The scope that re-enters the current compiled dispatch authority on
/// another task. A recorded service handler runs on a daemon-owned task, which
/// does not inherit this task's authority; the executor enters the scope
/// around that handler call. `None` outside a compiled dispatch.
pub(crate) fn current_compiled_ui_task_scope()
-> Option<ryeos_app::handler_context::HandlerTaskScope> {
    let dispatch = COMPILED_UI_DISPATCH.try_with(Clone::clone).ok()?;
    Some(ryeos_app::handler_context::HandlerTaskScope::new(
        move |handler| {
            let dispatch = dispatch.clone();
            Box::pin(COMPILED_UI_DISPATCH.scope(dispatch, handler))
        },
    ))
}

pub(crate) fn require_compiled_ui_producer()
-> Result<ryeos_client_base::ui::UiPresentationProducer, HandlerError> {
    COMPILED_UI_DISPATCH
        .try_with(|context| context.producer.clone())
        .ok()
        .flatten()
        .ok_or_else(|| HandlerError::Forbidden("compiled presentation producer required".into()))
}

pub(crate) fn require_compiled_ui_session(
    ctx: &HandlerContext,
    state: &AppState,
) -> Result<
    (
        crate::browser_session::BrowserSession,
        std::sync::Arc<AdmittedBindingAttachment>,
    ),
    HandlerError,
> {
    let ui = get_ui_state(state).ok_or_else(|| HandlerError::Internal("UiState not set".into()))?;
    resolve_compiled_ui_session(ctx, &ui.browser_sessions)
}

fn resolve_compiled_ui_session(
    ctx: &HandlerContext,
    store: &crate::browser_session::BrowserSessionStore,
) -> Result<
    (
        crate::browser_session::BrowserSession,
        std::sync::Arc<AdmittedBindingAttachment>,
    ),
    HandlerError,
> {
    let dispatch = COMPILED_UI_DISPATCH
        .try_with(Clone::clone)
        .map_err(|_| HandlerError::Forbidden("compiled browser UI dispatch required".into()))?;
    let session_id = dispatch.browser_session_id.as_deref().ok_or_else(|| {
        HandlerError::Forbidden("authenticated browser session association required".into())
    })?;
    let session = store
        .get_session(session_id)
        .ok_or_else(|| HandlerError::Forbidden("session expired or invalid".into()))?;
    let caller_matches = if ctx.verified {
        ctx.fingerprint == session.principal_id
    } else {
        ctx.browser_session_id() == Some(session_id)
    };
    if !caller_matches
        || dispatch
            .attachment
            .compiled_binding
            .binding
            .named_principal()?
            != session.principal_id
    {
        return Err(HandlerError::Forbidden(
            "compiled UI session principal mismatch".into(),
        ));
    }
    let retained = store
        .resolve_attachment(session_id, &dispatch.attachment.coordinate())
        .map_err(|error| HandlerError::Forbidden(error.to_string()))?;
    if !std::sync::Arc::ptr_eq(&retained, &dispatch.attachment) {
        return Err(HandlerError::Forbidden(
            "compiled UI attachment association mismatch".into(),
        ));
    }
    Ok((session, retained))
}

pub enum SeatCaller {
    Attachment(std::sync::Arc<AdmittedBindingAttachment>),
    /// A signed direct caller. The service gate has judged its capability
    /// and the owner of what it names before the handler runs.
    Direct {
        principal_id: String,
        /// The gate admitted the call at scope any: its reads reach every
        /// owner's records, not only the caller identity's.
        every_owner: bool,
    },
}

impl SeatCaller {
    /// Durable principal already authenticated by signed execution or retained
    /// in the compiled UI binding. Read projections use this as their owner
    /// filter; browser-session transport never broadens it to node-wide data.
    pub fn principal_id(&self) -> Result<&str, crate::binding_principal::BindingHasNoPrincipal> {
        match self {
            Self::Attachment(attachment) => attachment.compiled_binding.binding.named_principal(),
            Self::Direct { principal_id, .. } => Ok(principal_id),
        }
    }

    /// The identity the key this seat acts as acts for on this node now,
    /// refused typed by cause as for any caller: a node that cannot resolve
    /// owners answers 503, a key that acts for no identity 403.
    pub fn require_identity(
        &self,
        state: &AppState,
    ) -> Result<ryeos_state::principal_id::PrincipalId, HandlerError> {
        ryeos_app::handler_context::acting_identity_of_key(
            &state.engine.trust_store,
            self.principal_id()?,
        )
    }

    /// The owner a list of the caller's records is filtered to: `None` when
    /// the gate admitted the call at scope any (every owner's records),
    /// else the caller's own identity. The one list filter of the seat
    /// services; no handler filters by owner any other way.
    pub fn list_owner(
        &self,
        state: &AppState,
    ) -> Result<Option<ryeos_state::principal_id::PrincipalId>, HandlerError> {
        match self {
            Self::Direct {
                every_owner: true, ..
            } => Ok(None),
            _ => self.require_identity(state).map(Some),
        }
    }

    /// Exact descriptor-rooted project access with its owner retained.  This
    /// is for filesystem resolution only, never projection filtering.
    pub fn project_access(&self) -> Result<Option<RetainedProjectAccess>, HandlerError> {
        let Self::Attachment(attachment) = self else {
            return Ok(None);
        };
        attachment_project_access(attachment)
    }

    /// Stable validated identity used by thread and field projections.  This
    /// pathname is not filesystem authority and must never be reopened to
    /// grant access.
    pub fn project_query_identity(&self) -> Result<Option<std::path::PathBuf>, HandlerError> {
        let Self::Attachment(attachment) = self else {
            return Ok(None);
        };
        attachment_project_query_identity(attachment)
    }
}

/// The thread reader a seat reads core threads as: its key, the project its
/// binding sealed at mint, and whether the read comes from a project-authored
/// source. The compiled dispatch attaches it to the call it makes; a seat
/// whose project authority no longer validates reads nothing.
pub fn seat_thread_reader(
    attachment: &std::sync::Arc<AdmittedBindingAttachment>,
) -> Result<ryeos_app::seat_authority::ThreadReader, HandlerError> {
    crate::thread_authorization::thread_reader(&SeatCaller::Attachment(attachment.clone()))
}

/// Require the verified principal restored by signed execution or compiled
/// binding dispatch. Raw browser-session principals are deliberately refused.
/// A signed direct caller is not tested for being the operator: the service
/// gate has already judged its capability and the owner of what it names.
pub fn require_seat_caller(
    ctx: &HandlerContext,
    state: &AppState,
) -> Result<SeatCaller, HandlerError> {
    if let Some(attachment) = compiled_ui_attachment() {
        return Ok(SeatCaller::Attachment(attachment));
    }
    if let Some(session_id) = ctx.browser_session_id() {
        let valid = get_ui_state(state)
            .ok_or_else(|| HandlerError::Internal("UiState not set".into()))?
            .browser_sessions
            .get_session(session_id)
            .is_some();
        return Err(HandlerError::Forbidden(if valid {
            "browser data access requires a compiled binding coordinate".into()
        } else {
            "session expired or invalid".into()
        }));
    }
    ctx.require_verified()?;
    Ok(SeatCaller::Direct {
        principal_id: ctx.fingerprint.clone(),
        every_owner: ctx.gate_reaches_every_owner(),
    })
}

/// Require that the seat caller is this node's configured local operator.
///
/// Registering a host folder in a seat registry widens what the seat can
/// reach (files under the folder), so it is a local-operator act. A signed caller must be the app root's configured
/// local operator; a browser seat must have been minted for that operator's
/// principal. Any other principal is refused with a typed error.
pub fn require_local_operator_seat(
    caller: &SeatCaller,
    ctx: &HandlerContext,
    state: &AppState,
) -> Result<(), HandlerError> {
    let refusal = || HandlerError::Structured {
        code: "local_operator_required".into(),
        status: 403,
        body: serde_json::json!({
            "code": "local_operator_required",
            "error": "only the node's configured local operator may do this",
        }),
    };
    match caller {
        SeatCaller::Direct { .. } => {
            ryeos_app::operator_authority::require_local_configured_operator(state, ctx)
                .map(|_| ())
                .map_err(|_| refusal())
        }
        // A browser seat is the operator's only when it was minted as the
        // operator's own seat and its principal is the operator key now: the
        // same predicate the dispatch context uses. A hosted-lane seat minted
        // by the operator's key is not one.
        SeatCaller::Attachment(attachment) => {
            if operator_seat_holds(
                state,
                compiled_ui_operator_seat(),
                attachment.compiled_binding.binding.named_principal()?,
            )? {
                Ok(())
            } else {
                Err(refusal())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    use ryeos_api::surface_views::EffectiveUiItemIdentity;
    use ryeos_engine::resolution::{EffectiveDefinitionDigest, TrustClass};

    fn attachment() -> Arc<AdmittedBindingAttachment> {
        Arc::new(AdmittedBindingAttachment {
            binding_attachment_id: "attachment-sideband".into(),
            binding_generation: 1,
            registered_project_id: None,
            compiled_binding: Arc::new(crate::compiled_binding::SessionCompiledUiBinding {
                binding_digest: "11".repeat(32),
                posture: crate::compiled_binding::EffectiveUiPosture::ObservationOnly,
                binding: crate::compiled_binding::CompiledUiBinding {
                    view_sets: Default::default(),
                    contract_revision: crate::UI_BINDING_CONTRACT_REVISION.into(),
                    principal: crate::binding_principal::Principal::Named(
                        "fp:b1e3ff24afcd9ccbc606e942d4e72066e9cc2a0b913cf364e59f5e80ccc588f7"
                            .into(),
                    ),
                    signer_project: ryeos_engine::contracts::LogicalProject::Absent(
                        ryeos_engine::contracts::LogicalProjectAbsence::NotRegistered,
                    ),
                    project_root: None,
                    request_engine_generation_identity: "generation:test".into(),
                    node_policy_generation_digest: "22".repeat(32),
                    surface: EffectiveUiItemIdentity {
                        chain: Vec::new(),
                        canonical_ref: "surface:ryeos/ui/base-observe".into(),
                        effective_definition_digest: EffectiveDefinitionDigest::parse(
                            "33".repeat(32),
                        )
                        .expect("fixture digest"),
                        effective_trust_class: TrustClass::TrustedBundle,
                    },
                    views: Default::default(),
                    sources: Default::default(),
                    published_sources: Default::default(),
                    affordances: Default::default(),
                    surface_route: None,
                    attenuated: Vec::new(),
                    art: Default::default(),
                    project_source_ceiling_digest: String::new(),
                    forms: Default::default(),
                },
            }),
            presentation:
                ryeos_client_base::presentation::UiCompositionPresentation::from_effective_surface(
                    serde_json::json!({"name": "test-surface"}),
                )
                .expect("fixture presentation"),
            root_ref: "surface:ryeos/ui/base-observe".into(),
            project_query_identity: None,
            project_authority: None,
            seat_project: ryeos_client_base::ui::UiSeatProject::Projectless,
        })
    }

    fn attachment_with_project(path: &std::path::Path) -> Arc<AdmittedBindingAttachment> {
        let canonical = path.canonicalize().expect("canonical fixture project");
        let mut attachment = attachment();
        Arc::get_mut(&mut attachment)
            .expect("fixture owns attachment")
            .project_query_identity = Some(canonical.display().to_string());
        Arc::get_mut(
            &mut Arc::get_mut(&mut attachment)
                .expect("fixture owns attachment")
                .compiled_binding,
        )
        .expect("fixture owns compiled binding")
        .binding
        .project_root = Some(canonical.display().to_string());
        Arc::get_mut(&mut attachment)
            .expect("fixture owns attachment")
            .project_authority = Some(Arc::new(
            lillux::PinnedDirectory::open(&canonical)
                .expect("open fixture project")
                .expect("fixture project exists"),
        ));
        attachment
    }

    #[tokio::test]
    async fn local_operator_seat_gate_refuses_other_principals_and_admits_the_operator() {
        let (_tmp, _state_owner, state) = crate::test_support::build_test_state();
        let operator_ctx = crate::test_support::local_operator_context(&state, vec!["*".into()]);
        let operator_principal = operator_ctx.fingerprint.clone();

        // A browser seat minted for some other principal is refused.
        let other_seat = SeatCaller::Attachment(attachment());
        let refused = require_local_operator_seat(&other_seat, &operator_ctx, &state)
            .expect_err("a non-operator seat must be refused");
        match refused {
            HandlerError::Structured { code, status, .. } => {
                assert_eq!(code, "local_operator_required");
                assert_eq!(status, 403);
            }
            other => panic!("expected the typed refusal, got {other:?}"),
        }

        // A browser seat minted for the configured operator passes.
        let mut operator_attachment = attachment();
        Arc::get_mut(
            &mut Arc::get_mut(&mut operator_attachment)
                .expect("fixture owns attachment")
                .compiled_binding,
        )
        .expect("fixture owns compiled binding")
        .binding
        .principal = crate::binding_principal::Principal::Named(operator_principal.clone());
        let operator_seat = SeatCaller::Attachment(operator_attachment.clone());
        // Its principal alone is not enough: a seat with no operator-seat
        // field (a hosted-lane seat minted by the operator's key) is refused.
        let hosted = require_local_operator_seat(&operator_seat, &operator_ctx, &state)
            .expect_err("a seat without the operator-seat field is refused");
        assert!(
            matches!(hosted, HandlerError::Structured { ref code, .. } if code == "local_operator_required")
        );
        // The operator's own seat (the field set on its session) passes.
        COMPILED_UI_DISPATCH
            .sync_scope(
                CompiledUiDispatchContext {
                    attachment: operator_attachment,
                    browser_session_id: Some("operator-seat".into()),
                    producer: None,
                    project_authored_source: false,
                    operator_seat: crate::browser_session::OperatorSeat::LocalOperatorSeat,
                },
                || require_local_operator_seat(&operator_seat, &operator_ctx, &state),
            )
            .expect("the configured operator's own seat passes");

        // A signed caller that is not the configured local operator is refused.
        let stranger =
            HandlerContext::new("fp:".to_string() + &"ab".repeat(32), vec!["*".into()], true);
        let signed = SeatCaller::Direct {
            principal_id: stranger.fingerprint.clone(),
            every_owner: false,
        };
        assert!(require_local_operator_seat(&signed, &stranger, &state).is_err());
        let signed_operator = SeatCaller::Direct {
            principal_id: operator_principal,
            every_owner: false,
        };
        require_local_operator_seat(&signed_operator, &operator_ctx, &state)
            .expect("the configured operator passes as a signed caller");
    }

    #[tokio::test]
    async fn projects_add_refuses_a_non_operator_seat_and_registers_nothing() {
        let (_tmp, _state_owner, state) = crate::test_support::build_test_state();
        let operator_ctx = crate::test_support::local_operator_context(&state, vec!["*".into()]);
        let state = Arc::new(state);
        let folder = tempfile::TempDir::new().expect("folder");

        let error = with_compiled_ui_attachment(
            attachment(),
            crate::handlers::ui_projects::handle_projects_add(
                serde_json::json!({ "root": folder.path() }),
                operator_ctx.clone(),
                state.clone(),
            ),
        )
        .await
        .expect_err("a non-operator seat cannot add a host folder");
        assert!(
            format!("{error:#}").contains("local_operator_required"),
            "{error:#}"
        );

        let listed = crate::handlers::ui_projects::handle_projects_list(
            serde_json::json!(null),
            operator_ctx,
            state,
        )
        .await
        .expect("list projects");
        assert!(listed["projects"].as_array().unwrap().is_empty());
    }

    #[tokio::test]
    async fn compiled_attachment_authority_exists_only_inside_dispatch_scope() {
        assert!(compiled_ui_attachment().is_none());
        with_compiled_ui_attachment(attachment(), async {
            let retained = compiled_ui_attachment().expect("retained dispatch authority");
            assert_eq!(retained.binding_attachment_id, "attachment-sideband");
        })
        .await;
        assert!(compiled_ui_attachment().is_none());
    }

    fn active_session(
        store: &crate::browser_session::BrowserSessionStore,
    ) -> (
        crate::browser_session::BrowserSession,
        Arc<AdmittedBindingAttachment>,
    ) {
        let seed = attachment();
        let launch = crate::browser_session::LaunchContext {
            compiled_binding: seed.compiled_binding.clone(),
            presentation: seed.presentation.clone(),
            granted_caps: vec!["ui.read".into()],
            timing: crate::browser_session::SessionTiming::new(
                std::time::Duration::from_secs(8 * 3600),
                std::time::Duration::from_secs(3600),
                std::time::Duration::from_secs(60),
            ),
            user_principal_id: None,
            operator_seat: Default::default(),
            project_authority: None,
            registered_project_id: None,
            seat_project: ryeos_client_base::ui::UiSeatProject::Projectless,
        };
        let (id, token, retained) = store
            .mint_token(launch, 8, &"22".repeat(32))
            .expect("mint fixture session");
        store
            .activate_launch_token(&token)
            .expect("activate fixture session");
        (
            store.get_session(&id).expect("active fixture session"),
            retained,
        )
    }

    #[tokio::test]
    async fn verified_dispatch_retains_exact_browser_session_without_replacing_principal() {
        let store = crate::browser_session::BrowserSessionStore::new();
        let (session, retained) = active_session(&store);
        let ctx = HandlerContext::new(
            session.principal_id.clone(),
            session.granted_caps.clone(),
            true,
        );
        assert!(resolve_compiled_ui_session(&ctx, &store).is_err());
        with_compiled_ui_session(&session, retained.clone(), None, async {
            tokio::task::yield_now().await;
            let (resolved, binding) = resolve_compiled_ui_session(&ctx, &store)
                .expect("verified dispatch keeps browser association");
            assert_eq!(resolved.session_id, session.session_id);
            assert!(Arc::ptr_eq(&binding, &retained));
            assert_eq!(ctx.fingerprint, session.principal_id);
            assert!(ctx.verified);
            assert_eq!(ctx.scopes, session.granted_caps);
        })
        .await;
        assert!(resolve_compiled_ui_session(&ctx, &store).is_err());
    }

    /// The context the session verifier hands a handler for a live cookie.
    fn session_context(session_id: &str) -> HandlerContext {
        crate::invokers::browser_session_invocation::session_route_principal(session_id, None, &[])
            .handler_context()
    }

    #[tokio::test]
    async fn browser_session_association_refuses_foreign_callers_and_attachments() {
        let store = crate::browser_session::BrowserSessionStore::new();
        let (session, retained) = active_session(&store);
        let (other, foreign_attachment) = active_session(&store);
        let ctx = HandlerContext::new(
            session.principal_id.clone(),
            session.granted_caps.clone(),
            true,
        );
        with_compiled_ui_session(&session, retained.clone(), None, async {
            let foreign = HandlerContext::new("another-principal".into(), vec!["*".into()], true);
            assert!(resolve_compiled_ui_session(&foreign, &store).is_err());
            let other_cookie = session_context(&other.session_id);
            assert!(resolve_compiled_ui_session(&other_cookie, &store).is_err());
            let unsigned_principal =
                HandlerContext::new(session.principal_id.clone(), vec!["*".into()], false);
            assert!(resolve_compiled_ui_session(&unsigned_principal, &store).is_err());
            let lookalike =
                HandlerContext::new(format!("session:{}", session.session_id), vec![], false);
            assert!(
                resolve_compiled_ui_session(&lookalike, &store).is_err(),
                "a principal string alone is not the session"
            );
            let exact_cookie = session_context(&session.session_id);
            assert!(resolve_compiled_ui_session(&exact_cookie, &store).is_ok());
        })
        .await;
        with_compiled_ui_session(&session, foreign_attachment, None, async {
            assert!(resolve_compiled_ui_session(&ctx, &store).is_err());
        })
        .await;
        // Reconstructed JSON/coordinates cannot substitute for the retained object.
        with_compiled_ui_session(&session, Arc::new((*retained).clone()), None, async {
            assert!(resolve_compiled_ui_session(&ctx, &store).is_err());
        })
        .await;
        with_compiled_ui_attachment(retained, async {
            assert!(resolve_compiled_ui_session(&ctx, &store).is_err());
        })
        .await;
    }

    #[tokio::test]
    async fn browser_session_association_rechecks_revocation_inside_dispatch_scope() {
        let store = crate::browser_session::BrowserSessionStore::new();
        let (session, retained) = active_session(&store);
        let ctx = HandlerContext::new(
            session.principal_id.clone(),
            session.granted_caps.clone(),
            true,
        );
        with_compiled_ui_session(&session, retained.clone(), None, async {
            assert!(resolve_compiled_ui_session(&ctx, &store).is_ok());
            store
                .revoke_attachment(&session.session_id, &retained.coordinate())
                .expect("revoke fixture attachment");
            tokio::task::yield_now().await;
            assert!(resolve_compiled_ui_session(&ctx, &store).is_err());
        })
        .await;
    }

    #[tokio::test]
    async fn the_dispatch_task_scope_reenters_authority_on_another_task() {
        assert!(current_compiled_ui_task_scope().is_none());
        let scope = with_compiled_ui_attachment(attachment(), async {
            current_compiled_ui_task_scope().expect("a compiled dispatch has a task scope")
        })
        .await;
        let probe = |scope: Option<ryeos_app::handler_context::HandlerTaskScope>| {
            let work: ryeos_app::handler_context::HandlerFuture =
                Box::pin(async { Ok(serde_json::json!(compiled_ui_attachment().is_some())) });
            let work = match scope {
                Some(scope) => scope.enter(work),
                None => work,
            };
            tokio::spawn(work)
        };
        assert_eq!(
            probe(None).await.expect("join").expect("probe"),
            serde_json::json!(false),
            "a spawned task does not inherit the dispatch authority"
        );
        assert_eq!(
            probe(Some(scope)).await.expect("join").expect("probe"),
            serde_json::json!(true),
            "the scope restores exactly the admitted dispatch authority"
        );
    }

    #[tokio::test]
    async fn retained_project_access_owns_descriptor_across_yield_and_fd_churn() {
        let project = tempfile::tempdir().expect("project tempdir");
        std::fs::write(project.path().join("marker"), b"retained").expect("write project marker");
        let caller = SeatCaller::Attachment(attachment_with_project(project.path()));
        let access = caller
            .project_access()
            .expect("project access")
            .expect("bound project");
        drop(caller);

        tokio::task::yield_now().await;
        let churn = (0..256)
            .map(|_| std::fs::File::open("/dev/null").expect("open churn descriptor"))
            .collect::<Vec<_>>();
        assert_eq!(
            std::fs::read(access.path().join("marker")).expect("read through retained descriptor"),
            b"retained"
        );
        drop(churn);
    }

    #[test]
    fn query_identity_is_stable_across_independent_descriptors() {
        let project = tempfile::tempdir().expect("project tempdir");
        let first = SeatCaller::Attachment(attachment_with_project(project.path()));
        let second = SeatCaller::Attachment(attachment_with_project(project.path()));

        assert_ne!(
            first
                .project_access()
                .expect("first access")
                .expect("first project")
                .path(),
            second
                .project_access()
                .expect("second access")
                .expect("second project")
                .path()
        );
        assert_eq!(
            first.project_query_identity().expect("first identity"),
            second.project_query_identity().expect("second identity")
        );
    }

    #[test]
    fn replacement_is_refused_without_invalidating_already_retained_access() {
        let parent = tempfile::tempdir().expect("parent tempdir");
        let project = parent.path().join("project");
        let moved = parent.path().join("moved");
        std::fs::create_dir(&project).expect("create project");
        std::fs::write(project.join("marker"), b"original").expect("write marker");
        let caller = SeatCaller::Attachment(attachment_with_project(&project));
        let access = caller
            .project_access()
            .expect("initial access")
            .expect("bound project");

        std::fs::rename(&project, &moved).expect("move original project");
        std::fs::create_dir(&project).expect("create replacement project");
        std::fs::write(project.join("marker"), b"replacement").expect("write replacement marker");

        assert!(caller.project_access().is_err());
        assert!(caller.project_query_identity().is_err());
        assert_eq!(
            std::fs::read(access.path().join("marker")).expect("read pinned original"),
            b"original"
        );
    }

    #[test]
    fn compiled_identity_cannot_be_paired_with_a_different_directory_authority() {
        let project = tempfile::tempdir().expect("project tempdir");
        let other = tempfile::tempdir().expect("other tempdir");
        let mut attachment = attachment_with_project(project.path());
        Arc::get_mut(
            &mut Arc::get_mut(&mut attachment)
                .expect("fixture owns attachment")
                .compiled_binding,
        )
        .expect("fixture owns compiled binding")
        .binding
        .project_root = Some(
            other
                .path()
                .canonicalize()
                .expect("canonical other project")
                .display()
                .to_string(),
        );
        let caller = SeatCaller::Attachment(attachment);

        assert!(caller.project_access().is_err());
        assert!(caller.project_query_identity().is_err());
    }
}
