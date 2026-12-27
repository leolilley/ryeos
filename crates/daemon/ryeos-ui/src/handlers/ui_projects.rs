//! Ryeos UI local project registry and user ryeos UI config handlers.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use ryeos_api::registry::ServiceDescriptor;
use ryeos_app::handler_context::HandlerContext;
use ryeos_app::handler_error::{HandlerError, parse_request};
use ryeos_app::principal::{LockedPrincipalStore, PrincipalStore};
use ryeos_app::state::AppState;
pub use ryeos_client_base::surface::saved_surfaces::{
    ParticularSurfaceRecord, ReusableSurfaceRecord, SavedSurfaceOrigin,
};
use ryeos_client_base::surface::view_sets::{
    ParticularViewSetResume, SavedViewSetTemplate, validate_particular_view_set_resumes,
    validate_saved_view_set_templates,
};
use ryeos_executor::executor::ServiceAvailability;

use crate::browser_session::admission::{
    ParticularSurfaceAdmission, RegisteredProjectSurfaceAdmission, SavedSurfaceAdmission,
};
use crate::seat_auth::require_seat_caller;
use crate::state::get_ui_state;

pub const PROJECTS_VERSION: u32 = 2;
const RYEOS_UI_CONFIG_VERSION: u32 = 7;
const RECENT_VERSION: u32 = 2;

pub(crate) mod registry_rows;
#[cfg(test)]
mod registry_rows_tests;
pub(crate) mod reusable_surface;

pub(crate) fn completed_admission_append_limit(state: &AppState) -> Result<u64> {
    state
        .node_config
        .routes
        .iter()
        .find(|route| {
            route.response.source.as_deref() == Some(super::ui_seat::APPEND_DESCRIPTOR.service_ref)
        })
        .map(|route| route.limits.body_bytes_max)
        .ok_or_else(|| HandlerError::Internal("UI seat append route is absent".into()).into())
}

/// Charge the complete single-event wire envelope, not only the returned
/// descriptor. Decimal-string sequences conservatively include browser wire
/// encoding overhead; the append UUID is always canonical (36 bytes).
pub(crate) fn validate_completed_admission_size(
    result: &Value,
    producer: &ryeos_client_base::ui::UiPresentationProducer,
    operation_id: &str,
    max_result_bytes: u64,
    max_append_bytes: u64,
) -> std::result::Result<(), crate::browser_session::AttachmentStoreError> {
    use crate::browser_session::AttachmentStoreError;
    let payload = ryeos_client_base::ui::admission_operation::UiCompletedPresentationOperation {
        operation_id: operation_id.to_owned(),
        result: result.clone(),
    };
    let result_size = serde_json::to_vec(&payload)
        .map_err(|_| AttachmentStoreError::Capacity)?
        .len();
    let envelope = json!({
        "presentation_id":producer.presentation_id,"thread_id":producer.thread_id,
        "producer_incarnation":producer.producer_incarnation,
        "operation_id":operation_id,"first_engine_seq":u64::MAX.to_string(),
        "last_engine_seq":u64::MAX.to_string(),"event_count":1,"payload_digest":"f".repeat(64),
        "events":[{"engine_seq":u64::MAX.to_string(),
            "event_type":ryeos_client_base::ui::admission_operation::COMPLETED_EVENT,"payload":payload}]
    });
    let append_size = serde_json::to_vec(&envelope)
        .map_err(|_| AttachmentStoreError::Capacity)?
        .len();
    if max_result_bytes == 0
        || max_append_bytes == 0
        || u64::try_from(result_size).map_err(|_| AttachmentStoreError::Capacity)?
            > max_result_bytes
        || u64::try_from(append_size).map_err(|_| AttachmentStoreError::Capacity)?
            > max_append_bytes
    {
        return Err(AttachmentStoreError::Capacity);
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProjectsFile {
    pub version: u32,
    #[serde(default)]
    pub projects: Vec<ProjectEntry>,
}

impl Default for ProjectsFile {
    fn default() -> Self {
        Self {
            version: PROJECTS_VERSION,
            projects: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ProjectEntry {
    /// `pid:v1:<owner>/<name>/<checkout id>`: the project and the registered
    /// checkout this row opens.
    pub project_key: String,
    pub name: String,
    /// Where the registration puts the checkout now; read at load, never
    /// stored.
    #[serde(skip)]
    pub root: String,
    pub added_at: String,
    #[serde(default)]
    pub tags: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RyeosConfigFile {
    pub version: u32,
    pub theme: String,
    pub landing_view: String,
    pub view_set_library_revision: u64,
    #[serde(default)]
    pub saved_view_sets: Vec<SavedViewSetTemplate>,
    pub particular_view_set_library_revision: u64,
    #[serde(default)]
    pub particular_view_sets: Vec<ParticularViewSetResume>,
    pub reusable_surface_library_revision: u64,
    #[serde(default)]
    pub reusable_surfaces: Vec<ReusableSurfaceRecord>,
    pub particular_surface_library_revision: u64,
    #[serde(default)]
    pub particular_surfaces: Vec<ParticularSurfaceRecord>,
}

impl Default for RyeosConfigFile {
    fn default() -> Self {
        Self {
            version: RYEOS_UI_CONFIG_VERSION,
            theme: "system".into(),
            landing_view: "projects".into(),
            view_set_library_revision: 0,
            saved_view_sets: Vec::new(),
            particular_view_set_library_revision: 0,
            particular_view_sets: Vec::new(),
            reusable_surface_library_revision: 0,
            reusable_surfaces: Vec::new(),
            particular_surface_library_revision: 0,
            particular_surfaces: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RecentFile {
    pub version: u32,
    #[serde(default)]
    pub recent_projects: Vec<RecentProject>,
}

impl Default for RecentFile {
    fn default() -> Self {
        Self {
            version: RECENT_VERSION,
            recent_projects: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RecentProject {
    pub project_key: String,
    pub opened_at: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AddProjectRequest {
    pub root: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub tags: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForgetProjectRequest {
    #[serde(default)]
    pub project_key: Option<String>,
    #[serde(default)]
    pub root: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolveProjectRequest {
    pub project_key: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenProjectRequest {
    pub project_key: String,
    pub selection: ryeos_client_base::surface::opening::SurfaceOpenSelection,
    pub creation_request_id: String,
    pub placement: ryeos_client_base::surface::opening::SurfaceOpenPlacement,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TouchRecentRequest {
    pub project_key: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateConfigRequest {
    #[serde(default)]
    pub theme: Option<String>,
    #[serde(default)]
    pub landing_view: Option<String>,
    #[serde(default)]
    pub view_set_library: Option<ViewSetLibraryUpdate>,
    #[serde(default)]
    pub particular_view_set_library: Option<ParticularViewSetLibraryUpdate>,
    #[serde(default)]
    pub reusable_surface_library: Option<ReusableSurfaceLibraryUpdate>,
    #[serde(default)]
    pub particular_surface_library: Option<ParticularSurfaceLibraryUpdate>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReusableSurfaceLibraryUpdate {
    pub expected_revision: u64,
    pub reusable_surfaces: Vec<ReusableSurfaceRecord>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParticularSurfaceLibraryUpdate {
    pub expected_revision: u64,
    pub particular_surfaces: Vec<ParticularSurfaceRecord>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ViewSetLibraryUpdate {
    pub expected_revision: u64,
    pub saved_view_sets: Vec<SavedViewSetTemplate>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParticularViewSetLibraryUpdate {
    pub expected_revision: u64,
    pub particular_view_sets: Vec<ParticularViewSetResume>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResumeParticularViewSetRequest {
    pub id: String,
    pub expected_revision: u64,
    pub surface_ref: String,
    pub creation_request_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResumeParticularSurfaceRequest {
    pub id: String,
    pub expected_revision: u64,
    pub view_set_expected_revision: u64,
    pub creation_request_id: String,
}

fn compile_saved_surface_context(
    state: &AppState,
    session: &crate::browser_session::BrowserSession,
    origin: &SavedSurfaceOrigin,
    projects: &ProjectsFile,
) -> Result<(
    crate::browser_session::BindingAttachmentCandidate,
    Option<RegisteredProjectSurfaceAdmission>,
)> {
    let project = origin
        .project
        .as_ref()
        .map(|reference| {
            projects
                .projects
                .iter()
                .find(|entry| entry.project_key == reference.project_key)
                .cloned()
                .ok_or(HandlerError::NotFound)
        })
        .transpose()?;
    let canonical = project
        .as_ref()
        .map(|project| canonical_project_root(&project.root, &state.config.app_root))
        .transpose()?;
    let authority = canonical
        .as_ref()
        .map(|path| {
            lillux::PinnedDirectory::open(path)
                .and_then(|directory| directory.context("saved Surface project disappeared"))
                .map(Arc::new)
        })
        .transpose()?;
    let request = super::ui_launch_mint::Request {
        ui_binding_contract_revision: crate::UI_BINDING_CONTRACT_REVISION.into(),
        root_ref: origin.surface_ref.clone(),
        project_path: canonical.as_ref().map(|path| path.display().to_string()),
        user_principal_id: None,
        scopes: None,
    };
    let context = HandlerContext::new(
        session.principal_id.clone(),
        session.granted_caps.clone(),
        true,
    );
    let (compiled, presentation) = super::ui_launch_mint::compile_session_binding(
        &request,
        &context,
        state,
        authority.as_deref(),
    )?;
    let proof = match (&project, &canonical, &authority) {
        (Some(project), Some(path), Some(authority)) => Some(RegisteredProjectSurfaceAdmission {
            principal_id: session.principal_id.clone(),
            project_key: project.project_key.clone(),
            root: path.display().to_string(),
            authority: authority.clone(),
        }),
        (None, None, None) => None,
        _ => {
            return Err(
                HandlerError::Internal("saved Surface project authority mismatch".into()).into(),
            );
        }
    };
    let seat_project = crate::seat_project::resolve_for_binding(state, &compiled)?;
    Ok((
        crate::browser_session::BindingAttachmentCandidate {
            registered_project_id: project.map(|project| project.project_key),
            compiled_binding: Arc::new(compiled),
            presentation,
            project_authority: authority,
            seat_project,
        },
        proof,
    ))
}

fn validate_saved_tab_binding(
    saved: &ParticularViewSetResume,
    candidate: &crate::browser_session::BindingAttachmentCandidate,
    admitted_collection_ids: &std::collections::BTreeSet<&str>,
) -> Result<()> {
    use ryeos_client_base::surface::view_sets::{
        LayoutSeedSpec, SavedViewMountRef, SavedViewSelectionSource,
    };
    fn refs(layout: &LayoutSeedSpec, out: &mut Vec<String>) {
        match layout {
            LayoutSeedSpec::Group { views, .. } => {
                out.extend(views.iter().map(|view| view.0.clone()))
            }
            LayoutSeedSpec::Split { first, second, .. } => {
                refs(first, out);
                refs(second, out);
            }
        }
    }
    let mut views = Vec::new();
    if let Some(root) = &saved.composition.root {
        refs(root, &mut views);
    }
    let parsed = ryeos_client_base::ui::content::views_from_surface(Some(
        &json!({"views":candidate.presentation.views}),
    ));
    for view in &views {
        if !matches!(
            candidate.compiled_binding.binding.views.get(view),
            Some(ryeos_api::surface_views::EmbeddedViewIdentity::Resolved { .. })
        ) {
            return Err(HandlerError::Forbidden(
                "saved tab contains a View outside its admitted Surface closure".into(),
            )
            .into());
        }
    }
    for relationship in &saved.relationships {
        let SavedViewMountRef::Tile { index } = &relationship.mount;
        let view = views
            .get(*index)
            .and_then(|reference| parsed.get(reference))
            .ok_or_else(|| {
                HandlerError::Forbidden("saved tab mount has no admitted View".into())
            })?;
        match &relationship.source {
            SavedViewSelectionSource::FollowOwnSet => {}
            SavedViewSelectionSource::RequiredSubject { facets, .. } => {
                if ryeos_client_base::ui::attachment::selection_dependencies(view)
                    != facets.iter().cloned().collect()
                {
                    return Err(HandlerError::Conflict(
                        "saved subject differs from current View dependencies".into(),
                    )
                    .into());
                }
            }
            SavedViewSelectionSource::FollowSet { saved_view_set_id }
                if !admitted_collection_ids.contains(saved_view_set_id.as_str()) =>
            {
                return Err(HandlerError::Conflict(
                    "particular Surface follower leaves its exact admitted collection".into(),
                )
                .into());
            }
            SavedViewSelectionSource::FollowSet { .. } => {}
        }
    }
    Ok(())
}

/// Resolve the entire saved collection under one principal config snapshot,
/// then publish one membership after all origin/tab closures pass one final
/// checked generation. No tab is independently published on failure.
pub async fn handle_particular_surface_resume(
    params: Value,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value> {
    let caller = require_seat_caller(&ctx, &state)?;
    let req: ResumeParticularSurfaceRequest = parse_request(params)?;
    if !uuid::Uuid::parse_str(&req.creation_request_id)
        .is_ok_and(|id| id.to_string() == req.creation_request_id)
    {
        return Err(
            HandlerError::BadRequest("creation_request_id must be canonical UUID".into()).into(),
        );
    }
    let (session, origin) = crate::seat_auth::require_compiled_ui_session(&ctx, &state)?;
    let producer = crate::seat_auth::require_compiled_ui_producer()?;
    let ui =
        get_ui_state(&state).ok_or_else(|| HandlerError::Internal("UiState not set".into()))?;
    let membership = ui
        .browser_sessions
        .require_presentation(
            &session.session_id,
            &producer.presentation_id,
            Some(&producer.thread_id),
            None,
            state.node_policy.generation_digest(),
        )
        .map_err(|error| HandlerError::Forbidden(error.to_string()))?;
    ui.browser_sessions
        .require_presentation_attachment(
            &session.session_id,
            &producer.presentation_id,
            &origin.coordinate(),
            state.node_policy.generation_digest(),
        )
        .map_err(|error| HandlerError::Forbidden(error.to_string()))?;
    let root = ui
        .browser_sessions
        .resolve_attachment(&session.session_id, &membership.root_coordinate)
        .map_err(|error| HandlerError::Forbidden(error.to_string()))?;
    let store = locked_principal_store(&ctx, &state).await?;
    let config = store.load_ui_config()?;
    require_particular_surface_revisions(&config, &req)?;
    let record = config
        .particular_surfaces
        .iter()
        .find(|record| record.id == req.id)
        .cloned()
        .ok_or(HandlerError::NotFound)?;
    let projects = load_projects(&store, &state)?;
    let (origin_candidate, origin_project) =
        compile_saved_surface_context(&state, &session, &record.origin, &projects)?;
    let mut candidates = Vec::with_capacity(record.view_set_ids.len());
    let mut proofs = Vec::with_capacity(record.view_set_ids.len());
    let mut saved_sets = Vec::with_capacity(record.view_set_ids.len());
    let admitted_collection_ids = record
        .view_set_ids
        .iter()
        .map(String::as_str)
        .collect::<std::collections::BTreeSet<_>>();
    let bounds = super::ui_launch_mint::binding_request_bounds(&state)?;
    use sha2::{Digest, Sha256};
    for id in &record.view_set_ids {
        let saved = config
            .particular_view_sets
            .iter()
            .find(|set| &set.id == id)
            .cloned()
            .ok_or(HandlerError::NotFound)?;
        let context = SavedSurfaceOrigin {
            surface_ref: saved.context.surface_ref.clone(),
            project: saved.context.project.clone(),
        };
        let (candidate, project) =
            compile_saved_surface_context(&state, &session, &context, &projects)?;
        validate_saved_tab_binding(&saved, &candidate, &admitted_collection_ids)?;
        proofs.push(ParticularSurfaceAdmission {
            principal_id: session.principal_id.clone(),
            project,
            receipt: crate::browser_session::ParticularSurfaceReceipt {
                saved_id: saved.id.clone(),
                library_revision: config.particular_view_set_library_revision,
                record_digest: format!(
                    "{:x}",
                    Sha256::digest(lillux::canonical_json_bytes_bounded(&saved, usize::MAX)?)
                ),
                surface_ref: context.surface_ref,
                registered_project_id: candidate.registered_project_id.clone(),
                resolved: ryeos_client_base::surface::view_sets::ResolvedParticularViewSet {
                    id: saved.id.clone(),
                    name: saved.name.clone(),
                    composition: saved.composition.clone(),
                    relationships: saved.relationships.clone(),
                    resolved_selection_work: None,
                },
            },
            max_receipt_bytes: usize::try_from(bounds.max_request_bytes)?,
        });
        candidates.push(candidate);
        saved_sets.push(saved);
    }
    let limits = crate::browser_session::PresentationLimits::from_policy(
        state
            .node_policy
            .require::<ryeos_node_runtime::node_policy::sections::ui_browser_sessions::UiBrowserSessionPolicy>(
            )?,
    )?;
    let append_limit = completed_admission_append_limit(&state)?.min(bounds.max_seat_append_bytes);
    let ingress =
        super::ui_seat::read_completed_seat_ingress(state.clone(), &session, &producer).await?;
    let _transition = ui
        .lock_seat_transition()
        .map_err(|_| HandlerError::Internal("seat transition lock poisoned".into()))?;
    let checked = ingress.admit_ingress(&state, &session, &producer)?;
    ui.browser_sessions
        .require_presentation_attachment(
            &session.session_id,
            &producer.presentation_id,
            &origin.coordinate(),
            state.node_policy.generation_digest(),
        )
        .map_err(|error| HandlerError::Forbidden(error.to_string()))?;
    let mut admitted_result = None;
    state.engine.with_checked_bundle_generation(|generation|->Result<()> {
        let current=generation.request_engine_generation_identity();
        for attachment in std::iter::once(root.compiled_binding.as_ref()).chain(std::iter::once(origin_candidate.compiled_binding.as_ref()))
            .chain(candidates.iter().map(|candidate|candidate.compiled_binding.as_ref())) {
            if attachment.binding.request_engine_generation_identity!=current {
                return Err(HandlerError::Conflict("UI generation changed during saved Surface resume".into()).into());
            }
        }
        let root_resolution=root.project_authority.as_ref().map(|authority|authority.descriptor_path()).transpose()?;
        super::ui_launch_mint::revalidate_binding_authority(generation,root.compiled_binding.as_ref(),root_resolution.as_deref(),root.project_authority.as_deref())?;
        for candidate in std::iter::once(&origin_candidate).chain(&candidates) {
            let resolution=candidate.project_authority.as_ref().map(|authority|authority.descriptor_path()).transpose()?;
            super::ui_launch_mint::revalidate_binding_authority(generation,candidate.compiled_binding.as_ref(),resolution.as_deref(),candidate.project_authority.as_deref())?;
        }
        for ((saved,proof),candidate) in saved_sets.iter().zip(&mut proofs).zip(&candidates) {
            proof.receipt.resolved.resolved_selection_work=saved.context.work.as_ref().map(|work|
                resolve_particular_work(&state,&caller,candidate.project_authority.as_ref().map(|authority|authority.path()),&work.chain_root_id)
                    .and_then(|value|serde_json::from_value(value).map_err(Into::into))).transpose()?;
        }
        let receipt=crate::browser_session::SavedSurfaceRequestIdentity {
            provenance: ryeos_client_base::ui::binding::UiSurfaceCompositionProvenance::Library {
                saved_id:record.id.clone(),library_revision:req.expected_revision,
                record_digest:format!("{:x}",Sha256::digest(lillux::canonical_json_bytes_bounded(&json!({"record":record,"sets":saved_sets}),usize::MAX)?)),
            },
            title:record.title.clone(),origin:record.origin.clone(),active_view_set_id:record.active_view_set_id.clone(),
            body:crate::browser_session::SavedSurfaceRequestBody::Particular { tabs:proofs.iter().map(|proof|proof.receipt.clone()).collect() },
        };
        let admission=SavedSurfaceAdmission::particular(session.principal_id.clone(),receipt,origin_project,proofs)?;
        let published = state.state_store.with_exact_seat_action_if_mixed_cut(&checked.seat(), &checked.cut(), || {
        ui.browser_sessions.reconcile_presentation_mount_frontier(
            &session.session_id, &producer.presentation_id, &membership.root_coordinate,
            state.node_policy.generation_digest(), ingress.next_mount_id(),
        ).map_err(|error| HandlerError::Conflict(error.to_string()))?;
        ui.browser_sessions.publish_saved_surface(&session.session_id,&producer.presentation_id,&req.creation_request_id,
            &membership.root_coordinate,origin_candidate,candidates,&admission,
            &limits,state.node_policy.generation_digest(),
            |surface,origin,tabs| {
                let retained=surface.saved_resume.as_ref().ok_or(crate::browser_session::AttachmentStoreError::PresentationInvalid)?;
                let selection=retained.particular_selection().ok_or(crate::browser_session::AttachmentStoreError::PresentationInvalid)?;
                let result=json!({"particular_surface":retained.public_descriptor(),"particular_selection":selection,
                    "ui_transition":{"kind":"resume_particular_surface","presentation_id":producer.presentation_id,
                        "surface":surface.public_descriptor(),"attachment":origin.public_descriptor(bounds),
                        "tab_attachments":tabs.iter().map(|attachment|attachment.public_descriptor(bounds)).collect::<Vec<_>>(),
                        "creation_request_id":req.creation_request_id}});
                validate_completed_admission_size(&result,&producer,&req.creation_request_id,bounds.max_request_bytes,append_limit)?;
                admitted_result=Some(result);Ok(())
            }).map_err(|error| anyhow::Error::from(HandlerError::Conflict(error.to_string())))
            })?;
        if published.is_none() {
            return Err(HandlerError::Conflict("seat action anchor changed before publication".into()).into());
        }
        Ok(())
    })?;
    admitted_result.ok_or_else(|| {
        HandlerError::Internal("saved Surface publication result missing".into()).into()
    })
}

fn require_particular_surface_revisions(
    config: &RyeosConfigFile,
    req: &ResumeParticularSurfaceRequest,
) -> Result<()> {
    if config.particular_surface_library_revision != req.expected_revision {
        return Err(
            HandlerError::Conflict("particular Surface library revision changed".into()).into(),
        );
    }
    if config.particular_view_set_library_revision != req.view_set_expected_revision {
        return Err(
            HandlerError::Conflict("particular view-set library revision changed".into()).into(),
        );
    }
    Ok(())
}

pub async fn handle_projects_list(
    _params: Value,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value> {
    let caller = require_seat_caller(&ctx, &state)?;
    let retained_project = caller
        .project_query_identity()?
        .map(|path| path.to_string_lossy().into_owned());
    let current_project = retained_project.as_deref();
    let store = resolve_principal_store(&ctx, &state)?;
    let projects = load_projects(&store, &state)?;
    let mut rows = projects.projects;
    if let Some(current) = current_project
        && !rows
            .iter()
            .any(|project| same_existing_dir(current, &project.root))
    {
        let root = PathBuf::from(current);
        rows.insert(
            0,
            ProjectEntry {
                project_key: "current".to_string(),
                name: inferred_project_name(&root),
                root: current.to_string(),
                added_at: String::new(),
                tags: Vec::new(),
            },
        );
    }
    Ok(json!({
        "version": projects.version,
        "projects": rows.into_iter().map(|project| {
            let registered = project.project_key != "current";
            project_view(project, current_project, registered)
        }).collect::<Vec<_>>()
    }))
}

pub async fn handle_projects_add(
    params: Value,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value> {
    let caller = require_seat_caller(&ctx, &state)?;
    crate::seat_auth::require_local_operator_seat(&caller, &ctx, &state)?;
    let req: AddProjectRequest = parse_request(params)?;
    let root = canonical_project_root(&req.root, &state.config.app_root)?;
    let root_text = root.display().to_string();
    // The row is the registered checkout: a folder no node registration holds
    // is refused, and the row is named by the registration's identity and
    // checkout id.
    let project_key = registry_rows::key_for_registered_checkout(&state, &root)?;
    let store = locked_principal_store(&ctx, &state).await?;
    let mut projects = load_projects(&store, &state)?;

    if let Some(existing) = projects
        .projects
        .iter_mut()
        .find(|p| p.project_key == project_key)
    {
        if let Some(name) = req.name.filter(|s| !s.trim().is_empty()) {
            existing.name = name;
        }
        if let Some(tags) = req.tags {
            existing.tags = tags;
        }
        let entry = existing.clone();
        store.write_projects(&projects)?;
        return Ok(
            json!({ "project": project_view(entry, Some(&root_text), true), "created": false }),
        );
    }

    let entry = ProjectEntry {
        project_key,
        name: req
            .name
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| inferred_project_name(&root)),
        root: root_text.clone(),
        added_at: lillux::time::iso8601_now(),
        tags: req.tags.unwrap_or_default(),
    };
    projects.projects.push(entry.clone());
    projects.projects.sort_by(|a, b| a.name.cmp(&b.name));
    store.write_projects(&projects)?;

    Ok(json!({ "project": project_view(entry, Some(&root_text), true), "created": true }))
}

pub async fn handle_projects_forget(
    params: Value,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value> {
    require_seat_caller(&ctx, &state)?;
    let req: ForgetProjectRequest = parse_request(params)?;
    let project_key = req.project_key.as_deref().ok_or_else(|| {
        HandlerError::BadRequest("registered project_key is required for project forget".into())
    })?;

    let store = locked_principal_store(&ctx, &state).await?;
    let mut projects = load_projects(&store, &state)?;
    if !projects
        .projects
        .iter()
        .any(|project| project.project_key == project_key)
    {
        return Ok(json!({"removed": 0}));
    }
    let principal_id = retained_principal_id(&state)?;
    if get_ui_state(&state)
        .ok_or_else(|| HandlerError::Internal("UiState not set".into()))?
        .browser_sessions
        .has_retained_attachment_for_project(&principal_id, project_key)
    {
        return Err(HandlerError::Structured {
            code: "project_in_use".into(),
            status: 409,
            body: json!({"code":"project_in_use","project_key":project_key}),
        }
        .into());
    }
    let before = projects.projects.len();
    projects
        .projects
        .retain(|project| project.project_key != project_key);
    let removed = before - projects.projects.len();
    store.write_projects(&projects)?;

    let mut recent = store.load_recent()?;
    recent.recent_projects.retain(|r| {
        projects
            .projects
            .iter()
            .any(|project| project.project_key == r.project_key)
    });
    store.write_recent(&recent)?;

    Ok(json!({ "removed": removed }))
}

pub async fn handle_projects_resolve(
    params: Value,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value> {
    require_seat_caller(&ctx, &state)?;
    let req: ResolveProjectRequest = parse_request(params)?;
    let store = resolve_principal_store(&ctx, &state)?;
    let projects = load_projects(&store, &state)?;
    let project = projects
        .projects
        .into_iter()
        .find(|p| p.project_key == req.project_key)
        .ok_or(HandlerError::NotFound)?;
    Ok(json!({ "project": project_view(project, None, true) }))
}

/// The row of one principal's own registry for `project_key`. The registry a
/// store loads is that principal's alone, so another principal's row, or an
/// id nobody registered, is absent here and opens nothing.
fn registered_project(
    projects: ProjectsFile,
    project_key: &str,
) -> std::result::Result<ProjectEntry, HandlerError> {
    projects
        .projects
        .into_iter()
        .find(|entry| entry.project_key == project_key)
        .ok_or(HandlerError::NotFound)
}

pub async fn handle_projects_open(
    params: Value,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value> {
    require_seat_caller(&ctx, &state)?;
    let req: OpenProjectRequest = parse_request(params)?;
    if !matches!(
        &req.placement,
        ryeos_client_base::surface::opening::SurfaceOpenPlacement::NewSurface
    ) {
        return Err(HandlerError::BadRequest(
            "registered-project opening requires new_surface placement".into(),
        )
        .into());
    }
    let surface_ref = match &req.selection {
        ryeos_client_base::surface::opening::SurfaceOpenSelection::Authored { surface_ref } => {
            surface_ref.clone()
        }
        ryeos_client_base::surface::opening::SurfaceOpenSelection::Reusable { .. }
        | ryeos_client_base::surface::opening::SurfaceOpenSelection::Composed(_) => {
            return Err(HandlerError::BadRequest("registered-project opening requires an authored Surface; reusable Surfaces use their retained origins".into()).into());
        }
    };
    ryeos_client_base::surface::opening::SurfaceOpenRequest {
        creation_request_id: req.creation_request_id.clone(),
        selection: req.selection.clone(),
        placement: req.placement.clone(),
    }
    .validate()
    .map_err(HandlerError::BadRequest)?;
    if uuid::Uuid::parse_str(&req.creation_request_id)
        .ok()
        .map(|value| value.to_string())
        .as_deref()
        != Some(req.creation_request_id.as_str())
    {
        return Err(HandlerError::BadRequest(
            "creation_request_id must be a canonical UUID".into(),
        )
        .into());
    }
    let (session, origin) = crate::seat_auth::require_compiled_ui_session(&ctx, &state)?;
    let producer = crate::seat_auth::require_compiled_ui_producer()?;
    let ui =
        get_ui_state(&state).ok_or_else(|| HandlerError::Internal("UiState not set".into()))?;
    let membership = ui
        .browser_sessions
        .require_presentation(
            &session.session_id,
            &producer.presentation_id,
            Some(&producer.thread_id),
            None,
            state.node_policy.generation_digest(),
        )
        .map_err(|error| HandlerError::Forbidden(error.to_string()))?;
    // The dispatch attachment must itself belong to this exact presentation.
    ui.browser_sessions
        .require_presentation_attachment(
            &session.session_id,
            &producer.presentation_id,
            &origin.coordinate(),
            state.node_policy.generation_digest(),
        )
        .map_err(|error| HandlerError::Forbidden(error.to_string()))?;
    let root_attachment = ui
        .browser_sessions
        .resolve_attachment(&session.session_id, &membership.root_coordinate)
        .map_err(|error| HandlerError::Forbidden(error.to_string()))?;
    let project = {
        let store = locked_principal_store(&ctx, &state).await?;
        registered_project(load_projects(&store, &state)?, &req.project_key)?
    };
    let canonical = canonical_project_root(&project.root, &state.config.app_root)?;
    let root = canonical.display().to_string();
    let project_authority = Arc::new(
        lillux::PinnedDirectory::open(&canonical)?
            .context("selected UI project root disappeared")?,
    );
    let compile_context = HandlerContext::new(
        session.principal_id.clone(),
        session.granted_caps.clone(),
        true,
    );
    let compile_request = super::ui_launch_mint::Request {
        ui_binding_contract_revision: crate::UI_BINDING_CONTRACT_REVISION.into(),
        root_ref: surface_ref,
        project_path: Some(root.clone()),
        user_principal_id: None,
        scopes: None,
    };
    let (compiled_binding, presentation) = super::ui_launch_mint::compile_session_binding(
        &compile_request,
        &compile_context,
        &state,
        Some(project_authority.as_ref()),
    )?;
    // Registry -> seat-transition -> session-store is the one publication order.
    // Retain the registry gate through the atomic membership/attachment commit.
    let store = locked_principal_store(&ctx, &state).await?;
    if !load_projects(&store, &state)?
        .projects
        .into_iter()
        .any(|entry| entry.project_key == project.project_key && entry.root == project.root)
    {
        return Err(
            HandlerError::Conflict("project registration changed during open".into()).into(),
        );
    }
    project_authority.ensure_path_binding()?;
    let admission = RegisteredProjectSurfaceAdmission {
        principal_id: session.principal_id.clone(),
        project_key: project.project_key.clone(),
        root: root.clone(),
        authority: project_authority.clone(),
    };
    let limits = crate::browser_session::PresentationLimits::from_policy(
        state
            .node_policy
            .require::<ryeos_node_runtime::node_policy::sections::ui_browser_sessions::UiBrowserSessionPolicy>(
            )?,
    )?;
    let request_bounds = super::ui_launch_mint::binding_request_bounds(&state)?;
    let append_limit = completed_admission_append_limit(&state)?;
    let mut admitted_result = None;
    let mut journal_failure: Option<HandlerError> = None;
    let root_resolution = root_attachment
        .project_authority
        .as_ref()
        .map(|authority| authority.descriptor_path())
        .transpose()?;
    let project_resolution = project_authority.descriptor_path()?;
    let ingress =
        super::ui_seat::read_completed_seat_ingress(state.clone(), &session, &producer).await?;
    let _publication = {
        let _transition = ui
            .lock_seat_transition()
            .map_err(|_| HandlerError::Internal("seat transition lock poisoned".into()))?;
        let checked = ingress.admit_ingress(&state, &session, &producer)?;
        ui.browser_sessions
            .require_presentation_attachment(
                &session.session_id,
                &producer.presentation_id,
                &origin.coordinate(),
                state.node_policy.generation_digest(),
            )
            .map_err(|error| HandlerError::Forbidden(error.to_string()))?;
        state
            .engine
            .with_checked_bundle_generation(|generation| -> Result<_> {
                let current = generation.request_engine_generation_identity();
                if current
                    != root_attachment
                        .compiled_binding
                        .binding
                        .request_engine_generation_identity
                    || current != compiled_binding.binding.request_engine_generation_identity
                {
                    return Err(HandlerError::Conflict(
                        "UI engine generation changed during project Surface admission".into(),
                    )
                    .into());
                }
                super::ui_launch_mint::revalidate_binding_authority(
                    generation,
                    root_attachment.compiled_binding.as_ref(),
                    root_resolution.as_deref(),
                    root_attachment.project_authority.as_deref(),
                )?;
                super::ui_launch_mint::revalidate_binding_authority(
                    generation,
                    &compiled_binding,
                    Some(project_resolution.as_path()),
                    Some(project_authority.as_ref()),
                )?;
                let seat_project = crate::seat_project::resolve_for_binding(
                    &state,
                    &compiled_binding,
                )?;
                // The identity the node's registry holds for this root, which
                // the journal row names the project by in place of the path.
                let registered = ryeos_app::live_project_path::registered_identity_for_checkout(
                    &state,
                    std::path::Path::new(&root),
                );
                let published = state.state_store.with_exact_seat_action_if_mixed_cut(&checked.seat(), &checked.cut(), || {
                ui.browser_sessions.reconcile_presentation_mount_frontier(
                    &session.session_id, &producer.presentation_id, &membership.root_coordinate,
                    state.node_policy.generation_digest(), ingress.next_mount_id(),
                ).map_err(|error| HandlerError::Conflict(error.to_string()))?;
                ui.browser_sessions
                    .publish_registered_project_surface(
                        &session.session_id,
                        &producer.presentation_id,
                        &req.creation_request_id,
                        &membership.root_coordinate,
                        crate::browser_session::BindingAttachmentCandidate {
                            registered_project_id: Some(project.project_key.clone()),
                            compiled_binding: Arc::new(compiled_binding),
                            presentation,
                            project_authority: Some(project_authority.clone()),
                            seat_project,
                        },
                        &limits,
                        state.node_policy.generation_digest(),
                        &admission,
                        |surface, attachment| {
                            let result = json!({
                                "project":project_view(ProjectEntry {root:root.clone(),..project.clone()},Some(&root),true),
                                "ui_transition":{"kind":"open_surface","presentation_id":producer.presentation_id,
                                    "opening":{"creation_request_id":req.creation_request_id,"selection":req.selection,"placement":req.placement},
                                    "creation_request_id":req.creation_request_id,"tab_attachments":[],
                                    "surface":surface.public_descriptor(),"attachment":attachment.public_descriptor(request_bounds)}
                            });
                            validate_completed_admission_size(&result,&producer,&req.creation_request_id,
                                request_bounds.max_request_bytes,append_limit.min(request_bounds.max_seat_append_bytes))?;
                            // The node's own record, written before the grant is
                            // observable: a node that cannot journal it admits
                            // nothing. The seat rows are producer-authored and
                            // do not stand in for it.
                            let attachment_id = attachment.coordinate().binding_attachment_id;
                            if let Err(error) = ryeos_node::node_journal::NodeJournal::for_app_root(
                                &state.config.app_root,
                                (*state.identity).clone(),
                            )
                            .record_project_attachment_opened(
                                &ryeos_node::node_journal::ProjectAttachmentFacts {
                                    principal: session.principal_id.as_str(),
                                    local_id: &project.project_key,
                                    root: &root,
                                    project: registered
                                        .as_ref()
                                        .map(ToString::to_string)
                                        .as_deref(),
                                    session_id: &session.session_id,
                                    presentation_id: &producer.presentation_id,
                                    requesting_attachment_id: &origin
                                        .coordinate()
                                        .binding_attachment_id,
                                    attachment_id: &attachment_id,
                                    creation_request_id: &req.creation_request_id,
                                },
                            ) {
                                journal_failure = Some(journal_write_refusal(&error));
                                return Err(crate::browser_session::AttachmentStoreError::PresentationInvalid);
                            }
                            admitted_result = Some(result);
                            Ok(())
                        },
                    )
                    .map_err(|error| match journal_failure.take() {
                        Some(refusal) => anyhow::Error::from(refusal),
                        None => anyhow::Error::from(HandlerError::Conflict(error.to_string())),
                    })
                    })?;
                published.ok_or_else(|| anyhow::Error::from(HandlerError::Conflict("seat action anchor changed before publication".into())))
            })?
    };
    // Recent metadata cannot undo an already committed admission.
    if let Err(error) = store.touch_recent_project(&project.project_key) {
        tracing::warn!(error = %format!("{error:#}"), project_key = %project.project_key, "Surface admitted but recent project history was not updated");
    }
    admitted_result
        .ok_or_else(|| HandlerError::Internal("Surface publication result missing".into()).into())
}

/// Resume one durable particular view set without reviving any prior session
/// authority. Stable project/work identities are resolved again; a project
/// context receives a newly admitted Surface; projectless work compiles that
/// Surface explicitly without project authority, never on the invoking root.
pub async fn handle_particular_view_set_resume(
    params: Value,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value> {
    let caller = require_seat_caller(&ctx, &state)?;
    let req: ResumeParticularViewSetRequest = parse_request(params)?;
    if uuid::Uuid::parse_str(&req.creation_request_id)
        .ok()
        .map(|id| id.to_string())
        .as_deref()
        != Some(req.creation_request_id.as_str())
    {
        return Err(HandlerError::BadRequest(
            "creation_request_id must be a canonical UUID".into(),
        )
        .into());
    }
    let (session, origin) = crate::seat_auth::require_compiled_ui_session(&ctx, &state)?;
    let producer = crate::seat_auth::require_compiled_ui_producer()?;
    let ui =
        get_ui_state(&state).ok_or_else(|| HandlerError::Internal("UiState not set".into()))?;
    let membership = ui
        .browser_sessions
        .require_presentation(
            &session.session_id,
            &producer.presentation_id,
            Some(&producer.thread_id),
            None,
            state.node_policy.generation_digest(),
        )
        .map_err(|error| HandlerError::Forbidden(error.to_string()))?;
    ui.browser_sessions
        .require_presentation_attachment(
            &session.session_id,
            &producer.presentation_id,
            &origin.coordinate(),
            state.node_policy.generation_digest(),
        )
        .map_err(|error| HandlerError::Forbidden(error.to_string()))?;
    let root_attachment = ui
        .browser_sessions
        .resolve_attachment(&session.session_id, &membership.root_coordinate)
        .map_err(|error| HandlerError::Forbidden(error.to_string()))?;
    let (resume, project) = {
        let store = locked_principal_store(&ctx, &state).await?;
        let config = store.load_ui_config()?;
        if config.particular_view_set_library_revision != req.expected_revision {
            return Err(HandlerError::Conflict(
                "particular-view-set library revision changed".into(),
            )
            .into());
        }
        let resume = config
            .particular_view_sets
            .into_iter()
            .find(|entry| entry.id == req.id)
            .ok_or(HandlerError::NotFound)?;
        validate_particular_view_set_resumes(std::slice::from_ref(&resume))
            .map_err(HandlerError::BadRequest)?;
        if req.surface_ref != resume.context.surface_ref {
            return Err(HandlerError::Conflict(
                "requested Surface differs from the saved logical Surface".into(),
            )
            .into());
        }
        let projects = load_projects(&store, &state)?;
        let project = resume
            .context
            .project
            .as_ref()
            .map(|project| {
                projects
                    .projects
                    .into_iter()
                    .find(|entry| entry.project_key == project.project_key)
                    .ok_or(HandlerError::NotFound)
            })
            .transpose()?;
        (resume, project)
    };
    let canonical_project = project
        .as_ref()
        .map(|project| canonical_project_root(&project.root, &state.config.app_root))
        .transpose()?;
    let project_authority = canonical_project
        .as_ref()
        .map(|canonical| {
            lillux::PinnedDirectory::open(canonical)
                .and_then(|directory| directory.context("particular project disappeared"))
                .map(Arc::new)
        })
        .transpose()?;
    let resolved_work = resume
        .context
        .work
        .as_ref()
        .map(|work| {
            resolve_particular_work(
                &state,
                &caller,
                canonical_project.as_deref(),
                &work.chain_root_id,
            )
            .and_then(|value| serde_json::from_value(value).map_err(Into::into))
        })
        .transpose()?;
    let resolved = ryeos_client_base::surface::view_sets::ResolvedParticularViewSet {
        id: resume.id.clone(),
        name: resume.name.clone(),
        composition: resume.composition.clone(),
        relationships: resume.relationships.clone(),
        resolved_selection_work: resolved_work,
    };
    use sha2::{Digest, Sha256};
    let receipt = crate::browser_session::ParticularSurfaceReceipt {
        saved_id: resume.id.clone(),
        library_revision: req.expected_revision,
        record_digest: format!(
            "{:x}",
            Sha256::digest(lillux::canonical_json_bytes_bounded(&resume, usize::MAX)?)
        ),
        surface_ref: req.surface_ref.clone(),
        registered_project_id: project.as_ref().map(|project| project.project_key.clone()),
        resolved,
    };
    let bounds = super::ui_launch_mint::binding_request_bounds(&state)?;
    let append_limit = completed_admission_append_limit(&state)?;
    let mut admitted_result = None;
    if serde_json::to_vec(&receipt)?.len() > usize::try_from(bounds.max_request_bytes)? {
        return Err(HandlerError::BadRequest(
            "particular resume receipt exceeds current request bounds".into(),
        )
        .into());
    }
    let compile_request = super::ui_launch_mint::Request {
        ui_binding_contract_revision: crate::UI_BINDING_CONTRACT_REVISION.into(),
        root_ref: req.surface_ref,
        project_path: canonical_project
            .as_ref()
            .map(|root| root.display().to_string()),
        user_principal_id: None,
        scopes: None,
    };
    let compile_context = HandlerContext::new(
        session.principal_id.clone(),
        session.granted_caps.clone(),
        true,
    );
    let (binding, presentation) = super::ui_launch_mint::compile_session_binding(
        &compile_request,
        &compile_context,
        &state,
        project_authority.as_deref(),
    )?;
    if resume.relationships.iter().any(|relationship| {
        matches!(
            relationship.source,
            ryeos_client_base::surface::view_sets::SavedViewSelectionSource::FollowSet { .. }
        )
    }) {
        return Err(HandlerError::Conflict("particular resume cannot prove a saved-set follower until retained composition admission is available".into()).into());
    }
    fn admitted_layout(
        root: &ryeos_client_base::surface::view_sets::LayoutSeedSpec,
        views: &std::collections::BTreeMap<String, ryeos_api::surface_views::EmbeddedViewIdentity>,
    ) -> bool {
        use ryeos_client_base::surface::view_sets::LayoutSeedSpec;
        match root {
            LayoutSeedSpec::Group { views: refs, .. } => refs.iter().all(|reference| {
                matches!(
                    views.get(&reference.0),
                    Some(ryeos_api::surface_views::EmbeddedViewIdentity::Resolved { .. })
                )
            }),
            LayoutSeedSpec::Split { first, second, .. } => {
                admitted_layout(first, views) && admitted_layout(second, views)
            }
        }
    }
    if resume
        .composition
        .root
        .as_ref()
        .is_some_and(|root| !admitted_layout(root, &binding.binding.views))
    {
        return Err(HandlerError::Forbidden(
            "particular composition contains a View outside the selected Surface binding".into(),
        )
        .into());
    }
    fn layout_refs(
        root: &ryeos_client_base::surface::view_sets::LayoutSeedSpec,
        refs: &mut Vec<String>,
    ) {
        use ryeos_client_base::surface::view_sets::LayoutSeedSpec;
        match root {
            LayoutSeedSpec::Group { views, .. } => {
                refs.extend(views.iter().map(|view| view.0.clone()))
            }
            LayoutSeedSpec::Split { first, second, .. } => {
                layout_refs(first, refs);
                layout_refs(second, refs);
            }
        }
    }
    let mut refs = Vec::new();
    if let Some(root) = &resume.composition.root {
        layout_refs(root, &mut refs);
    }
    let parsed_views = ryeos_client_base::ui::content::views_from_surface(Some(
        &json!({"views":presentation.views}),
    ));
    for relationship in &resume.relationships {
        use ryeos_client_base::surface::view_sets::{SavedViewMountRef, SavedViewSelectionSource};
        let SavedViewMountRef::Tile { index } = &relationship.mount;
        let view = refs
            .get(*index)
            .and_then(|reference| parsed_views.get(reference))
            .ok_or_else(|| HandlerError::Forbidden("saved mount has no admitted View".into()))?;
        let expected = ryeos_client_base::ui::attachment::selection_dependencies(view);
        let declared = match &relationship.source {
            SavedViewSelectionSource::RequiredSubject { facets, .. } => {
                facets.iter().cloned().collect()
            }
            SavedViewSelectionSource::FollowOwnSet => continue,
            SavedViewSelectionSource::FollowSet { .. } => unreachable!("rejected before admission"),
        };
        if expected != declared {
            return Err(HandlerError::Conflict(
                "saved subject declaration differs from the current View dependencies".into(),
            )
            .into());
        }
    }
    let store = locked_principal_store(&ctx, &state).await?;
    let config = store.load_ui_config()?;
    if config.particular_view_set_library_revision != req.expected_revision
        || !config
            .particular_view_sets
            .iter()
            .any(|entry| entry == &resume)
    {
        return Err(
            HandlerError::Conflict("particular saved record changed during resume".into()).into(),
        );
    }
    if let Some(project) = &project
        && !load_projects(&store, &state)?
            .projects
            .iter()
            .any(|entry| entry.project_key == project.project_key && entry.root == project.root)
    {
        return Err(HandlerError::Conflict(
            "particular project registration changed during resume".into(),
        )
        .into());
    }
    if let Some(authority) = &project_authority {
        authority.ensure_path_binding()?;
    }
    let mut proof = ParticularSurfaceAdmission {
        principal_id: session.principal_id.clone(),
        project: match (&project, &canonical_project, &project_authority) {
            (Some(project), Some(root), Some(authority)) => {
                Some(RegisteredProjectSurfaceAdmission {
                    principal_id: session.principal_id.clone(),
                    project_key: project.project_key.clone(),
                    root: root.display().to_string(),
                    authority: authority.clone(),
                })
            }
            (None, None, None) => None,
            _ => {
                return Err(
                    HandlerError::Internal("particular project authority mismatch".into()).into(),
                );
            }
        },
        receipt,
        max_receipt_bytes: usize::try_from(bounds.max_request_bytes)?,
    };
    let root_resolution = root_attachment
        .project_authority
        .as_ref()
        .map(|authority| authority.descriptor_path())
        .transpose()?;
    let project_resolution = project_authority
        .as_ref()
        .map(|authority| authority.descriptor_path())
        .transpose()?;
    let ingress =
        super::ui_seat::read_completed_seat_ingress(state.clone(), &session, &producer).await?;
    let limits = crate::browser_session::PresentationLimits::from_policy(
        state
            .node_policy
            .require::<ryeos_node_runtime::node_policy::sections::ui_browser_sessions::UiBrowserSessionPolicy>(
            )?,
    )?;
    let _publication = {
        let _transition = ui
            .lock_seat_transition()
            .map_err(|_| HandlerError::Internal("seat transition lock poisoned".into()))?;
        let checked = ingress.admit_ingress(&state, &session, &producer)?;
        ui.browser_sessions
            .require_presentation_attachment(
                &session.session_id,
                &producer.presentation_id,
                &origin.coordinate(),
                state.node_policy.generation_digest(),
            )
            .map_err(|error| HandlerError::Forbidden(error.to_string()))?;
        proof.receipt.resolved.resolved_selection_work = resume
            .context
            .work
            .as_ref()
            .map(|work| {
                resolve_particular_work(
                    &state,
                    &caller,
                    canonical_project.as_deref(),
                    &work.chain_root_id,
                )
                .and_then(|value| serde_json::from_value(value).map_err(Into::into))
            })
            .transpose()?;
        state
            .engine
            .with_checked_bundle_generation(|generation| -> Result<_> {
                let current = generation.request_engine_generation_identity();
                if current
                    != root_attachment
                        .compiled_binding
                        .binding
                        .request_engine_generation_identity
                    || current != binding.binding.request_engine_generation_identity
                {
                    return Err(HandlerError::Conflict(
                        "UI engine generation changed during particular resume".into(),
                    )
                    .into());
                }
                super::ui_launch_mint::revalidate_binding_authority(
                    generation,
                    root_attachment.compiled_binding.as_ref(),
                    root_resolution.as_deref(),
                    root_attachment.project_authority.as_deref(),
                )?;
                super::ui_launch_mint::revalidate_binding_authority(
                    generation,
                    &binding,
                    project_resolution.as_deref(),
                    project_authority.as_deref(),
                )?;
                let seat_project = crate::seat_project::resolve_for_binding(
                    &state,
                    &binding,
                )?;
                let published = state.state_store.with_exact_seat_action_if_mixed_cut(&checked.seat(), &checked.cut(), || {
                ui.browser_sessions.reconcile_presentation_mount_frontier(
                    &session.session_id, &producer.presentation_id, &membership.root_coordinate,
                    state.node_policy.generation_digest(), ingress.next_mount_id(),
                ).map_err(|error| HandlerError::Conflict(error.to_string()))?;
                ui.browser_sessions
                    .publish_particular_surface(
                        &session.session_id,
                        &producer.presentation_id,
                        &req.creation_request_id,
                        &membership.root_coordinate,
                        crate::browser_session::BindingAttachmentCandidate {
                            registered_project_id: project
                                .as_ref()
                                .map(|project| project.project_key.clone()),
                            compiled_binding: Arc::new(binding),
                            presentation,
                            project_authority: project_authority.clone(),
                            seat_project,
                        },
                        &limits,
                        state.node_policy.generation_digest(),
                        &proof,
                        |surface, attachment| {
                            let retained = surface.particular_resume.as_ref()
                                .ok_or(crate::browser_session::AttachmentStoreError::PresentationInvalid)?;
                            let result = json!({"particular_view_set":retained.resolved,
                                "particular_selection":retained.particular_selection(),
                                "ui_transition":{"kind":"resume_particular_view_set","presentation_id":producer.presentation_id,
                                    "surface":surface.public_descriptor(),"attachment":attachment.public_descriptor(bounds),
                                    "creation_request_id":req.creation_request_id}});
                            validate_completed_admission_size(&result,&producer,&req.creation_request_id,
                                bounds.max_request_bytes,append_limit.min(bounds.max_seat_append_bytes))?;
                            admitted_result = Some(result);
                            Ok(())
                        },
                    )
                    .map_err(|error| anyhow::Error::from(HandlerError::Conflict(error.to_string())))
                    })?;
                published.ok_or_else(|| anyhow::Error::from(HandlerError::Conflict("seat action anchor changed before publication".into())))
            })?
    };
    admitted_result.ok_or_else(|| {
        HandlerError::Internal("particular publication result missing".into()).into()
    })
}

fn resolve_particular_work(
    state: &AppState,
    caller: &crate::seat_auth::SeatCaller,
    project_root: Option<&Path>,
    chain_root_id: &str,
) -> Result<Value> {
    let identity = caller.require_identity(state)?;
    let lineage = state.threads.continuation_lineage(chain_root_id)?;
    let root = lineage.first().ok_or(HandlerError::NotFound)?;
    let head = lineage.last().ok_or(HandlerError::NotFound)?;
    // A seat is the UI's own session thread, never particular work.
    if root.thread.thread_id != chain_root_id
        || root.thread.kind == crate::handlers::ui_seat::seat_kind(state)?
    {
        return Err(HandlerError::NotFound.into());
    }
    for placement in &lineage {
        // Particular work is the caller's when every placement of the chain
        // is owned by the identity the caller acts for.
        if placement.thread.chain_root_id != chain_root_id
            || ryeos_app::record_owner::thread_owner(
                state,
                chain_root_id,
                &placement.thread.thread_id,
            )?
            .as_ref()
                != Some(&identity)
        {
            return Err(HandlerError::NotFound.into());
        }
        match (project_root, placement.thread.project_root.as_deref()) {
            (Some(expected), Some(actual))
                if same_existing_dir(expected.to_string_lossy().as_ref(), actual) => {}
            (None, None) => {}
            _ => return Err(HandlerError::NotFound.into()),
        }
    }
    Ok(json!({
        "thread": head.thread.thread_id,
        "chain_root": chain_root_id,
    }))
}

pub async fn handle_recent_touch(
    params: Value,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value> {
    require_seat_caller(&ctx, &state)?;
    let req: TouchRecentRequest = parse_request(params)?;
    let store = locked_principal_store(&ctx, &state).await?;
    let projects = load_projects(&store, &state)?;
    if !projects
        .projects
        .iter()
        .any(|p| p.project_key == req.project_key)
    {
        return Err(HandlerError::NotFound.into());
    }

    let recent = store.touch_recent_project(&req.project_key)?;
    Ok(json!({ "recent": recent.recent_projects }))
}

pub async fn handle_recent_list(
    _params: Value,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value> {
    require_seat_caller(&ctx, &state)?;
    let store = resolve_principal_store(&ctx, &state)?;
    let recent = store.load_recent()?;
    Ok(json!(recent))
}

/// The catalogue for the calling session: each theme's palette, and for the
/// themes the stored preference may draw, their Surface grounds resolved
/// through the picture index and granted to this session. A caller that is
/// not a browser session (an operator client) is granted nothing and gets no
/// grounds.
fn theme_catalogue_for(
    ctx: &HandlerContext,
    state: &AppState,
    installed: &crate::themes::InstalledThemes,
    stored: &str,
) -> Result<ryeos_client_base::theme_preference::ThemeCatalogue> {
    let Ok((session, _attachment)) = crate::seat_auth::require_compiled_ui_session(ctx, state)
    else {
        return Ok(crate::themes::build_catalogue(installed, stored, None));
    };
    let ui = crate::state::get_ui_state(state)
        .ok_or_else(|| HandlerError::Internal("UiState not set".into()))?;
    let index = ui.art_index.index_for(&state.engine);
    let max_grants = state
        .node_policy
        .require::<ryeos_node_runtime::node_policy::sections::ui_browser_sessions::UiBrowserSessionPolicy>()?
        .max_art_grants as usize;
    let sessions = ui.browser_sessions.clone();
    let session_id = session.session_id;
    let mut grant = move |sha256: &str| sessions.grant_art(&session_id, sha256, max_grants);
    Ok(crate::themes::build_catalogue(
        installed,
        stored,
        Some(crate::themes::GroundGrants {
            index: &index,
            grant: &mut grant,
        }),
    ))
}

pub async fn handle_config_get(
    _params: Value,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value> {
    require_seat_caller(&ctx, &state)?;
    let store = resolve_principal_store(&ctx, &state)?;
    let mut config = store.load_ui_config()?;
    let registered_project_id = crate::seat_auth::compiled_ui_attachment()
        .and_then(|attachment| attachment.registered_project_id.clone());
    // A stored theme that names no installed theme reads as `system`, with a
    // warning, exactly as a malformed one does.
    let installed = crate::themes::load_installed(&state)?;
    if !installed.allows(&config.theme) {
        tracing::warn!(
            stored = %config.theme,
            "stored theme names no installed theme and reads as system; change the theme in the UI"
        );
        config.theme = ryeos_client_base::theme_preference::SYSTEM.to_string();
    }
    let catalogue = theme_catalogue_for(&ctx, &state, &installed, &config.theme)?;
    let mut response = json!(config);
    response["theme_catalogue"] = json!(catalogue);
    // Each ordinary selection row carries the revision actually observed by
    // this source and its saved logical Surface. Neither is ambient authority.
    if let Some(rows) = response["particular_view_sets"].as_array_mut() {
        for row in rows {
            row["expected_revision"] = json!(config.particular_view_set_library_revision);
            row["surface_ref"] = row["context"]["surface_ref"].clone();
        }
    }
    if let Some(rows) = response["particular_surfaces"].as_array_mut() {
        for row in rows {
            row["expected_revision"] = json!(config.particular_surface_library_revision);
            row["view_set_expected_revision"] = json!(config.particular_view_set_library_revision);
        }
    }
    if let Some(rows) = response["reusable_surfaces"].as_array_mut() {
        for row in rows {
            row["expected_revision"] = json!(config.reusable_surface_library_revision);
            // Missing fresh subjects intentionally reopen as unresolved; this
            // source projection neither restores old values nor grants access.
            row["fresh_subjects"] = json!({});
        }
    }
    // Response-only row for the ordinary sections renderer. The durable file
    // remains the bounded config contract, with no duplicated library state.
    response["view_set_save_context"] = json!([{
        "label": "Save current view set",
        "description": "Uses the current set name; rename it to save another composition",
        "context": {
            "expected_revision": config.view_set_library_revision,
            "saved_view_sets": config.saved_view_sets
        }
    }]);
    response["particular_view_set_save_context"] = json!([{
        "label": "Retain this particular view set",
        "description": "Stores stable project and logical-work references; authority and live placement are resolved again on resume",
        "context": {
            "expected_revision": config.particular_view_set_library_revision,
            "particular_view_sets": config.particular_view_sets,
            "project_local_id": registered_project_id
        }
    }]);
    response["reusable_surface_save_context"] = json!([{
        "label": "Save current Surface",
        "description": "Captures its ordered tabs and original logical origin; subjects are supplied afresh when reused",
        "context": {
            "expected_revision": config.reusable_surface_library_revision,
            "reusable_surfaces": config.reusable_surfaces
        }
    }]);
    response["particular_surface_save_context"] = json!([{
        "label": "Retain current Surface",
        "description": "Atomically retains all ordered particular tabs with their independent logical subjects",
        "context": {
            "expected_revision": config.particular_surface_library_revision,
            "particular_surfaces": config.particular_surfaces,
            "view_set_expected_revision": config.particular_view_set_library_revision,
            "particular_view_sets": config.particular_view_sets
        }
    }]);
    Ok(response)
}

pub async fn handle_config_update(
    params: Value,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value> {
    require_seat_caller(&ctx, &state)?;
    let req: UpdateConfigRequest = parse_request(params)?;
    if let Some(theme) = req.theme.as_deref() {
        let installed = crate::themes::load_installed(&state)?;
        if !installed.allows(theme) {
            return Err(HandlerError::BadRequest(format!(
                "invalid theme value '{theme}'; expected `system` or an installed theme: {}",
                installed
                    .themes
                    .iter()
                    .map(|theme| theme.theme_ref.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ))
            .into());
        }
    }
    let store = locked_principal_store(&ctx, &state).await?;
    let mut config = store.load_ui_config()?;
    apply_config_update(&mut config, req)?;
    store.write_ui_config(&config)?;
    Ok(json!(config))
}

fn apply_config_update(config: &mut RyeosConfigFile, req: UpdateConfigRequest) -> Result<()> {
    // Validate the complete proposed file before replacing any library. This
    // includes references to particular sets updated in the same transaction,
    // and checked revision increments across independent namespaces.
    let mut staged = config.clone();
    apply_config_update_staged(&mut staged, req)?;
    *config = staged;
    Ok(())
}

fn apply_config_update_staged(
    config: &mut RyeosConfigFile,
    req: UpdateConfigRequest,
) -> Result<()> {
    if let Some(landing_view) = req.landing_view.as_deref() {
        validate_choice("landing_view", landing_view, &["projects"])?;
    }
    if let Some(update) = &req.view_set_library {
        validate_saved_view_set_templates(&update.saved_view_sets)
            .map_err(HandlerError::BadRequest)?;
        if update.expected_revision != config.view_set_library_revision {
            return Err(HandlerError::Conflict(format!(
                "view-set library revision advanced: expected {}, current {}",
                update.expected_revision, config.view_set_library_revision
            ))
            .into());
        }
    }
    if let Some(update) = &req.particular_view_set_library {
        validate_particular_view_set_resumes(&update.particular_view_sets)
            .map_err(HandlerError::BadRequest)?;
        if update.expected_revision != config.particular_view_set_library_revision {
            return Err(HandlerError::Conflict(format!(
                "particular-view-set library revision advanced: expected {}, current {}",
                update.expected_revision, config.particular_view_set_library_revision
            ))
            .into());
        }
    }
    if let Some(update) = &req.reusable_surface_library
        && update.expected_revision != config.reusable_surface_library_revision
    {
        return Err(
            HandlerError::Conflict("reusable-surface library revision advanced".into()).into(),
        );
    }
    if let Some(update) = &req.particular_surface_library
        && update.expected_revision != config.particular_surface_library_revision
    {
        return Err(
            HandlerError::Conflict("particular-surface library revision advanced".into()).into(),
        );
    }
    if let Some(theme) = req.theme {
        config.theme = theme;
    }
    if let Some(landing_view) = req.landing_view {
        config.landing_view = landing_view;
    }
    if let Some(update) = req.view_set_library {
        config.view_set_library_revision = config
            .view_set_library_revision
            .checked_add(1)
            .ok_or_else(|| HandlerError::Conflict("view-set library revision exhausted".into()))?;
        config.saved_view_sets = update.saved_view_sets;
    }
    if let Some(update) = req.particular_view_set_library {
        config.particular_view_set_library_revision = config
            .particular_view_set_library_revision
            .checked_add(1)
            .ok_or_else(|| {
                HandlerError::Conflict("particular-view-set library revision exhausted".into())
            })?;
        config.particular_view_sets = update.particular_view_sets;
    }
    if let Some(update) = req.reusable_surface_library {
        config.reusable_surface_library_revision = config
            .reusable_surface_library_revision
            .checked_add(1)
            .ok_or_else(|| {
                HandlerError::Conflict("reusable-surface library revision exhausted".into())
            })?;
        config.reusable_surfaces = update.reusable_surfaces;
    }
    if let Some(update) = req.particular_surface_library {
        config.particular_surface_library_revision = config
            .particular_surface_library_revision
            .checked_add(1)
            .ok_or_else(|| {
                HandlerError::Conflict("particular-surface library revision exhausted".into())
            })?;
        config.particular_surfaces = update.particular_surfaces;
    }
    validate_ui_config(config)
}

fn canonical_project_root(root: &str, app_root: &Path) -> Result<PathBuf> {
    let path = PathBuf::from(root);
    if !path.is_absolute() {
        return Err(HandlerError::BadRequest("project root must be absolute".into()).into());
    }
    let canonical = path
        .canonicalize()
        .map_err(|e| HandlerError::BadRequest(format!("project root is not accessible: {e}")))?;
    if !canonical.is_dir() {
        return Err(HandlerError::BadRequest("project root is not a directory".into()).into());
    }
    ryeos_app::project_root_guard::refuse_node_internal_project_root_for_app(&canonical, app_root)
        .map_err(|refusal| HandlerError::Forbidden(refusal.to_string()))?;
    Ok(canonical)
}

trait RyeosPrincipalStoreExt {
    fn load_ui_config(&self) -> Result<RyeosConfigFile>;
    fn load_recent(&self) -> Result<RecentFile>;
}

impl RyeosPrincipalStoreExt for PrincipalStore {
    fn load_ui_config(&self) -> Result<RyeosConfigFile> {
        let path = self.paths().ryeos_config();
        let mut config: RyeosConfigFile = match read_present(&path)? {
            // A config that was never written reads as the default.
            None => RyeosConfigFile::default(),
            Some(raw) => match raw.get("version").and_then(serde_yaml::Value::as_u64) {
                Some(found) if found == u64::from(RYEOS_UI_CONFIG_VERSION) - 1 => {
                    keyed_by_project_key(raw)?
                }
                _ => serde_yaml::from_value(raw)?,
            },
        };
        // A stored theme that is not `system` or a theme ref (the earlier
        // palette ids, `light` and `dark`) must not take every config read
        // and update down with it. It reads as `system`, and the next config
        // update writes a valid value back. Whether a well-formed ref names an
        // installed theme is judged where the installed set is known.
        if !ryeos_client_base::theme_preference::is_preference_shape(&config.theme) {
            tracing::warn!(
                file = %path.display(),
                stored = %config.theme,
                "stored theme is not `system` or a theme ref and reads as system; set the `theme:` line in this file to `system` or an installed theme's ref, or change the theme in the UI"
            );
            config.theme = ryeos_client_base::theme_preference::SYSTEM.to_string();
        }
        validate_ui_config(&config)?;
        Ok(config)
    }

    fn load_recent(&self) -> Result<RecentFile> {
        let Some(raw) = read_present(&self.paths().ryeos_recent())? else {
            return Ok(RecentFile::default());
        };
        // Recent rows of the earlier version name projects by an id that is
        // gone with the rows it named.
        let recent: RecentFile = match raw.get("version").and_then(serde_yaml::Value::as_u64) {
            Some(found) if found < u64::from(RECENT_VERSION) => {
                let dropped: usize = raw
                    .as_mapping()
                    .into_iter()
                    .flat_map(|map| map.values())
                    .filter_map(serde_yaml::Value::as_sequence)
                    .map(Vec::len)
                    .sum();
                tracing::warn!(
                    file = "recent.yaml",
                    found,
                    dropped,
                    "recent projects keyed by the earlier id are dropped"
                );
                RecentFile::default()
            }
            _ => serde_yaml::from_value(raw)?,
        };
        ensure_version("recent.yaml", recent.version, RECENT_VERSION)?;
        Ok(recent)
    }
}

trait LockedRyeosPrincipalStoreExt {
    fn write_projects(&self, projects: &ProjectsFile) -> Result<()>;
    fn write_ui_config(&self, config: &RyeosConfigFile) -> Result<()>;
    fn write_recent(&self, recent: &RecentFile) -> Result<()>;
    fn touch_recent_project(&self, project_key: &str) -> Result<RecentFile>;
}

impl LockedRyeosPrincipalStoreExt for LockedPrincipalStore {
    fn write_projects(&self, projects: &ProjectsFile) -> Result<()> {
        ensure_version("projects.yaml", projects.version, PROJECTS_VERSION)?;
        self.write_yaml(&self.paths().projects_config(), projects)
    }

    fn write_ui_config(&self, config: &RyeosConfigFile) -> Result<()> {
        validate_ui_config(config)?;
        self.write_yaml(&self.paths().ryeos_config(), config)
    }

    fn write_recent(&self, recent: &RecentFile) -> Result<()> {
        ensure_version("recent.yaml", recent.version, RECENT_VERSION)?;
        self.write_yaml(&self.paths().ryeos_recent(), recent)
    }

    fn touch_recent_project(&self, project_key: &str) -> Result<RecentFile> {
        let mut recent = self.load_recent()?;
        recent
            .recent_projects
            .retain(|p| p.project_key != project_key);
        recent.recent_projects.insert(
            0,
            RecentProject {
                project_key: project_key.to_string(),
                opened_at: lillux::time::iso8601_now(),
            },
        );
        recent.recent_projects.truncate(50);
        self.write_recent(&recent)?;
        Ok(recent)
    }
}

/// The file's parsed content, `None` only when the path does not exist. A
/// file that exists but is empty, or holds only `null`, is refused: it is a
/// truncated write, not a file that was never written.
fn read_present(path: &std::path::Path) -> Result<Option<serde_yaml::Value>> {
    use anyhow::Context as _;
    match std::fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).with_context(|| format!("failed to stat {}", path.display()));
        }
    }
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("failed to read {}", path.display()))?;
    let value: serde_yaml::Value = serde_yaml::from_str(&text)
        .with_context(|| format!("failed to parse {}", path.display()))?;
    anyhow::ensure!(
        !value.is_null(),
        "{} exists but is empty; refusing to read it as unwritten",
        path.display()
    );
    Ok(Some(value))
}

/// Whether a stored record names a project by the earlier id of the UI's own.
fn mentions_local_id(value: &serde_yaml::Value) -> bool {
    match value {
        serde_yaml::Value::Mapping(map) => map
            .iter()
            .any(|(key, value)| key.as_str() == Some("local_id") || mentions_local_id(value)),
        serde_yaml::Value::Sequence(items) => items.iter().any(mentions_local_id),
        _ => false,
    }
}

/// A config of the version before project keys, read as the current one:
/// every saved Surface and view set that names a project by the earlier id is
/// deleted (with the surfaces that reference a deleted view set), the rest is
/// kept, and the version moves up.
fn keyed_by_project_key(mut raw: serde_yaml::Value) -> Result<RyeosConfigFile> {
    let held = |raw: &serde_yaml::Value| -> usize {
        [
            "particular_view_sets",
            "particular_surfaces",
            "reusable_surfaces",
            "saved_view_sets",
        ]
        .iter()
        .filter_map(|key| raw.get(*key).and_then(serde_yaml::Value::as_sequence))
        .map(Vec::len)
        .sum()
    };
    let before = held(&raw);
    let mut dropped_sets = std::collections::BTreeSet::new();
    if let Some(sets) = raw
        .get_mut("particular_view_sets")
        .and_then(serde_yaml::Value::as_sequence_mut)
    {
        sets.retain(|set| {
            let keep = !mentions_local_id(set);
            if !keep && let Some(id) = set.get("id").and_then(serde_yaml::Value::as_str) {
                dropped_sets.insert(id.to_owned());
            }
            keep
        });
    }
    if let Some(surfaces) = raw
        .get_mut("particular_surfaces")
        .and_then(serde_yaml::Value::as_sequence_mut)
    {
        surfaces.retain(|surface| {
            !mentions_local_id(surface)
                && !surface
                    .get("view_set_ids")
                    .and_then(serde_yaml::Value::as_sequence)
                    .is_some_and(|ids| {
                        ids.iter()
                            .filter_map(serde_yaml::Value::as_str)
                            .any(|id| dropped_sets.contains(id))
                    })
        });
    }
    for key in ["reusable_surfaces", "saved_view_sets"] {
        if let Some(items) = raw
            .get_mut(key)
            .and_then(serde_yaml::Value::as_sequence_mut)
        {
            items.retain(|item| !mentions_local_id(item));
        }
    }
    raw["version"] = serde_yaml::Value::from(RYEOS_UI_CONFIG_VERSION);
    let dropped = before - held(&raw);
    if dropped > 0 {
        tracing::warn!(
            file = "ryeos-ui.yaml",
            dropped,
            "saved Surfaces and view sets naming a project by the earlier id are dropped"
        );
    }
    Ok(serde_yaml::from_value(raw)?)
}

/// The caller's registry rows. A file of the earlier version, whose rows are
/// keyed by an id of the UI's own, reads as empty: those rows are deleted,
/// and a folder is added again once a node registration holds it. Each row's
/// root is the one its registration gives now; a row no registration holds is
/// not listed.
pub(crate) fn load_projects(store: &PrincipalStore, state: &AppState) -> Result<ProjectsFile> {
    let mut projects = read_projects(store)?;
    let registrations = registry_rows::registrations(state)?;
    projects.projects.retain_mut(|entry| {
        match registry_rows::root_of(&registrations, &entry.project_key) {
            Some(root) => {
                entry.root = root;
                true
            }
            None => false,
        }
    });
    Ok(projects)
}

/// The stored rows as written, an earlier version read as empty.
fn read_projects(store: &PrincipalStore) -> Result<ProjectsFile> {
    let Some(raw) = read_present(&store.paths().projects_config())? else {
        return Ok(ProjectsFile::default());
    };
    let version = raw
        .get("version")
        .and_then(serde_yaml::Value::as_u64)
        .map(|version| version as u32);
    let projects: ProjectsFile = match version {
        Some(found) if found < PROJECTS_VERSION => {
            let dropped = raw
                .get("projects")
                .and_then(serde_yaml::Value::as_sequence)
                .map_or(0, Vec::len);
            tracing::warn!(
                file = "projects.yaml",
                found,
                dropped,
                "the project list holds rows keyed by an earlier id; they are dropped"
            );
            ProjectsFile::default()
        }
        _ => serde_yaml::from_value(raw)?,
    };
    ensure_version("projects.yaml", projects.version, PROJECTS_VERSION)?;
    Ok(projects)
}

fn resolve_principal_store(ctx: &HandlerContext, state: &AppState) -> Result<PrincipalStore> {
    crate::seat_store::caller_store(ctx, state)
}

pub(super) async fn locked_principal_store(
    ctx: &HandlerContext,
    state: &AppState,
) -> Result<LockedPrincipalStore> {
    crate::seat_store::locked_caller_store(ctx, state).await
}

fn retained_principal_id(_state: &AppState) -> Result<String> {
    let attachment = crate::seat_auth::compiled_ui_attachment()
        .ok_or_else(|| HandlerError::Forbidden("compiled UI attachment required".into()))?;
    Ok(attachment
        .compiled_binding
        .binding
        .named_principal()
        .map_err(HandlerError::from)?
        .to_owned())
}

fn ensure_version(label: &str, found: u32, expected: u32) -> Result<()> {
    if found != expected {
        return Err(HandlerError::BadRequest(format!(
            "unsupported {label} version {found}; expected {expected}"
        ))
        .into());
    }
    Ok(())
}

fn validate_ui_config(config: &RyeosConfigFile) -> Result<()> {
    ensure_version("ryeos-ui.yaml", config.version, RYEOS_UI_CONFIG_VERSION)?;
    if !ryeos_client_base::theme_preference::is_preference_shape(&config.theme) {
        return Err(HandlerError::BadRequest(format!(
            "invalid theme value '{}'; expected `system` or a theme ref",
            config.theme
        ))
        .into());
    }
    validate_choice("landing_view", &config.landing_view, &["projects"])?;
    validate_saved_view_set_templates(&config.saved_view_sets).map_err(HandlerError::BadRequest)?;
    validate_particular_view_set_resumes(&config.particular_view_sets)
        .map_err(HandlerError::BadRequest)?;
    validate_surface_libraries(config)
}
fn validate_surface_libraries(config: &RyeosConfigFile) -> Result<()> {
    ryeos_client_base::surface::saved_surfaces::validate_saved_surface_libraries(
        &config.reusable_surfaces,
        &config.particular_surfaces,
        &config.particular_view_sets,
    )
    .map_err(HandlerError::BadRequest)?;
    // Canonical reference interpretation stays with the engine; the shared
    // data contract never grants admission from its logical origin strings.
    for origin in config
        .reusable_surfaces
        .iter()
        .map(|record| &record.origin)
        .chain(
            config
                .particular_surfaces
                .iter()
                .map(|record| &record.origin),
        )
        .chain(
            config
                .reusable_surfaces
                .iter()
                .flat_map(|record| record.tab_origins.values()),
        )
    {
        if !ryeos_engine::canonical_ref::CanonicalRef::parse(&origin.surface_ref)
            .is_ok_and(|reference| reference.kind == "surface")
        {
            return Err(HandlerError::BadRequest(
                "saved Surface origin is not a canonical Surface reference".into(),
            )
            .into());
        }
    }
    Ok(())
}

fn validate_choice(field: &str, value: &str, allowed: &[&str]) -> Result<()> {
    if allowed.contains(&value) {
        return Ok(());
    }
    Err(HandlerError::BadRequest(format!(
        "invalid {field} value '{value}'; expected one of: {}",
        allowed.join(", ")
    ))
    .into())
}

fn inferred_project_name(root: &Path) -> String {
    root.file_name()
        .and_then(|name| name.to_str())
        .filter(|name| !name.is_empty())
        .unwrap_or("project")
        .to_string()
}

fn project_view(project: ProjectEntry, current_project: Option<&str>, registered: bool) -> Value {
    let exists = Path::new(&project.root).is_dir();
    let current = current_project.is_some_and(|current| same_existing_dir(current, &project.root));
    json!({
        "project_key": project.project_key,
        "name": project.name,
        "root": project.root,
        "added_at": project.added_at,
        "tags": project.tags,
        "exists": exists,
        "current": current,
        "registered": registered,
    })
}

pub(crate) fn authorize_launch_project(
    ctx: &HandlerContext,
    state: &AppState,
    requested_root: &str,
) -> Result<(lillux::PinnedDirectory, Option<String>)> {
    // Naming a host folder as a seat's project root is the host-folder act:
    // only the node's configured local operator may do it. A path in a
    // request is never project authority, so any other key is refused,
    // whatever path it names, before the path is touched.
    if ryeos_app::operator_authority::require_local_configured_operator(state, ctx).is_err() {
        return Err(HandlerError::Structured {
            code: "project_seat_operator_only".into(),
            status: 403,
            body: serde_json::json!({
                "code": "project_seat_operator_only",
                "error": "a project root can be named for a seat only by the node's operator; this key has no registered project",
            }),
        }
        .into());
    }
    let requested = canonical_project_root(requested_root, &state.config.app_root)?;
    let authority = lillux::PinnedDirectory::open(&requested)?
        .context("authorized UI project root disappeared")?;
    let store = crate::seat_store::store_for_key(state, &ctx.fingerprint)?;
    let registered_project_id = load_projects(&store, state)?
        .projects
        .into_iter()
        .find(|project| same_existing_dir(&project.root, requested.to_string_lossy().as_ref()))
        .map(|project| project.project_key);
    Ok((authority, registered_project_id))
}

/// Revalidate a registered launch project after binding compilation and keep
/// the existing principal YAML gate held until the pending launch token is
/// inserted. Forget takes this same gate before scanning retained attachment
/// authority, so it cannot pass between revalidation and token publication.
pub(crate) async fn lock_launch_project_registration(
    ctx: &HandlerContext,
    state: &AppState,
    registered_project_id: &str,
    canonical_root: &Path,
) -> Result<LockedPrincipalStore> {
    let store = crate::seat_store::locked_store_for_key(state, &ctx.fingerprint).await?;
    let still_registered = load_projects(&store, state)?
        .projects
        .into_iter()
        .any(|project| {
            project.project_key == registered_project_id
                && same_existing_dir(&project.root, canonical_root.to_string_lossy().as_ref())
        });
    if !still_registered {
        return Err(
            HandlerError::Conflict("project registration changed during UI launch".into()).into(),
        );
    }
    Ok(store)
}

fn same_existing_dir(left: &str, right: &str) -> bool {
    let Ok(left) = Path::new(left).canonicalize() else {
        return false;
    };
    let Ok(right) = Path::new(right).canonicalize() else {
        return false;
    };
    left == right
}

macro_rules! own_descriptor {
    ($name:ident, $service_ref:literal, $endpoint:literal, $handler:ident) => {
        pub const $name: ServiceDescriptor = ServiceDescriptor {
            service_ref: $service_ref,
            endpoint: $endpoint,
            availability: ServiceAvailability::DaemonOnly,
            handler: |params, ctx, proof, state| {
                Box::pin(async move {
                    super::own_records::require_reaches_caller(&ctx, &proof, &state)?;
                    $handler(params, ctx, state).await
                })
            },
        };
    };
}

macro_rules! descriptor {
    ($name:ident, $service_ref:literal, $endpoint:literal, $handler:ident) => {
        pub const $name: ServiceDescriptor = ServiceDescriptor {
            service_ref: $service_ref,
            endpoint: $endpoint,
            availability: ServiceAvailability::DaemonOnly,
            handler: |params, ctx, _proof, state| {
                Box::pin(async move { $handler(params, ctx, state).await })
            },
        };
    };
}

descriptor!(
    PROJECTS_LIST_DESCRIPTOR,
    "service:projects/list",
    "projects.list",
    handle_projects_list
);
descriptor!(
    PROJECTS_ADD_DESCRIPTOR,
    "service:projects/add",
    "projects.add",
    handle_projects_add
);
descriptor!(
    PROJECTS_FORGET_DESCRIPTOR,
    "service:projects/forget",
    "projects.forget",
    handle_projects_forget
);
descriptor!(
    PROJECTS_RESOLVE_DESCRIPTOR,
    "service:projects/resolve",
    "projects.resolve",
    handle_projects_resolve
);
descriptor!(
    PROJECTS_OPEN_DESCRIPTOR,
    "service:projects/open",
    "projects.open",
    handle_projects_open
);
own_descriptor!(
    UI_PROJECTS_LIST_DESCRIPTOR,
    "service:ui/projects/list",
    "ui.projects.list",
    handle_projects_list
);
descriptor!(
    UI_PROJECTS_ADD_DESCRIPTOR,
    "service:ui/projects/add",
    "ui.projects.add",
    handle_projects_add
);
own_descriptor!(
    UI_PROJECTS_FORGET_DESCRIPTOR,
    "service:ui/projects/forget",
    "ui.projects.forget",
    handle_projects_forget
);
own_descriptor!(
    UI_PROJECTS_RESOLVE_DESCRIPTOR,
    "service:ui/projects/resolve",
    "ui.projects.resolve",
    handle_projects_resolve
);
own_descriptor!(
    RYEOS_UI_PROJECTS_LIST_DESCRIPTOR,
    "service:ui/ryeos-ui/projects/list",
    "ui.ryeos.projects.list",
    handle_projects_list
);
descriptor!(
    RYEOS_UI_PROJECTS_ADD_DESCRIPTOR,
    "service:ui/ryeos-ui/projects/add",
    "ui.ryeos.projects.add",
    handle_projects_add
);
own_descriptor!(
    RYEOS_UI_PROJECTS_FORGET_DESCRIPTOR,
    "service:ui/ryeos-ui/projects/forget",
    "ui.ryeos.projects.forget",
    handle_projects_forget
);
own_descriptor!(
    RYEOS_UI_PROJECTS_RESOLVE_DESCRIPTOR,
    "service:ui/ryeos-ui/projects/resolve",
    "ui.ryeos.projects.resolve",
    handle_projects_resolve
);
own_descriptor!(
    RECENT_TOUCH_DESCRIPTOR,
    "service:ui/ryeos-ui/recent/touch",
    "ui.ryeos.recent.touch",
    handle_recent_touch
);
own_descriptor!(
    RECENT_LIST_DESCRIPTOR,
    "service:ui/ryeos-ui/recent/list",
    "ui.ryeos.recent.list",
    handle_recent_list
);
own_descriptor!(
    CONFIG_GET_DESCRIPTOR,
    "service:ui/ryeos-ui/config/get",
    "ui.ryeos.config.get",
    handle_config_get
);
own_descriptor!(
    CONFIG_UPDATE_DESCRIPTOR,
    "service:ui/ryeos-ui/config/update",
    "ui.ryeos.config.update",
    handle_config_update
);
own_descriptor!(
    PARTICULAR_VIEW_SET_RESUME_DESCRIPTOR,
    "service:ui/ryeos-ui/view-sets/resume",
    "ui.ryeos.view-sets.resume",
    handle_particular_view_set_resume
);
own_descriptor!(
    PARTICULAR_SURFACE_RESUME_DESCRIPTOR,
    "service:ui/ryeos-ui/surfaces/resume",
    "ui.ryeos.surfaces.resume",
    handle_particular_surface_resume
);

/// The typed refusal for a project open the node could not journal. The cause
/// names which half failed: the retained chain does not verify, or the record
/// could not be written (disk, permissions). Nothing was admitted.
fn journal_write_refusal(error: &ryeos_node::node_journal::JournalError) -> HandlerError {
    let cause = match error {
        ryeos_node::node_journal::JournalError::Integrity(_) => "chain_integrity",
        ryeos_node::node_journal::JournalError::Write(_) => "write",
    };
    HandlerError::Structured {
        code: "journal_write_failed".into(),
        status: 500,
        body: serde_json::json!({
            "code": "journal_write_failed",
            "cause": cause,
            "error": format!("the project was not opened: {error}"),
        }),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_journal_failure_refuses_the_open_with_a_typed_cause() {
        use ryeos_node::node_journal::JournalError;
        for (error, cause) in [
            (
                JournalError::Integrity(anyhow::anyhow!("bad chain")),
                "chain_integrity",
            ),
            (JournalError::Write(anyhow::anyhow!("disk full")), "write"),
        ] {
            match journal_write_refusal(&error) {
                HandlerError::Structured { code, status, body } => {
                    assert_eq!(code, "journal_write_failed");
                    assert_eq!(status, 500);
                    assert_eq!(body["cause"], cause);
                    assert!(body["error"].as_str().unwrap().contains("not opened"));
                }
                other => panic!("expected the typed refusal, got {other:?}"),
            }
        }
    }

    use super::*;
    use ryeos_app::principal::HostedPrincipalResolver;

    #[test]
    fn admission_size_charges_completion_and_full_append_envelope() {
        let producer = ryeos_client_base::ui::UiPresentationProducer {
            presentation_id: uuid::Uuid::new_v4().to_string(),
            thread_id: "T-presentation".into(),
            producer_incarnation: uuid::Uuid::new_v4().to_string(),
        };
        let operation = uuid::Uuid::new_v4().to_string();
        let result = json!({"escaped":"\"\\\n".repeat(100)});
        let completed =
            ryeos_client_base::ui::admission_operation::UiCompletedPresentationOperation {
                operation_id: operation.clone(),
                result: result.clone(),
            };
        let result_bytes = serde_json::to_vec(&result).unwrap().len() as u64;
        let completed_bytes = serde_json::to_vec(&completed).unwrap().len() as u64;
        assert!(
            validate_completed_admission_size(
                &result,
                &producer,
                &operation,
                result_bytes,
                u64::MAX
            )
            .is_err()
        );
        assert!(
            validate_completed_admission_size(
                &result,
                &producer,
                &operation,
                completed_bytes,
                completed_bytes
            )
            .is_err()
        );
        assert!(
            validate_completed_admission_size(
                &result,
                &producer,
                &operation,
                completed_bytes,
                65536
            )
            .is_ok()
        );
        assert!(
            validate_completed_admission_size(&result, &producer, &operation, 0, 65536).is_err()
        );
    }

    fn test_project_row(project_key: &str, root: &str) -> ProjectEntry {
        ProjectEntry {
            project_key: project_key.into(),
            name: project_key.into(),
            root: root.into(),
            added_at: "2026-11-22T00:00:00Z".into(),
            tags: Vec::new(),
        }
    }

    /// A node registry with three active keys: `a`, `b` (a different
    /// person), and `c`, which `a`'s pinned principal record adds.
    /// Returns the keys as `fp:` fingerprints in that order.
    fn person_registry() -> (ryeos_engine::trust::TrustStore, [String; 3]) {
        use ryeos_engine::trust::{
            SignerRecord, SignerRole, SignerScope, SignerStatus, TrustStore, compute_fingerprint,
            principal_pin_for_tests,
        };
        let node = lillux::crypto::Ed25519SigningKey::from_seed(&[1u8; 32]).public_key();
        let keys = [0x11u8, 0x12, 0x13]
            .map(|seed| lillux::crypto::Ed25519SigningKey::from_seed(&[seed; 32]));
        let bare = keys
            .iter()
            .map(|key| compute_fingerprint(&key.public_key()))
            .collect::<Vec<_>>();
        let records = keys
            .iter()
            .map(|key| {
                SignerRecord::new(
                    &key.public_key(),
                    "ui-projects-test",
                    SignerRole::ProjectAuthor,
                    SignerScope::authoring_default(),
                    SignerStatus::Active,
                )
            })
            .collect();
        let trust = TrustStore::from_registry(node, records)
            .unwrap()
            .with_succession_chain(&[])
            .with_pinned_record_for_tests(principal_pin_for_tests(&keys[0], &[&keys[2]]));
        (trust, [0, 1, 2].map(|index| format!("fp:{}", bare[index])))
    }

    #[test]
    fn a_project_registered_from_one_key_is_listed_for_another_key_of_the_same_person() {
        let app_root = tempfile::tempdir().unwrap();
        let (trust, [key_a, key_b, key_c]) = person_registry();
        let resolver = HostedPrincipalResolver::for_app_root(app_root.path(), &trust);

        // Key A registers a project in its space.
        let from_a = PrincipalStore::resolve_with(&resolver, &key_a).unwrap();
        ryeos_app::principal::write_yaml_atomic(
            &from_a.paths().projects_config(),
            &ProjectsFile {
                version: PROJECTS_VERSION,
                projects: vec![test_project_row("shared", "/srv/shared")],
            },
        )
        .unwrap();

        // Key C, which A's record adds, lists the same project from the same file.
        let from_c = PrincipalStore::resolve_with(&resolver, &key_c).unwrap();
        assert_eq!(from_c.paths(), from_a.paths());
        let listed = read_projects(&from_c).unwrap().projects;
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].project_key, "shared");

        // Key B is another person and sees none of it.
        let from_b = PrincipalStore::resolve_with(&resolver, &key_b).unwrap();
        assert_ne!(from_b.paths(), from_a.paths());
        assert!(read_projects(&from_b).unwrap().projects.is_empty());

        // The state sits under the person's owner component, not a key.
        let root = from_a.paths().root.to_string_lossy().into_owned();
        assert!(root.contains("/.ryeos/principals/pid-v1-"), "{root}");
    }

    #[test]
    fn a_key_with_no_owner_cannot_reach_any_project_space() {
        let app_root = tempfile::tempdir().unwrap();
        let (trust, _) = person_registry();
        let resolver = HostedPrincipalResolver::for_app_root(app_root.path(), &trust);
        let error = PrincipalStore::resolve_with(&resolver, "session:abc").expect_err("refused");
        assert!(
            error
                .downcast_ref::<ryeos_app::principal::PrincipalSpaceRefusal>()
                .is_some(),
            "{error:#}"
        );
        assert!(!app_root.path().join(".ryeos").exists());
    }

    #[test]
    fn a_project_opens_only_from_the_callers_own_registry() {
        let app_root = tempfile::tempdir().unwrap();
        let (trust, [key_a, key_b, _]) = person_registry();
        let resolver = HostedPrincipalResolver::for_app_root(app_root.path(), &trust);
        let owner = PrincipalStore::resolve_with(&resolver, &key_a).unwrap();
        let caller = PrincipalStore::resolve_with(&resolver, &key_b).unwrap();
        let row = |project_key: &str, root: &str| ProjectEntry {
            project_key: project_key.into(),
            name: project_key.into(),
            root: root.into(),
            added_at: "2026-11-22T00:00:00Z".into(),
            tags: Vec::new(),
        };
        ryeos_app::principal::write_yaml_atomic(
            &owner.paths().projects_config(),
            &ProjectsFile {
                version: PROJECTS_VERSION,
                projects: vec![row("owned-by-other", "/srv/other")],
            },
        )
        .unwrap();
        ryeos_app::principal::write_yaml_atomic(
            &caller.paths().projects_config(),
            &ProjectsFile {
                version: PROJECTS_VERSION,
                projects: vec![row("mine", "/srv/mine")],
            },
        )
        .unwrap();

        registered_project(read_projects(&caller).unwrap(), "mine").unwrap();
        // Another principal's row, and an id nobody registered, are both absent.
        for project_key in ["owned-by-other", "never-registered"] {
            assert!(
                matches!(
                    registered_project(read_projects(&caller).unwrap(), project_key),
                    Err(HandlerError::NotFound)
                ),
                "{project_key} must not open for a caller that did not register it"
            );
        }
        // The other principal's own registry still holds its row.
        assert!(registered_project(read_projects(&owner).unwrap(), "owned-by-other").is_ok());
    }

    #[test]
    fn projects_file_defaults_to_the_current_version() {
        let file = ProjectsFile::default();
        assert_eq!(file.version, PROJECTS_VERSION);
        assert!(file.projects.is_empty());
    }

    #[test]
    fn ui_config_defaults_to_empty_revisioned_view_set_library() {
        let config = RyeosConfigFile::default();
        assert_eq!(config.version, RYEOS_UI_CONFIG_VERSION);
        assert_eq!(config.view_set_library_revision, 0);
        assert!(config.saved_view_sets.is_empty());
        assert_eq!(config.particular_view_set_library_revision, 0);
        assert!(config.particular_view_sets.is_empty());
        assert_eq!(config.reusable_surface_library_revision, 0);
        assert!(config.reusable_surfaces.is_empty());
        assert_eq!(config.particular_surface_library_revision, 0);
        assert!(config.particular_surfaces.is_empty());
        validate_ui_config(&config).unwrap();
    }

    fn saved_view_set_update(expected_revision: u64) -> UpdateConfigRequest {
        serde_json::from_value(json!({
            "view_set_library": {
                "expected_revision": expected_revision,
                "saved_view_sets": [{
                    "id": "development",
                    "name": "Development",
                    "composition": {
                        "schema": 2,
                        "id": "development",
                        "title": "Development",
                        "root": {
                            "type": "group",
                            "views": ["view:ryeos/development"],
                            "active": 0
                        }
                    },
                    "relationships": [{
                        "mount": {"kind": "tile", "index": 0},
                        "source": {"mode": "follow_own_set"}
                    }]
                }]
            }
        }))
        .unwrap()
    }

    #[test]
    fn view_set_library_update_is_revision_fenced() {
        let mut config = RyeosConfigFile::default();
        apply_config_update(&mut config, saved_view_set_update(0)).unwrap();
        assert_eq!(config.view_set_library_revision, 1);
        assert_eq!(config.saved_view_sets.len(), 1);

        let before = config.clone();
        let error = apply_config_update(&mut config, saved_view_set_update(0)).unwrap_err();
        assert!(error.to_string().contains("revision advanced"));
        assert_eq!(config, before);
    }

    fn particular_view_set_update(expected_revision: u64) -> UpdateConfigRequest {
        serde_json::from_value(json!({
            "particular_view_set_library": {
                "expected_revision": expected_revision,
                "particular_view_sets": [{
                    "id": "development-current",
                    "name": "Development current",
                    "composition": {
                        "schema": 2,
                        "id": "development-current",
                        "title": "Development current",
                        "root": {
                            "type": "group",
                            "views": ["view:ryeos/development"],
                            "active": 0
                        }
                    },
                    "relationships": [{
                        "mount": {"kind": "tile", "index": 0},
                        "source": {"mode": "follow_own_set"}
                    }],
                    "context": {
                        "surface_ref": "surface:test/particular",
                        "project": {"project_key": "pid:v1:alice/example/0123456789abcdef0123456789abcdef"},
                        "work": {"chain_root_id": "T-root"}
                    }
                }]
            }
        }))
        .unwrap()
    }

    #[test]
    fn particular_view_set_library_has_independent_revision_fence() {
        let mut config = RyeosConfigFile::default();
        apply_config_update(&mut config, particular_view_set_update(0)).unwrap();
        assert_eq!(config.particular_view_set_library_revision, 1);
        assert_eq!(config.particular_view_sets.len(), 1);
        assert_eq!(config.view_set_library_revision, 0);

        let before = config.clone();
        let error = apply_config_update(&mut config, particular_view_set_update(0)).unwrap_err();
        assert!(error.to_string().contains("revision advanced"));
        assert_eq!(config, before);
    }

    fn reusable_surface_update(expected_revision: u64) -> UpdateConfigRequest {
        let template = saved_view_set_update(0)
            .view_set_library
            .unwrap()
            .saved_view_sets
            .remove(0);
        serde_json::from_value(json!({"reusable_surface_library": {
            "expected_revision":expected_revision,
            "reusable_surfaces":[{"id":"development","title":"Development","origin":{"surface_ref":"surface:test/origin"},
                "view_sets":[template],"tab_origins":{"development":{"surface_ref":"surface:test/origin"}},"active_view_set_id":"development"}]
        }}))
        .unwrap()
    }

    fn particular_surface_update(expected_revision: u64, set: &str) -> UpdateConfigRequest {
        serde_json::from_value(json!({"particular_surface_library": {
            "expected_revision":expected_revision,
            "particular_surfaces":[{"id":"development","title":"Development current","origin":{"surface_ref":"surface:test/origin"},
                "view_set_ids":[set],"active_view_set_id":set}]
        }}))
        .unwrap()
    }

    #[test]
    fn saved_surface_libraries_have_separate_ids_and_atomic_revision_fences() {
        let mut config = RyeosConfigFile::default();
        apply_config_update(&mut config, reusable_surface_update(0)).unwrap();
        apply_config_update(&mut config, particular_view_set_update(0)).unwrap();
        apply_config_update(
            &mut config,
            particular_surface_update(0, "development-current"),
        )
        .unwrap();
        assert_eq!(
            config.reusable_surfaces[0].id,
            config.particular_surfaces[0].id
        );
        assert_eq!(config.reusable_surface_library_revision, 1);
        assert_eq!(config.particular_surface_library_revision, 1);
        let before = config.clone();
        assert!(apply_config_update(&mut config, reusable_surface_update(0)).is_err());
        assert_eq!(config, before);
        let mut combined = reusable_surface_update(1);
        combined.particular_surface_library =
            particular_surface_update(0, "development-current").particular_surface_library;
        assert!(apply_config_update(&mut config, combined).is_err());
        assert_eq!(config, before);
    }

    #[test]
    fn particular_surface_resume_rejects_tab_only_library_advance() {
        let mut config = RyeosConfigFile::default();
        apply_config_update(&mut config, particular_view_set_update(0)).unwrap();
        apply_config_update(
            &mut config,
            particular_surface_update(0, "development-current"),
        )
        .unwrap();
        let request = ResumeParticularSurfaceRequest {
            id: "development".into(),
            expected_revision: config.particular_surface_library_revision,
            view_set_expected_revision: config.particular_view_set_library_revision,
            creation_request_id: uuid::Uuid::new_v4().to_string(),
        };
        assert!(require_particular_surface_revisions(&config, &request).is_ok());
        let mut changed_tabs = particular_view_set_update(1);
        changed_tabs
            .particular_view_set_library
            .as_mut()
            .unwrap()
            .particular_view_sets[0]
            .name = "Changed development tab".into();
        apply_config_update(&mut config, changed_tabs).unwrap();
        assert_eq!(
            config.particular_view_sets[0].name,
            "Changed development tab"
        );
        assert_eq!(
            config.particular_surface_library_revision,
            request.expected_revision
        );
        assert!(
            require_particular_surface_revisions(&config, &request)
                .unwrap_err()
                .to_string()
                .contains("particular view-set library revision changed")
        );
    }

    #[test]
    fn final_config_references_are_checked_without_partial_mutation() {
        let mut config = RyeosConfigFile::default();
        let before = config.clone();
        assert!(apply_config_update(&mut config, particular_surface_update(0, "missing")).is_err());
        assert_eq!(config, before);
        let mut combined = particular_view_set_update(0);
        combined.particular_surface_library =
            particular_surface_update(0, "development-current").particular_surface_library;
        apply_config_update(&mut config, combined).unwrap();
        let before = config.clone();
        let remove = serde_json::from_value(json!({"particular_view_set_library": {
            "expected_revision":1,"particular_view_sets":[]
        }}))
        .unwrap();
        assert!(apply_config_update(&mut config, remove).is_err());
        assert_eq!(config, before);
    }

    #[test]
    fn saved_surface_records_preserve_order_and_reject_invalid_active_tabs_or_authority() {
        let mut update = reusable_surface_update(0);
        let record = &mut update
            .reusable_surface_library
            .as_mut()
            .unwrap()
            .reusable_surfaces[0];
        let mut second = record.view_sets[0].clone();
        second.id = "review".into();
        second.composition.id = "review".into();
        record.view_sets.push(second);
        record
            .tab_origins
            .insert("review".into(), record.origin.clone());
        record.active_view_set_id = "review".into();
        let mut config = RyeosConfigFile::default();
        apply_config_update(&mut config, update).unwrap();
        let encoded = serde_json::to_value(&config).unwrap();
        let decoded: RyeosConfigFile = serde_json::from_value(encoded).unwrap();
        assert_eq!(decoded, config);
        assert_eq!(decoded.reusable_surfaces[0].view_sets[0].id, "development");
        assert_eq!(decoded.reusable_surfaces[0].active_view_set_id, "review");
        let mut invalid = reusable_surface_update(1);
        invalid
            .reusable_surface_library
            .as_mut()
            .unwrap()
            .reusable_surfaces[0]
            .active_view_set_id = "missing".into();
        let before = config.clone();
        assert!(apply_config_update(&mut config, invalid).is_err());
        assert_eq!(config, before);
        assert!(
            serde_json::from_value::<ParticularSurfaceRecord>(json!({
                "id":"private","title":"Private","view_set_ids":["development-current"],
                "origin":{"surface_ref":"surface:test/origin"},
                "active_view_set_id":"development-current", "binding_generation":9
            }))
            .is_err()
        );
        let mut predecessor = serde_json::to_value(RyeosConfigFile::default()).unwrap();
        predecessor["version"] = json!(5);
        assert!(validate_ui_config(&serde_json::from_value(predecessor).unwrap()).is_err());
    }

    #[test]
    fn revision_exhaustion_and_tab_bounds_leave_all_libraries_unchanged() {
        let mut config = RyeosConfigFile {
            particular_surface_library_revision: u64::MAX,
            ..RyeosConfigFile::default()
        };
        let before = config.clone();
        let mut combined = reusable_surface_update(0);
        combined.particular_surface_library =
            particular_surface_update(u64::MAX, "missing").particular_surface_library;
        assert!(apply_config_update(&mut config, combined).is_err());
        assert_eq!(config, before);
        let mut update = reusable_surface_update(0);
        let record = &mut update
            .reusable_surface_library
            .as_mut()
            .unwrap()
            .reusable_surfaces[0];
        let original = record.view_sets[0].clone();
        for index in 1..=ryeos_client_base::surface::view_sets::MAX_VIEW_SETS {
            let mut tab = original.clone();
            tab.id = format!("tab-{index}");
            tab.composition.id = tab.id.clone();
            record
                .tab_origins
                .insert(tab.id.clone(), record.origin.clone());
            record.view_sets.push(tab);
        }
        assert!(apply_config_update(&mut config, update).is_err());
        assert_eq!(config, before);
    }

    #[test]
    fn relative_project_root_is_rejected() {
        let err = canonical_project_root("relative/path", Path::new("/data/ryeos")).unwrap_err();
        assert!(err.to_string().contains("project root must be absolute"));
    }

    #[test]
    fn unsupported_versions_are_rejected() {
        let err = ensure_version("projects.yaml", 2, 1).unwrap_err();
        assert!(
            err.to_string()
                .contains("unsupported projects.yaml version 2")
        );
    }

    #[test]
    fn invalid_config_choices_are_rejected() {
        use ryeos_client_base::theme_preference::is_preference_shape;
        validate_choice("landing_view", "projects", &["projects"]).unwrap();
        let err = validate_choice("landing_view", "neon", &["projects"]).unwrap_err();
        assert!(
            err.to_string()
                .contains("invalid landing_view value 'neon'")
        );
        // The earlier palette ids and light/dark values are not theme refs.
        for old in ["light", "dark", "night", "paper", "gruvbox", "neon"] {
            assert!(!is_preference_shape(old), "{old}");
        }
        for accepted in ["system", "theme:ryeos/night"] {
            assert!(is_preference_shape(accepted), "{accepted}");
        }
    }

    #[test]
    fn caller_authored_open_mode_is_not_a_ui_config_field() {
        let error = serde_json::from_value::<UpdateConfigRequest>(json!({
            "default_open_mode": "read_only"
        }))
        .expect_err("launch posture must come from the compiled signed surface binding");
        assert!(error.to_string().contains("unknown field"));
    }

    #[test]
    fn project_view_marks_missing_roots_without_mutating_registry_entry() {
        let value = project_view(
            ProjectEntry {
                project_key: "pid:v1:alice/example/0123456789abcdef0123456789abcdef".into(),
                name: "Missing".into(),
                root: "/definitely/missing/ryeos/project".into(),
                added_at: "2026-05-30T00:00:00Z".into(),
                tags: vec![],
            },
            None,
            true,
        );
        assert_eq!(value["exists"], false);
        assert_eq!(value["root"], "/definitely/missing/ryeos/project");
    }
    fn work_thread(id: &str, key: &str) -> ryeos_app::state_store::NewThreadRecord {
        let hash = "a".repeat(64);
        ryeos_app::state_store::NewThreadRecord {
            thread_id: id.to_owned(),
            chain_root_id: id.to_owned(),
            kind: "directive".to_owned(),
            item_ref: "directive:test/work".to_owned(),
            executor_ref: "native:test".to_owned(),
            launch_mode: "wait".to_owned(),
            current_site_id: "site:test".to_owned(),
            origin_site_id: "site:test".to_owned(),
            upstream_thread_id: None,
            requested_by: Some(key.to_owned()),
            backend_kind: None,
            project_root: None,
            project_authority: ryeos_state::objects::ExecutionProjectAuthority::PROJECTLESS,
            base_project_snapshot_hash: None,
            usage_subject: None,
            usage_subject_asserted_by: None,
            captured_history_policy: Some(ryeos_state::objects::CapturedThreadHistoryPolicy {
                retention: ryeos_state::objects::ThreadHistoryRetention::Durable,
                canonical_item_ref: "directive:test/work".to_owned(),
                item_content_hash: hash.clone(),
                item_signer_fingerprint: Some(hash.clone()),
                item_trust_class: ryeos_state::objects::CapturedItemTrustClass::Trusted,
                kind_schema_content_hash: hash,
                resolved_from: ryeos_state::objects::CapturedPolicyProvenance::NodeDefault {
                    node_policy:
                        ryeos_state::objects::CapturedNodeHistoryPolicyProvenance::test_policy(),
                },
            }),
            owner: ryeos_engine::trust::SuccessionGraph::default()
                .ownership_of(key.trim_start_matches("fp:"))
                .ok()
                .map(|owner| owner.principal),
        }
    }

    #[test]
    fn particular_work_is_resolved_for_the_identity_that_owns_it_and_no_other() {
        const ALPHA: &str = "fp:a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";
        const BETA: &str = "fp:b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2";
        let (_dir, _owner, state) = crate::test_support::build_test_state();
        state
            .state_store
            .create_thread_for_test(&work_thread("T-alpha-work", ALPHA))
            .unwrap();
        let operator = |key: &str| crate::seat_auth::SeatCaller::Direct {
            principal_id: key.to_owned(),
            every_owner: false,
        };
        let own = resolve_particular_work(&state, &operator(ALPHA), None, "T-alpha-work")
            .expect("the owning identity resolves its work");
        assert_eq!(own["chain_root"], "T-alpha-work");
        // Another identity's work is NotFound.
        let refused = resolve_particular_work(&state, &operator(BETA), None, "T-alpha-work")
            .expect_err("not this caller's work");
        assert!(
            matches!(
                refused.downcast_ref::<HandlerError>(),
                Some(HandlerError::NotFound)
            ),
            "{refused:#}"
        );
    }
    /// Work is the identity's, not one key's: a second key of the person who
    /// owns it resolves it, another person's key is NotFound, and a node that
    /// cannot say which identity a key acts for answers the typed 503.
    #[test]
    fn particular_work_follows_the_person_across_keys_and_refuses_when_owner_lookup_is_unavailable()
    {
        let (trust, [key_a, key_b, key_c]) = person_registry();
        let owner = trust.owner_for(&key_a).unwrap().principal;
        let (_dir, _owner, mut state) = crate::test_support::build_test_state();
        state
            .state_store
            .create_thread_for_test(&{
                let mut record = work_thread("T-person-work", &key_a);
                record.owner = Some(owner);
                record
            })
            .unwrap();
        let operator = |key: &str| crate::seat_auth::SeatCaller::Direct {
            principal_id: key.to_owned(),
            every_owner: false,
        };
        std::sync::Arc::make_mut(&mut state.engine).trust_store = trust;
        let by_c = resolve_particular_work(&state, &operator(&key_c), None, "T-person-work")
            .expect("the person's second key resolves the work");
        assert_eq!(by_c["chain_root"], "T-person-work");
        let by_b = resolve_particular_work(&state, &operator(&key_b), None, "T-person-work")
            .expect_err("another person's key");
        assert!(
            matches!(
                by_b.downcast_ref::<HandlerError>(),
                Some(HandlerError::NotFound)
            ),
            "{by_b:#}"
        );
        // A node with no succession graph cannot say who the key acts for.
        std::sync::Arc::make_mut(&mut state.engine).trust_store =
            ryeos_engine::trust::TrustStore::empty();
        let unavailable = resolve_particular_work(&state, &operator(&key_c), None, "T-person-work")
            .expect_err("owner lookup unavailable");
        match unavailable.downcast_ref::<HandlerError>() {
            Some(HandlerError::Structured { status, code, .. }) => {
                assert_eq!(*status, 503);
                assert_eq!(code, "owner_resolution_unavailable");
            }
            other => panic!("expected the typed 503, got {other:?}"),
        }
    }
}
