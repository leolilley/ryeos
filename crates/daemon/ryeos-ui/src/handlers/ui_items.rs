//! `ui.ryeos.item.inspect` — item inspection for the 2D ryeos-ui.
//!
//! A read-only endpoint: it resolves one canonical item and returns its raw
//! and effective content. No pseudo item kinds are introduced.

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::Result;
use serde::Deserialize;
use serde_json::Value;

use ryeos_api::registry::ServiceDescriptor;
use ryeos_app::handler_context::HandlerContext;
use ryeos_app::handler_error::HandlerError;
use ryeos_app::state::AppState;
use ryeos_engine::canonical_ref::CanonicalRef;
use ryeos_executor::executor::ServiceAvailability;

use super::signed_item_topology::{TrustSummary, classify_trust_of_source};

// ── item.inspect types ─────────────────────────────────────────────

#[derive(Debug, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct ShadowedSummary {
    pub space: String,
    pub label: String,
    pub path: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ItemInspectRequest {
    pub canonical_ref: String,
    /// Include raw source content.
    #[serde(default = "default_true")]
    pub include_raw: bool,
    /// Include effective (composed) content.
    #[serde(default = "default_true")]
    pub include_effective: bool,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct ItemInspectResponse {
    pub schema_version: &'static str,
    pub item: InspectedItem,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw: Option<RawContent>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub effective: Option<Value>,
}

#[derive(Debug, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct InspectedItem {
    pub canonical_ref: String,
    pub item_kind: String,
    pub bare_id: String,
    pub source_path: String,
    pub space: String,
    /// Display name, from the kind's declaration and the item's own bytes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Where `title` came from: "authored", "heading" or "derived".
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title_source: Option<String>,
    pub executable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trust: Option<TrustSummary>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub shadowed: Vec<ShadowedSummary>,
}

#[derive(Debug, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct RawContent {
    pub content: String,
    pub bytes: usize,
    pub truncated: bool,
}

/// Max raw content size (256 KiB).
const MAX_RAW_BYTES: usize = 256 * 1024;

/// The project a seat reads items from. A seat bound to a project reads that
/// project and nothing in the request changes it. The node's operator, whose
/// seat has no project of its own, may name one. Any other seat with no
/// project is refused a named path, so a request cannot make it read an
/// arbitrary directory.
fn seat_project_path(
    caller: &crate::seat_auth::SeatCaller,
    project_access: Option<&crate::seat_auth::RetainedProjectAccess>,
    params: &Value,
) -> Result<Option<PathBuf>, HandlerError> {
    if let Some(access) = project_access {
        return Ok(Some(access.path().to_path_buf()));
    }
    let named = params.get("project_path").and_then(|v| v.as_str());
    match (caller, named) {
        (crate::seat_auth::SeatCaller::Operator { .. }, named) => Ok(named.map(PathBuf::from)),
        (crate::seat_auth::SeatCaller::Attachment(_), None) => Ok(None),
        (crate::seat_auth::SeatCaller::Attachment(_), Some(_)) => Err(HandlerError::Forbidden(
            "no_project_bound: no project is bound to this invocation".to_owned(),
        )),
    }
}

/// An item's trust class and display name, both from one read of its source:
/// the title is only ever taken from the bytes whose signature was verified.
fn trust_and_title(
    state: &AppState,
    schema: &ryeos_engine::kind_registry::KindSchema,
    resolution: &ryeos_engine::item_resolution::ResolutionResult,
    kind: &str,
    bare_id: &str,
    project_access: Option<&crate::seat_auth::RetainedProjectAccess>,
    signer_project: &ryeos_engine::contracts::LogicalProject,
) -> (Option<TrustSummary>, String, &'static str) {
    let spec = schema.spec_for(&resolution.matched_ext);
    let envelope = spec.map(|spec| &spec.signature);
    let raw = crate::seat_auth::read_whole_item_source(&resolution.winner_path, project_access);
    let trust = raw.as_deref().and_then(|raw| {
        classify_trust_of_source(
            raw,
            envelope,
            &state.engine.trust_store,
            resolution.winner_space,
            kind,
            signer_project,
        )
    });
    let (title, source) = ryeos_engine::item_display_name::display_name(
        schema.display_name.as_ref(),
        bare_id,
        is_trusted(trust.as_ref()),
        envelope,
        || raw,
        |content| {
            let spec = spec?;
            state
                .engine
                .parser_dispatcher
                .dispatch(
                    &spec.parser,
                    content,
                    Some(resolution.winner_path.as_path()),
                    &spec.signature,
                )
                .ok()
        },
    );
    (trust, title, source.as_str())
}

/// Whether an item's trust class is the trusted class. An item whose source
/// could not be classified is not.
fn is_trusted(trust: Option<&TrustSummary>) -> bool {
    trust.is_some_and(|trust| trust.class == "trusted")
}

// ── item.inspect handler ───────────────────────────────────────────

pub async fn handle_item_inspect(
    params: Value,
    ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value> {
    // Dual-lane (browser session OR verified operator) like the other
    // ui/ryeos-ui sources — the TUI calls as a signed operator.
    let caller = crate::seat_auth::require_seat_caller(&ctx, &state)?;
    let project_access = caller.project_access()?;
    let project_path = seat_project_path(&caller, project_access.as_ref(), &params)?;
    let mut params = params;
    if let Some(map) = params.as_object_mut() {
        map.remove("project_path");
    }
    let req: ItemInspectRequest = serde_json::from_value(params)
        .map_err(|e| HandlerError::BadRequest(format!("invalid request: {e}")))?;

    let signer_project = super::signed_item_topology::seat_live_project(
        &state,
        caller.principal_id(),
        ctx.caller_grant.as_ref(),
        &ctx.scopes,
        project_path.as_deref(),
    );
    let response = build_item_inspect(
        &state,
        &signer_project,
        project_path.as_ref(),
        project_access.as_ref(),
        &req,
    )?;

    serde_json::to_value(response).map_err(Into::into)
}

fn build_item_inspect(
    state: &AppState,
    signer_project: &ryeos_engine::contracts::LogicalProject,
    project_path: Option<&PathBuf>,
    project_access: Option<&crate::seat_auth::RetainedProjectAccess>,
    req: &ItemInspectRequest,
) -> Result<ItemInspectResponse> {
    let item_ref = CanonicalRef::parse(&req.canonical_ref).map_err(|e| {
        HandlerError::BadRequest(format!(
            "invalid canonical ref '{}': {e}",
            req.canonical_ref
        ))
    })?;

    let roots = state
        .engine
        .resolution_roots(project_path.cloned(), signer_project.clone());

    let Some(schema) = state.engine.kinds.get(&item_ref.kind) else {
        return Err(HandlerError::NotFound.into());
    };

    let resolution =
        crate::seat_auth::resolve_item_for_access(&roots, schema, &item_ref, project_access)
            .map_err(|_| HandlerError::NotFound)?;

    let space_str = resolution.winner_space.as_str().to_string();
    let executable = schema.is_executable();

    let (trust, title, title_source) = trust_and_title(
        state,
        schema,
        &resolution,
        &item_ref.kind,
        &item_ref.bare_id,
        project_access,
        signer_project,
    );

    // Shadowed
    let shadowed: Vec<ShadowedSummary> = resolution
        .shadowed
        .iter()
        .map(|s| ShadowedSummary {
            space: s.space.as_str().to_string(),
            label: s.label.clone(),
            path: s.path.display().to_string(),
        })
        .collect();

    // Raw content
    let raw = if req.include_raw {
        read_raw_content(&resolution.winner_path, project_access)
    } else {
        None
    };

    // Effective content
    let effective = if req.include_effective {
        let effective_req = ryeos_engine::engine::EffectiveItemRequest {
            logical_project: signer_project.clone(),
            item_ref: item_ref.clone(),
            expected_kind: None,
            project_root: project_path.cloned(),
            subject_resolution_authority:
                ryeos_engine::contracts::SubjectResolutionAuthority::for_live_project_root(
                    project_path.map(std::path::PathBuf::as_path),
                ),
        };
        // A retained project is composed through its directory owner; its
        // descriptor pathname is never walked.
        match project_access {
            Some(access) => state.engine.with_checked_bundle_generation(|generation| {
                generation.effective_item_under_project_authority(
                    effective_req,
                    access.content_authority(),
                )
            }),
            None => state.engine.effective_item(effective_req),
        }
        .ok()
        .and_then(|eff| serde_json::to_value(eff).ok())
    } else {
        None
    };

    Ok(ItemInspectResponse {
        schema_version: "ryeos-ui.item.inspect.v1",
        item: InspectedItem {
            canonical_ref: req.canonical_ref.clone(),
            item_kind: item_ref.kind.clone(),
            bare_id: item_ref.bare_id.clone(),
            source_path: resolution.winner_path.display().to_string(),
            space: space_str,
            title: Some(title),
            title_source: Some(title_source.to_string()),
            executable,
            trust,
            shadowed,
        },
        raw,
        effective,
    })
}

fn read_raw_content(
    path: &std::path::Path,
    access: Option<&crate::seat_auth::RetainedProjectAccess>,
) -> Option<RawContent> {
    let (mut bytes, size) =
        crate::seat_auth::read_item_source(path, access, MAX_RAW_BYTES.saturating_add(1))?;
    let observed_bytes = bytes.len();
    let total_bytes = usize::try_from(size)
        .unwrap_or(usize::MAX)
        .max(observed_bytes);
    let truncated = total_bytes > MAX_RAW_BYTES;
    bytes.truncate(MAX_RAW_BYTES);

    Some(RawContent {
        content: String::from_utf8_lossy(&bytes).into_owned(),
        bytes: total_bytes,
        truncated,
    })
}

// ── Descriptors ────────────────────────────────────────────────────

pub const ITEM_INSPECT_DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:ui/ryeos-ui/item/inspect",
    endpoint: "ui.ryeos.item.inspect",
    availability: ServiceAvailability::DaemonOnly,
    handler: |params, ctx, _proof, state| {
        Box::pin(async move { handle_item_inspect(params, ctx, state).await })
    },
};
