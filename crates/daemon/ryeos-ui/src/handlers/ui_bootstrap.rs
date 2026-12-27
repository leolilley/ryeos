//! `ui.bootstrap` — the items the shell starts from, effective for the
//! signed-in caller.
//!
//! A signed config (`config:ryeos/ui/bootstrap`) lists the item refs the
//! shell boots from and how many it may list. Each ref is judged exactly as
//! `items/effective` judges it: this service adds no item-read check of its
//! own. The request names no project: the project is the one the session's
//! own seat was sealed to, read through the seat's retained project authority
//! like every other seat service, so a client never chooses a path. A session
//! sealed to no project gets the node's items.
//!
//! Requires `browser_session` auth (cookie).

use std::collections::BTreeSet;
use std::sync::Arc;

use anyhow::Result;
use serde::Deserialize;
use serde_json::{Map, Value, json};

use ryeos_api::registry::ServiceDescriptor;
use ryeos_app::handler_context::HandlerContext;
use ryeos_app::handler_error::HandlerError;
use ryeos_app::state::AppState;
use ryeos_engine::canonical_ref::CanonicalRef;
use ryeos_executor::executor::ServiceAvailability;

const CONFIG_REF: &str = "config:ryeos/ui/bootstrap";
const CONFIG_PATH: &str = "ryeos/ui/bootstrap.yaml";

/// The request carries nothing: any field is refused.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {}

/// The signed list of boot refs and its declared bound.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BootstrapConfig {
    category: String,
    version: String,
    #[serde(default)]
    description: String,
    pub max_refs: usize,
    pub refs: Vec<String>,
}

impl BootstrapConfig {
    pub fn from_value(value: Value) -> Result<Self, String> {
        let config: BootstrapConfig = serde_json::from_value(value)
            .map_err(|error| format!("{CONFIG_REF} is malformed: {error}"))?;
        let _ = (&config.category, &config.version, &config.description);
        if config.max_refs == 0 {
            return Err(format!("{CONFIG_REF} declares max_refs 0"));
        }
        if config.refs.len() > config.max_refs {
            return Err(format!(
                "{CONFIG_REF} lists {} refs above its max_refs {}",
                config.refs.len(),
                config.max_refs
            ));
        }
        let mut seen = BTreeSet::new();
        for item_ref in &config.refs {
            CanonicalRef::parse(item_ref).map_err(|error| {
                format!("{CONFIG_REF} names an invalid ref {item_ref}: {error}")
            })?;
            if !seen.insert(item_ref.as_str()) {
                return Err(format!("{CONFIG_REF} lists {item_ref} twice"));
            }
        }
        Ok(config)
    }
}

pub fn load_config(state: &AppState) -> Result<BootstrapConfig> {
    let value = super::ui_attention::load_signed_config(state, CONFIG_PATH, CONFIG_REF)?;
    Ok(BootstrapConfig::from_value(value).map_err(HandlerError::Internal)?)
}

pub async fn handle(params: Value, ctx: HandlerContext, state: Arc<AppState>) -> Result<Value> {
    let session_id = ctx
        .browser_session_id()
        .ok_or_else(|| HandlerError::Forbidden("no browser session".into()))?
        .to_owned();
    let _: Request = serde_json::from_value(params)
        .map_err(|error| HandlerError::BadRequest(format!("invalid request: {error}")))?;

    let seat = session_seat(&state, &session_id)?;
    let config = load_config(&state)?;
    let mut items = Map::new();
    for item_ref in &config.refs {
        match effective_for_seat(&state, &ctx, &seat, item_ref) {
            Ok(effective) => {
                items.insert(item_ref.clone(), effective);
            }
            // An item that is not installed is left out, with no marker.
            Err(error)
                if matches!(
                    error.downcast_ref::<HandlerError>(),
                    Some(HandlerError::NotFound)
                ) => {}
            // Any other failure (an item that does not verify, say) is
            // answered for that ref alone.
            Err(error) => {
                items.insert(
                    item_ref.clone(),
                    json!({ "unavailable": format!("{error:#}") }),
                );
            }
        }
    }
    Ok(json!({ "items": items }))
}

/// What the session's own seat was sealed to: the principal it was minted for
/// and, when it states one, the project it holds open.
struct Seat {
    principal: String,
    project: Option<crate::seat_auth::RetainedProjectAccess>,
}

fn session_seat(state: &AppState, session_id: &str) -> Result<Seat> {
    let session = crate::state::get_ui_state(state)
        .ok_or_else(|| HandlerError::Internal("UiState not set".into()))?
        .browser_sessions
        .get_session(session_id)
        .ok_or_else(|| HandlerError::Forbidden("session expired or invalid".into()))?;
    let attachment = session
        .attachments
        .get(&session.root_attachment_id)
        .ok_or_else(|| HandlerError::Forbidden("session has no root attachment".into()))?;
    Ok(Seat {
        principal: attachment
            .compiled_binding
            .binding
            .named_principal()?
            .to_owned(),
        project: crate::seat_auth::attachment_project_access(attachment)?,
    })
}

fn admit_view_set(body: &Value) -> std::result::Result<(), String> {
    ryeos_client_base::surface::view_sets::parse_view_set_item(body).map(|_| ())
}

/// One ref, effective for the seat: composed through the seat's retained
/// project when it has one, else over the node's bundles alone.
fn effective_for_seat(
    state: &AppState,
    ctx: &HandlerContext,
    seat: &Seat,
    item_ref: &str,
) -> Result<Value> {
    let canonical = CanonicalRef::parse(item_ref)
        .map_err(|error| HandlerError::BadRequest(format!("invalid canonical ref: {error}")))?;
    let project_path = seat
        .project
        .as_ref()
        .map(|access| access.path().to_path_buf());
    let signer_project = super::signed_item_topology::seat_live_project(
        state,
        &seat.principal,
        ctx.caller_grant.as_ref(),
        &ctx.scopes,
        project_path.as_deref(),
    );
    let request = ryeos_engine::engine::EffectiveItemRequest {
        logical_project: signer_project,
        item_ref: canonical,
        expected_kind: None,
        project_root: project_path.clone(),
        subject_resolution_authority:
            ryeos_engine::contracts::SubjectResolutionAuthority::for_live_project_root(
                project_path.as_deref(),
            ),
    };
    let effective = state
        .engine
        .with_checked_bundle_generation(|generation| {
            let mut effective = match seat.project.as_ref() {
                Some(access) => generation
                    .effective_item_under_project_authority(request, access.content_authority())?,
                None => generation.effective_item(request)?,
            };
            if effective.kind == "surface" {
                let embedded = match (project_path.as_deref(), seat.project.as_ref()) {
                    (Some(root), Some(access)) => {
                        ryeos_api::surface_views::embed_effective_surface_views_in_generation_under_project_authority(
                            generation,
                            root,
                            access.content_authority(),
                            &mut effective,
                            &admit_view_set,
                        )
                    }
                    _ => ryeos_api::surface_views::embed_effective_surface_views_in_generation(
                        generation,
                        None,
                        &mut effective,
                        &admit_view_set,
                    ),
                };
                for (view_ref, reason) in embedded.failures {
                    effective
                        .diagnostics
                        .push(ryeos_engine::engine::EffectiveItemDiagnostic {
                            level: "warn".to_string(),
                            message: format!("view {view_ref} unavailable: {reason}"),
                        });
                }
            }
            Ok(effective)
        })
        .map_err(|error| match error {
            ryeos_engine::error::EngineError::EffectiveItemNotFound { .. } => {
                HandlerError::NotFound
            }
            other => HandlerError::BadRequest(format!("{other}")),
        })?;
    Ok(serde_json::to_value(effective)?)
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:ui/bootstrap",
    endpoint: "ui.bootstrap",
    availability: ServiceAvailability::DaemonOnly,
    handler: |params, ctx, _proof, state| Box::pin(async move { handle(params, ctx, state).await }),
};

#[cfg(test)]
mod tests {
    use super::*;

    fn config(max_refs: usize, refs: &[&str]) -> Value {
        json!({
            "category": "ryeos/ui",
            "version": "1.0.0",
            "description": "test",
            "max_refs": max_refs,
            "refs": refs,
        })
    }

    #[test]
    fn a_list_within_its_declared_bound_loads() {
        let loaded = BootstrapConfig::from_value(config(
            2,
            &["config:ryeos/ui/themes", "surface:ryeos/ui/base"],
        ))
        .unwrap();
        assert_eq!(loaded.refs.len(), 2);
    }

    #[test]
    fn a_list_over_its_declared_bound_is_refused() {
        let error =
            BootstrapConfig::from_value(config(1, &["config:a/b", "config:a/c"])).unwrap_err();
        assert!(error.contains("max_refs"), "{error}");
        assert!(BootstrapConfig::from_value(config(0, &[])).is_err());
    }

    #[test]
    fn a_duplicate_or_malformed_ref_is_refused() {
        assert!(BootstrapConfig::from_value(config(4, &["config:a/b", "config:a/b"])).is_err());
        assert!(BootstrapConfig::from_value(config(4, &["not a ref"])).is_err());
    }
}
