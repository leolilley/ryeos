//! `ui.bootstrap` — the items the shell starts from, effective for the
//! signed-in caller.
//!
//! A signed config (`config:ryeos/ui/bootstrap`) lists the item refs the
//! shell boots from and how many it may list. Each ref is judged exactly as
//! `items/effective` judges it: this service adds no item-read check of its
//! own. A project path, when the caller gives one, is admitted once up front
//! like any other live project path, so a caller with no standing on that
//! project is refused the whole call before any ref is resolved and no item
//! of that project can appear in an answer.
//!
//! Requires `browser_session` auth (cookie).

use std::collections::BTreeSet;
use std::path::Path;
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    #[serde(default)]
    project_path: Option<String>,
}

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
    ctx.browser_session_id()
        .ok_or_else(|| HandlerError::Forbidden("no browser session".into()))?;
    let request: Request = serde_json::from_value(params)
        .map_err(|error| HandlerError::BadRequest(format!("invalid request: {error}")))?;

    // The whole call is refused for a project the caller has no standing on,
    // before any ref is resolved.
    if let Some(project_path) = request.project_path.as_deref() {
        ryeos_app::live_project_path::admit_handler_live_path(
            &state,
            &ctx,
            Path::new(project_path),
        )?;
    }

    let config = load_config(&state)?;
    let mut items = Map::new();
    for item_ref in &config.refs {
        let answer = ryeos_api::handlers::items_effective::handle(
            ryeos_api::handlers::items_effective::Request {
                canonical_ref: item_ref.clone(),
                project_path: request.project_path.clone(),
                expected_kind: None,
                thread_id: None,
            },
            ctx.clone(),
            state.clone(),
        )
        .await;
        match answer {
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
