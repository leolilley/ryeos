//! `models.routing` — the node's tier-to-model mapping as a launch would read
//! it: the `tiers` of `ryeos-runtime/model_routing.yaml`, the node's own copy
//! merged over the bundle's, key by key. A read: nothing is written here.
//!
//! The answer carries the content hash of the effective `tiers`, which
//! `models.set-routing` takes back as `expected_hash`, and says which layer
//! each tier comes from.

use std::sync::Arc;

use serde::Deserialize;
use serde_json::{Value, json};

use crate::handler_context::HandlerContext;
use crate::handler_error::HandlerError;
use crate::registry::ServiceDescriptor;
use ryeos_app::handler_error::typed_refusal;
use ryeos_app::state::AppState;
use ryeos_executor::executor::ServiceAvailability;

/// The routing config a launch reads its tier table from.
pub const ROUTING_PATH: &str = "ryeos-runtime/model_routing.yaml";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {}

/// The effective `tiers` (node over bundle), or a typed refusal when no layer
/// carries a routing file.
pub fn effective_tiers(state: &AppState) -> Result<Value, HandlerError> {
    let value = state
        .engine
        .load_trusted_node_over_bundle_config(ROUTING_PATH)
        .map_err(|error| HandlerError::Internal(format!("{error:#}")))?
        .ok_or_else(|| {
            typed_refusal(
                "model_routing_missing",
                409,
                "no model routing is configured on this node",
            )
        })?;
    Ok(value.get("tiers").cloned().unwrap_or_else(|| json!({})))
}

/// The hash a change names as the mapping it was made against.
pub fn tiers_hash(tiers: &Value) -> Result<String, HandlerError> {
    let canonical = lillux::canonical_json(tiers)
        .map_err(|error| HandlerError::Internal(format!("{error:#}")))?;
    Ok(lillux::sha256_hex(canonical.as_bytes()))
}

pub async fn handle(
    _req: Request,
    _ctx: HandlerContext,
    state: Arc<AppState>,
) -> Result<Value, HandlerError> {
    let tiers = effective_tiers(&state)?;
    let bundle = state
        .engine
        .load_trusted_bundle_config(ROUTING_PATH)
        .map_err(|error| HandlerError::Internal(format!("{error:#}")))?
        .and_then(|value| value.get("tiers").cloned())
        .unwrap_or_else(|| json!({}));
    let mut rows = Vec::new();
    for (tier, config) in tiers.as_object().into_iter().flatten() {
        rows.push(json!({
            "tier": tier,
            "source": if bundle.get(tier) == Some(config) { "bundle" } else { "node" },
            "provider": config.get("provider"),
            "model": config.get("model"),
            "context_window": config.get("context_window"),
        }));
    }
    Ok(json!({
        "content_hash": tiers_hash(&tiers)?,
        "tiers": rows,
        "last_change": last_change(&state)?,
    }))
}

/// Audit threads of the change service looked at, newest first.
const AUDIT_SCAN: usize = 32;
/// Item a change's audit thread is a run of.
const SET_ROUTING_ITEM: &str = "service:models/set-routing";
/// Facet the change service records on its audit thread.
pub const CHANGE_FACET: &str = "routing_change";
/// Facet that marks a thread as the audit thread of a change, so the lookup
/// above can find the newest ones by facet; its value is fixed.
pub const AUDIT_FACET: &str = "routing_audit";
pub const AUDIT_FACET_VALUE: &str = "set-routing";

/// The latest recorded change, from the newest audit threads of the change
/// service: who sent it, the hashes either side, the signer and the audit
/// thread. `None` when none of the newest threads carries one. The thread's
/// item ref is checked, so a thread another caller renamed or faceted by hand
/// is not taken for a change record.
fn last_change(state: &AppState) -> Result<Value, HandlerError> {
    let filter = ryeos_state::queries::ThreadListFilter {
        facet: Some((AUDIT_FACET.to_owned(), AUDIT_FACET_VALUE.to_owned())),
        ..Default::default()
    };
    let views = state
        .threads
        .list_thread_views_query(
            AUDIT_SCAN,
            &filter,
            ryeos_state::queries::ThreadSort::Newest,
        )
        .map_err(|error| HandlerError::Internal(format!("{error:#}")))?;
    for view in views {
        if view.item.item_ref != SET_ROUTING_ITEM {
            continue;
        }
        let facets = state
            .state_store
            .get_facets(&view.item.thread_id)
            .map_err(|error| HandlerError::Internal(format!("{error:#}")))?;
        let Some((_, record)) = facets.iter().find(|(key, _)| key == CHANGE_FACET) else {
            continue;
        };
        let Ok(mut record) = serde_json::from_str::<Value>(record) else {
            continue;
        };
        record["thread_id"] = json!(view.item.thread_id);
        return Ok(record);
    }
    Ok(Value::Null)
}

pub const DESCRIPTOR: ServiceDescriptor = ServiceDescriptor {
    service_ref: "service:models/routing",
    endpoint: "models.routing",
    availability: ServiceAvailability::Both,
    handler: |params, ctx, _proof, state| {
        Box::pin(async move {
            let req: Request = crate::handler_error::parse_request(params)?;
            handle(req, ctx, state).await.map_err(Into::into)
        })
    },
};
