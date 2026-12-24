//! What the signed `offline-operations/submit` item declares about a stop.
//!
//! The capability a stop needs, that a grant must name it, and the code a
//! caller without it is answered with are the item's `capability_by_value`
//! clause on its `stop` field. The gate judges a caller from that clause; the
//! submit handler (for the node that forwarded a delivery) and the remote
//! route (for what a delegation lends) read the same clause through here, so
//! each judges by the item and none by a constant of its own.

use ryeos_app::service_capability_clause::{Added, extract_capability_by_value};
use ryeos_app::state::AppState;
use serde_json::json;

use crate::handler_error::{HandlerError, HandlerResult};

use super::service_bounds::verified_service_item;

/// The item whose clause on `stop` declares the stop's capability.
pub const SUBMIT_ITEM: &str = "service:offline-operations/submit";

/// The capability a stop needs, as the submit item declares it. Refused typed
/// when the node has no such item or it declares none.
pub fn stop_requirement(state: &AppState) -> HandlerResult<Added> {
    let unavailable = |why: String| HandlerError::Structured {
        code: "offline_stop_declaration_unavailable".to_owned(),
        status: 503,
        body: json!({
            "code": "offline_stop_declaration_unavailable",
            "message": format!("{SUBMIT_ITEM} does not declare the stop's capability: {why}"),
        }),
    };
    let item = verified_service_item(state, SUBMIT_ITEM)
        .map_err(|error| unavailable(format!("{error:#}")))?;
    requirement_in(&item.resolved.metadata.extra).map_err(unavailable)
}

/// The stop's declaration in an item's fields.
pub fn requirement_in(
    fields: &std::collections::HashMap<String, serde_json::Value>,
) -> Result<Added, String> {
    let clause = extract_capability_by_value(fields)
        .map_err(|refusal| format!("{}: {refusal}", refusal.code()))?
        .ok_or_else(|| "the item has no `capability_by_value`".to_owned())?;
    if clause.request_field != "stop" {
        return Err("its clause is not on the `stop` field".to_owned());
    }
    let mut named = clause.named();
    match (named.pop(), named.is_empty()) {
        (Some(added), true) if added.refusal_code.is_some() => Ok(added),
        _ => Err("it declares no single must-be-named capability with a refusal code".to_owned()),
    }
}
