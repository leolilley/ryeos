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
    let clauses = extract_capability_by_value(fields)
        .map_err(|refusal| format!("{}: {refusal}", refusal.code()))?;
    let clause = match clauses.as_slice() {
        [] => return Err("the item has no `capability_by_value`".to_owned()),
        [clause] if clause.request_field == "stop" => clause,
        _ => return Err("its one clause is not on the `stop` field".to_owned()),
    };
    let mut named = clause.named();
    match (named.pop(), named.is_empty()) {
        (Some(added), true) if added.refusal_code.is_some() => Ok(added),
        _ => Err("it declares no single must-be-named capability with a refusal code".to_owned()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::collections::HashMap;

    fn fields(clause: Option<serde_json::Value>) -> HashMap<String, serde_json::Value> {
        clause
            .map(|clause| HashMap::from([("capability_by_value".to_owned(), json!([clause]))]))
            .unwrap_or_default()
    }

    fn stop_clause(request_field: &str, code: Option<&str>) -> serde_json::Value {
        let mut case = json!({
            "value": "now",
            "adds": "ryeos.execute.service.x/stop",
            "must_be_named": true,
        });
        if let Some(code) = code {
            case["refusal_code"] = json!(code);
        }
        json!({
            "request_field": request_field,
            "applies": "always",
            "cases": [case],
            "other_value": "nothing",
            "absent": "nothing",
        })
    }

    #[test]
    fn an_item_with_no_stop_declaration_is_refused_typed_and_never_a_default() {
        let none = requirement_in(&fields(None)).unwrap_err();
        assert!(none.contains("no `capability_by_value`"), "{none}");
        let other = requirement_in(&fields(Some(stop_clause("mode", Some("c"))))).unwrap_err();
        assert!(other.contains("`stop` field"), "{other}");
        let no_code = requirement_in(&fields(Some(stop_clause("stop", None)))).unwrap_err();
        assert!(no_code.contains("refusal code"), "{no_code}");
        let named = requirement_in(&fields(Some(stop_clause("stop", Some("c"))))).unwrap();
        assert_eq!(named.capability, "ryeos.execute.service.x/stop");
    }

    #[test]
    fn a_node_whose_submit_item_cannot_be_read_refuses_a_stop_with_a_typed_503() {
        // The shared test state's engine has no bundles, so the submit item is
        // missing: the remote route and the forwarding check both refuse here.
        let (_dir, _store, state) = crate::test_support::build_test_state();
        match stop_requirement(&state) {
            Err(HandlerError::Structured { code, status, body }) => {
                assert_eq!(code, "offline_stop_declaration_unavailable");
                assert_eq!(status, 503);
                assert_eq!(body["code"], code);
            }
            other => panic!("expected the typed refusal, got {other:?}"),
        }
    }

    #[test]
    fn a_refusal_without_a_stated_code_still_carries_a_typed_one() {
        let added = Added {
            capability: "ryeos.execute.service.x/stop".to_owned(),
            must_be_named: true,
            refusal_code: None,
        };
        let refusal = added.refusal();
        assert_eq!(
            refusal.code,
            ryeos_app::service_capability_clause::NAMED_CAPABILITY_REQUIRED
        );
        assert_eq!(refusal.body["code"], refusal.code);
    }
}
