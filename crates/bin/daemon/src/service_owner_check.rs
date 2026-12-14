//! The startup check of a service item's declared owner.

use std::collections::HashMap;

use serde_json::Value;

/// Refuses an item whose `owner` declaration is malformed, or names a record
/// kind that no owner resolver is registered for. A collection names a kind
/// too, but it is judged from the caller's own records, so it needs no
/// resolver.
pub fn check_service_owner(
    service_ref: &str,
    metadata_extra: &HashMap<String, Value>,
) -> Result<(), String> {
    match ryeos_app::service_owner::extract_service_owner(metadata_extra) {
        Err(refusal) => Err(format!("{}: {service_ref}: {refusal}", refusal.code())),
        Ok(ryeos_app::service_owner::ServiceOwner::Record { record_kind, .. })
            if !ryeos_api::owner_resolvers::registry()
                .kinds()
                .any(|kind| kind == record_kind) =>
        {
            Err(format!(
                "service_owner_kind_unresolvable: {service_ref}: the item names record kind `{record_kind}` but no owner resolver is registered for it"
            ))
        }
        Ok(_) => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn extra(owner: Value) -> HashMap<String, Value> {
        let mut extra = HashMap::new();
        extra.insert("owner".to_owned(), owner);
        extra.insert("non_owner_refusal".to_owned(), json!("not_found"));
        extra
    }

    #[test]
    fn a_record_kind_with_no_resolver_refuses_the_start_naming_item_and_kind() {
        let message = check_service_owner(
            "service:x/read",
            &extra(json!({"record_kind": "no-such-kind", "request_field": "id"})),
        )
        .unwrap_err();
        assert!(
            message.starts_with("service_owner_kind_unresolvable"),
            "{message}"
        );
        assert!(message.contains("service:x/read"), "{message}");
        assert!(message.contains("no-such-kind"), "{message}");
    }

    #[test]
    fn a_record_kind_with_a_resolver_passes() {
        check_service_owner(
            "service:x/read",
            &extra(json!({"record_kind": "thread", "request_field": "thread_id"})),
        )
        .unwrap();
    }

    #[test]
    fn a_collection_passes_without_a_resolver_for_its_kind() {
        let mut collection = HashMap::new();
        collection.insert(
            "owner".to_owned(),
            json!({"record_kind": "no-such-kind", "of": "caller"}),
        );
        check_service_owner("service:x/list", &collection).unwrap();
    }

    #[test]
    fn a_malformed_declaration_refuses_naming_the_item() {
        let message = check_service_owner("service:x/read", &HashMap::new()).unwrap_err();
        assert!(message.contains("service:x/read"), "{message}");
    }
}
