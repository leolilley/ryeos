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

/// Refuses a bundle's service item whose non-empty capability list names
/// nothing inside the service namespaces its bundle holds. `source_path` is
/// the item's file under `<bundle>/.ryeos/services/`; an item that is not under
/// such a tree (a project or user item) is judged by its loader, not here.
pub fn check_service_capability_namespace(
    service_ref: &str,
    source_path: &std::path::Path,
    metadata_extra: &HashMap<String, Value>,
) -> Result<(), String> {
    let Some(bundle_root) = source_path
        .ancestors()
        .find(|ancestor| ancestor.file_name().is_some_and(|name| name == "services"))
        .and_then(std::path::Path::parent)
        .filter(|ai_dir| {
            ai_dir
                .file_name()
                .is_some_and(|name| name == ryeos_engine::AI_DIR)
        })
        .and_then(std::path::Path::parent)
    else {
        return Ok(());
    };
    let namespaces =
        ryeos_bundle::service_namespaces::service_namespaces(bundle_root).map_err(|error| {
            format!("{service_ref}: read the bundle's service namespaces: {error:#}")
        })?;
    let capabilities = ryeos_app::service_registry::extract_required_caps(metadata_extra);
    ryeos_bundle::service_namespaces::check_service_capabilities(
        service_ref,
        &capabilities,
        &namespaces,
    )
    .map_err(|refusal| refusal.to_string())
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

    #[test]
    fn an_item_whose_capabilities_are_all_foreign_to_its_bundle_refuses_the_start() {
        let root = tempfile::tempdir().unwrap();
        let services = root.path().join(".ryeos/services");
        std::fs::create_dir_all(services.join("ui")).unwrap();
        let item = services.join("ui/a.yaml");
        std::fs::write(&item, "").unwrap();
        let mut extra = HashMap::new();
        extra.insert(
            "required_caps".to_owned(),
            json!(["ryeos.execute.service.node/locality/groups"]),
        );
        let message =
            check_service_capability_namespace("service:ui/a", &item, &extra).unwrap_err();
        assert!(
            message.starts_with("service_capability_outside_namespace"),
            "{message}"
        );
        assert!(message.contains("service:ui/a") && message.contains("node/locality/groups"));
        extra.insert(
            "required_caps".to_owned(),
            json!([
                "ryeos.execute.service.ui/a",
                "ryeos.execute.service.node/locality/groups"
            ]),
        );
        check_service_capability_namespace("service:ui/a", &item, &extra).unwrap();
    }

    #[test]
    fn an_item_outside_a_bundle_services_tree_is_not_judged_here() {
        let mut extra = HashMap::new();
        extra.insert(
            "required_caps".to_owned(),
            json!(["ryeos.execute.service.x/y"]),
        );
        check_service_capability_namespace(
            "service:p/q",
            std::path::Path::new("/project/.ryeos/other/q.yaml"),
            &extra,
        )
        .unwrap();
    }
}
