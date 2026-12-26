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
    let owner = match ryeos_app::service_owner::extract_service_owner(metadata_extra) {
        Err(refusal) => return Err(format!("{}: {service_ref}: {refusal}", refusal.code())),
        Ok(ryeos_app::service_owner::ServiceOwner::Record { record_kind, .. })
            if !ryeos_api::owner_resolvers::registry()
                .kinds()
                .any(|kind| kind == record_kind) =>
        {
            return Err(format!(
                "service_owner_kind_unresolvable: {service_ref}: the item names record kind `{record_kind}` but no owner resolver is registered for it"
            ));
        }
        Ok(owner) => {
            if let ryeos_app::service_owner::ServiceOwner::Records { records, .. } = &owner {
                let known: Vec<_> = ryeos_api::owner_resolvers::registry().kinds().collect();
                if let Some((kind, _)) = records
                    .iter()
                    .find(|(kind, _)| !known.contains(&kind.as_str()))
                {
                    return Err(format!(
                        "service_owner_kind_unresolvable: {service_ref}: the item names record kind `{kind}` but no owner resolver is registered for it"
                    ));
                }
            }
            owner
        }
    };
    let refused = |refusal: ryeos_app::service_capability_clause::ClauseRefusal| {
        format!("{}: {service_ref}: {refusal}", refusal.code())
    };
    for clause in
        ryeos_app::service_capability_clause::admitted_capability_by_value(metadata_extra, &owner)
            .map_err(refused)?
    {
        ryeos_app::service_capability_clause::check_declared_by(
            &clause,
            &ryeos_api::value_resolvers::registry(),
        )
        .map_err(refused)?;
    }
    Ok(())
}

/// Refuses a service item that carries a top-level field its kind's contract
/// does not declare (a leftover `class`, a misspelt key). The declared keys
/// are read from the contract, the one source; no field is named here.
pub fn check_service_fields(
    service_ref: &str,
    source_path: &std::path::Path,
    contract: &ryeos_engine::contracts::ValueShape,
) -> Result<(), String> {
    let text = std::fs::read_to_string(source_path).map_err(|error| {
        format!("service_field_unreadable: {service_ref}: read the item: {error}")
    })?;
    let value: serde_yaml::Value = serde_yaml::from_str(&text).map_err(|error| {
        format!("service_field_unreadable: {service_ref}: parse the item: {error}")
    })?;
    let Some(fields) = value.as_mapping() else {
        return Err(format!(
            "service_field_unreadable: {service_ref}: the item is not a mapping"
        ));
    };
    for key in fields.keys() {
        let Some(name) = key.as_str() else {
            return Err(format!(
                "service_field_unknown: {service_ref}: a field name is not a string"
            ));
        };
        if !contract.required.contains_key(name) && !contract.optional.contains_key(name) {
            return Err(format!(
                "service_field_unknown: {service_ref}: unknown field `{name}`"
            ));
        }
    }
    Ok(())
}

/// Refuses a service item whose `limits` are not exactly the ones its handler
/// reads: a bound the handler needs and the item lacks has no default in
/// code, and a bound no handler reads is a stray key.
pub fn check_service_limits(
    service_ref: &str,
    metadata_extra: &HashMap<String, Value>,
    read_by_handler: &[&str],
) -> Result<(), String> {
    let limits = ryeos_app::service_registry::extract_service_limits(metadata_extra)
        .map_err(|error| format!("service_limit_invalid: {service_ref}: {error:#}"))?;
    if let Some(missing) = read_by_handler
        .iter()
        .find(|name| limits.get(name).is_none())
    {
        return Err(format!(
            "service_limit_missing: {service_ref}: the item must declare the `{missing}` limit"
        ));
    }
    if let Some(unknown) = limits.names().find(|name| !read_by_handler.contains(name)) {
        return Err(format!(
            "service_limit_unknown: {service_ref}: the handler reads no `{unknown}` limit"
        ));
    }
    Ok(())
}

/// Refuses a service item whose media-type declaration is not exactly what its
/// handler reads, typed and naming the field.
pub fn check_service_media_types(
    service_ref: &str,
    metadata_extra: &HashMap<String, Value>,
    read_by_handler: bool,
) -> Result<(), String> {
    let limits = ryeos_app::service_registry::extract_service_limits(metadata_extra)
        .map_err(|error| format!("service_limit_invalid: {service_ref}: {error:#}"))?;
    ryeos_app::service_media_types::check_service_media_types(
        metadata_extra,
        &limits,
        read_by_handler,
    )
    .map_err(|refusal| format!("{}: {service_ref}: {refusal}", refusal.code()))
}

/// The service namespaces of every installed bundle, read once at start.
pub struct InstalledServiceNamespaces {
    bundles: Vec<(
        String,
        std::path::PathBuf,
        std::collections::BTreeSet<String>,
    )>,
}

impl InstalledServiceNamespaces {
    /// Reads each installed bundle's service namespaces and refuses the start
    /// when two bundles hold one (`service_namespace_taken`, naming the
    /// namespace and both bundles). The install preflight refuses the same
    /// overlap early; this is the check for a bundle tree placed by any other
    /// path, or installed before the rule.
    pub fn read(roots: &ryeos_engine::item_resolution::ResolutionRoots) -> Result<Self, String> {
        let mut bundles = Vec::new();
        for root in &roots.ordered {
            let ryeos_engine::contracts::ItemSourceRoot::Bundle { name } = &root.identity else {
                continue;
            };
            let Some(bundle_root) = root.ai_root.parent() else {
                continue;
            };
            let namespaces = ryeos_bundle::service_namespaces::service_namespaces(bundle_root)
                .map_err(|error| {
                    format!("read the service namespaces of bundle `{name}`: {error:#}")
                })?;
            bundles.push((name.clone(), bundle_root.to_path_buf(), namespaces));
        }
        let held = bundles
            .iter()
            .map(|(name, _, namespaces)| (name.clone(), namespaces.clone()))
            .collect::<Vec<_>>();
        ryeos_bundle::service_namespaces::refuse_taken_service_namespaces(&held)
            .map_err(|refusal| refusal.to_string())?;
        Ok(Self { bundles })
    }

    /// Refuses a bundle's service item whose non-empty capability list names
    /// nothing inside the service namespaces its bundle holds. The services
    /// registry admits only trusted items, which are bundle items; an item
    /// under no installed bundle is not judged here.
    pub fn check_item(
        &self,
        service_ref: &str,
        source_path: &std::path::Path,
        metadata_extra: &HashMap<String, Value>,
    ) -> Result<(), String> {
        let Some((_, _, namespaces)) = self
            .bundles
            .iter()
            .find(|(_, root, _)| source_path.starts_with(root))
        else {
            return Ok(());
        };
        let capabilities = ryeos_app::service_registry::extract_required_caps(metadata_extra);
        ryeos_bundle::service_namespaces::check_service_capabilities(
            service_ref,
            &capabilities,
            namespaces,
        )
        .map_err(|refusal| refusal.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn limits(value: Value) -> HashMap<String, Value> {
        HashMap::from([("limits".to_owned(), value)])
    }

    #[test]
    fn a_service_item_declares_exactly_the_limits_its_handler_reads() {
        let read = ["max_scanned_events"];
        check_service_limits(
            "service:events/chain_replay",
            &limits(json!({"max_scanned_events": 8})),
            &read,
        )
        .unwrap();

        let missing = check_service_limits("service:events/chain_replay", &HashMap::new(), &read)
            .unwrap_err();
        assert!(missing.starts_with("service_limit_missing: "), "{missing}");
        assert!(missing.contains("max_scanned_events"), "{missing}");

        let stray = check_service_limits(
            "service:threads/get",
            &limits(json!({"max_scanned_events": 8})),
            &[],
        )
        .unwrap_err();
        assert!(stray.starts_with("service_limit_unknown: "), "{stray}");

        let invalid = check_service_limits(
            "service:events/chain_replay",
            &limits(json!({"max_scanned_events": 0})),
            &read,
        )
        .unwrap_err();
        assert!(invalid.starts_with("service_limit_invalid: "), "{invalid}");
    }

    #[test]
    fn a_replay_item_without_the_byte_budget_refuses_the_start() {
        for (service, others) in [
            ("service:events/replay", json!({})),
            (
                "service:events/chain_replay",
                json!({"max_scanned_events": 8}),
            ),
        ] {
            let read = ryeos_api::handlers::declared_limits(service);
            let missing = check_service_limits(service, &limits(others.clone()), read).unwrap_err();
            assert_eq!(
                missing,
                format!(
                    "service_limit_missing: {service}: the item must declare the `max_replay_bytes` limit"
                )
            );
            let mut declared = others;
            declared["max_replay_bytes"] = json!(6291456);
            check_service_limits(service, &limits(declared), read).unwrap();
        }
    }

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
    fn a_malformed_capability_clause_refuses_the_start_naming_the_item() {
        let mut item = extra(json!({"record_kind": "thread", "request_field": "thread_id"}));
        item.insert(
            "capability_by_value".to_owned(),
            json!([{
                "request_field": "intent",
                "applies": "record_named",
                "cases": [{"value": "interrupt", "adds": "ryeos.act.thread.interrupt", "must_be_named": false}],
                "other_value": "refused",
                "absent": "nothing",
            }]),
        );
        let message = check_service_owner("service:x/act", &item).unwrap_err();
        assert!(
            message.starts_with("service_capability_clause_applies_invalid: service:x/act"),
            "{message}"
        );
    }

    #[test]
    fn a_capability_clause_in_the_old_single_mapping_form_refuses_the_start_naming_the_item() {
        let mut item = extra(json!({"record_kind": "thread", "request_field": "thread_id"}));
        item.insert(
            "capability_by_value".to_owned(),
            json!({
                "request_field": "intent",
                "applies": "always",
                "cases": [{"value": "interrupt", "adds": "ryeos.act.thread.interrupt", "must_be_named": false}],
                "other_value": "refused",
                "absent": "nothing",
            }),
        );
        let message = check_service_owner("service:x/act", &item).unwrap_err();
        assert!(
            message.starts_with("service_capability_clause_list_required: service:x/act"),
            "{message}"
        );
    }

    #[test]
    fn a_clause_naming_an_unregistered_resolver_refuses_the_start_naming_the_item() {
        let mut item = extra(json!({"record_kind": "chain", "request_field": "chain_root_id"}));
        item.insert(
            "capability_by_value".to_owned(),
            json!([{
                "request_field": "route_id",
                "declared_by": {"resolver": "no_such_resolver", "record_field": "chain_root_id"},
                "applies": "always",
                "cases": [{"value": "followup", "adds": "ryeos.act.thread.followup", "must_be_named": false}],
                "other_value": "refused",
                "absent": "refused",
            }]),
        );
        let message = check_service_owner("service:x/route", &item).unwrap_err();
        assert!(
            message.starts_with("service_capability_clause_source_unknown: service:x/route"),
            "{message}"
        );
        item.get_mut("capability_by_value").unwrap()[0]["declared_by"]["resolver"] =
            json!("session_route");
        check_service_owner("service:x/route", &item).unwrap();
    }

    #[test]
    fn a_malformed_declaration_refuses_naming_the_item() {
        let message = check_service_owner("service:x/read", &HashMap::new()).unwrap_err();
        assert!(message.contains("service:x/read"), "{message}");
    }

    fn roots_of(
        bundles: &[(&str, &std::path::Path)],
    ) -> ryeos_engine::item_resolution::ResolutionRoots {
        use ryeos_engine::contracts::{ItemSourceRoot, ItemSpace};
        ryeos_engine::item_resolution::ResolutionRoots {
            ordered: bundles
                .iter()
                .map(
                    |(name, root)| ryeos_engine::item_resolution::ResolutionRoot {
                        space: ItemSpace::Bundle,
                        identity: ItemSourceRoot::Bundle {
                            name: (*name).to_owned(),
                        },
                        label: format!("bundle:{name}"),
                        ai_root: root.join(".ryeos"),
                        content_root: None,
                    },
                )
                .collect(),
            owned_namespaces: Vec::new(),
            logical_project: ryeos_engine::contracts::LogicalProject::Absent(
                ryeos_engine::contracts::LogicalProjectAbsence::Projectless,
            ),
        }
    }

    fn bundle_with(dir: &std::path::Path, namespaces: &[&str]) {
        for namespace in namespaces {
            std::fs::create_dir_all(dir.join(".ryeos/services").join(namespace)).unwrap();
        }
    }

    #[test]
    fn two_installed_bundles_holding_one_namespace_refuse_the_start_naming_both() {
        let (first, second) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        bundle_with(first.path(), &["bundle-catalog", "x"]);
        bundle_with(second.path(), &["bundle-catalog"]);
        let roots = roots_of(&[
            ("bundle-release", first.path()),
            ("bundle-source", second.path()),
        ]);
        let message = InstalledServiceNamespaces::read(&roots).err().unwrap();
        assert!(message.starts_with("service_namespace_taken"), "{message}");
        for needle in ["bundle-catalog", "bundle-release", "bundle-source"] {
            assert!(message.contains(needle), "{message}");
        }
    }

    #[test]
    fn an_item_whose_capabilities_are_all_foreign_to_its_bundle_refuses_the_start() {
        let root = tempfile::tempdir().unwrap();
        bundle_with(root.path(), &["ui"]);
        let item = root.path().join(".ryeos/services/ui/a.yaml");
        std::fs::write(&item, "").unwrap();
        let installed = InstalledServiceNamespaces::read(&roots_of(&[("b", root.path())])).unwrap();
        let mut extra = HashMap::new();
        extra.insert(
            "required_caps".to_owned(),
            json!(["ryeos.execute.service.node/locality/groups"]),
        );
        let message = installed
            .check_item("service:ui/a", &item, &extra)
            .unwrap_err();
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
        installed.check_item("service:ui/a", &item, &extra).unwrap();
    }

    #[test]
    fn an_item_under_no_installed_bundle_is_not_judged_here() {
        let installed = InstalledServiceNamespaces::read(&roots_of(&[])).unwrap();
        let mut extra = HashMap::new();
        extra.insert(
            "required_caps".to_owned(),
            json!(["ryeos.execute.service.x/y"]),
        );
        installed
            .check_item(
                "service:p/q",
                std::path::Path::new("/project/q.yaml"),
                &extra,
            )
            .unwrap();
    }
    fn shipped_service_contract() -> ryeos_engine::contracts::ValueShape {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
        let schema = std::fs::read_to_string(
            root.join("bundles/core/.ryeos/node/engine/kinds/service/service.kind-schema.yaml"),
        )
        .unwrap();
        let value: serde_yaml::Value = serde_yaml::from_str(&schema).unwrap();
        serde_yaml::from_value(value["composed_value_contract"].clone()).unwrap()
    }

    fn item_file(body: &str) -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("item.yaml");
        std::fs::write(&path, body).unwrap();
        (dir, path)
    }

    #[test]
    fn a_leftover_class_field_refuses_the_start_naming_item_and_field() {
        let contract = shipped_service_contract();
        let (_dir, path) =
            item_file("kind: service\nname: x/read\nendpoint: x.read\nclass: operator_only\n");
        let message = check_service_fields("service:x/read", &path, &contract).unwrap_err();
        assert!(message.starts_with("service_field_unknown"), "{message}");
        assert!(message.contains("service:x/read"), "{message}");
        assert!(message.contains("`class`"), "{message}");
    }

    #[test]
    fn any_other_stray_field_is_refused_the_same_way() {
        let contract = shipped_service_contract();
        let (_dir, path) =
            item_file("kind: service\nname: x/read\nendpoint: x.read\nrequired_cap: []\n");
        let message = check_service_fields("service:x/read", &path, &contract).unwrap_err();
        assert!(message.contains("`required_cap`"), "{message}");
    }

    #[test]
    fn every_shipped_service_item_carries_only_declared_fields() {
        let contract = shipped_service_contract();
        let bundles = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../bundles");
        let mut checked = 0;
        let mut stack = vec![bundles];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.extension().is_some_and(|ext| ext == "yaml")
                    && path.components().any(|part| part.as_os_str() == ".ryeos")
                    && path.components().any(|part| part.as_os_str() == "services")
                    && std::fs::read_to_string(&path)
                        .unwrap()
                        .lines()
                        .any(|line| line == "kind: service")
                {
                    check_service_fields(&path.display().to_string(), &path, &contract)
                        .unwrap_or_else(|message| panic!("{message}"));
                    checked += 1;
                }
            }
        }
        assert!(checked > 300, "walked {checked} items");
    }

    /// Every service item a bundle in this repository ships states
    /// `requires_fresh_act` itself, so a new service cannot forget it and no
    /// list in code decides which services need the person's own act.
    #[test]
    fn every_shipped_service_item_states_whether_it_requires_a_fresh_act() {
        let bundles = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../bundles");
        let mut checked = 0;
        let mut fresh = 0;
        let mut stack = vec![bundles];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    stack.push(path);
                    continue;
                }
                if !(path.extension().is_some_and(|ext| ext == "yaml")
                    && path.components().any(|part| part.as_os_str() == ".ryeos")
                    && path.components().any(|part| part.as_os_str() == "services"))
                {
                    continue;
                }
                let text = std::fs::read_to_string(&path).unwrap();
                if !text.lines().any(|line| line == "kind: service") {
                    continue;
                }
                let fields: std::collections::HashMap<String, serde_json::Value> =
                    serde_yaml::from_str(&text)
                        .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
                match ryeos_app::service_registry::extract_requires_fresh_act(&fields) {
                    Ok(true) => fresh += 1,
                    Ok(false) => {}
                    Err(refusal) => panic!("{}: {}: {refusal}", path.display(), refusal.code()),
                }
                checked += 1;
            }
        }
        assert!(checked > 300, "walked {checked} items");
        assert!(fresh > 0, "no shipped service requires a fresh act");
    }
}
