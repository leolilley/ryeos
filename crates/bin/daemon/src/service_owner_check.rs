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
}
