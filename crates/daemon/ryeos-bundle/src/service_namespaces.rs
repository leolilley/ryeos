//! The service namespaces a bundle holds, and the rules that follow from them.
//!
//! A bundle's service namespaces are the first-level entries under its
//! `.ryeos/services/` tree: a directory, or a top-level item's own name. Two
//! installed bundles never hold the same one, so a capability naming a service
//! namespace names exactly one bundle's services. A service item that names
//! capabilities names at least one inside its own bundle's namespaces; any
//! further capability from another namespace only narrows who may call.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

/// Stable code of [`ServiceNamespaceTaken`].
pub const SERVICE_NAMESPACE_TAKEN_CODE: &str = "service_namespace_taken";
/// Stable code of [`CapabilityOutsideNamespace`].
pub const CAPABILITY_OUTSIDE_NAMESPACE_CODE: &str = "service_capability_outside_namespace";

/// The service namespaces of the bundle rooted at `bundle_root`.
pub fn service_namespaces(bundle_root: &Path) -> Result<BTreeSet<String>> {
    let services = bundle_root.join(ryeos_engine::AI_DIR).join("services");
    let mut namespaces = BTreeSet::new();
    let entries = match std::fs::read_dir(&services) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(namespaces),
        Err(error) => {
            return Err(error).with_context(|| format!("read {}", services.display()));
        }
    };
    for entry in entries {
        let entry = entry.with_context(|| format!("read {}", services.display()))?;
        let path = entry.path();
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .with_context(|| format!("{} is not a UTF-8 name", path.display()))?;
        if path.is_dir() {
            namespaces.insert(name.to_owned());
        } else if let Some(stem) = name.strip_suffix(".yaml") {
            namespaces.insert(stem.to_owned());
        }
    }
    Ok(namespaces)
}

/// Two bundles held one service namespace.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "{SERVICE_NAMESPACE_TAKEN_CODE}: service namespace `{namespace}` is held by bundles `{first}` and `{second}`; one bundle holds a namespace"
)]
pub struct ServiceNamespaceTaken {
    pub namespace: String,
    pub first: String,
    pub second: String,
}

/// Refuse a set of bundles of which two hold one service namespace.
pub fn refuse_taken_service_namespaces(
    bundles: &[(String, BTreeSet<String>)],
) -> Result<(), ServiceNamespaceTaken> {
    for (index, (first, held)) in bundles.iter().enumerate() {
        for (second, other) in &bundles[index + 1..] {
            if let Some(namespace) = held.intersection(other).next() {
                return Err(ServiceNamespaceTaken {
                    namespace: namespace.clone(),
                    first: first.clone(),
                    second: second.clone(),
                });
            }
        }
    }
    Ok(())
}

/// A service item names capabilities and none is inside its bundle's
/// namespaces.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "{CAPABILITY_OUTSIDE_NAMESPACE_CODE}: service item `{item}` names capabilities {capabilities:?} and none is in its own bundle's service namespaces {namespaces:?}"
)]
pub struct CapabilityOutsideNamespace {
    pub item: String,
    pub capabilities: Vec<String>,
    pub namespaces: BTreeSet<String>,
}

/// The service namespace a capability `ryeos.<verb>.service.<subject>` names.
fn service_capability_namespace(capability: &str) -> Option<&str> {
    let mut parts = capability.splitn(4, '.');
    let (Some("ryeos"), Some(_verb), Some("service"), Some(subject)) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return None;
    };
    subject.split('/').next()
}

/// Refuse an item whose non-empty capability list names nothing inside
/// `namespaces`. An empty list is the loader's own refusal, not this one's.
pub fn check_service_capabilities(
    item: &str,
    capabilities: &[String],
    namespaces: &BTreeSet<String>,
) -> Result<(), CapabilityOutsideNamespace> {
    if capabilities.is_empty()
        || capabilities.iter().any(|capability| {
            service_capability_namespace(capability).is_some_and(|ns| namespaces.contains(ns))
        })
    {
        return Ok(());
    }
    Err(CapabilityOutsideNamespace {
        item: item.to_owned(),
        capabilities: capabilities.to_vec(),
        namespaces: namespaces.clone(),
    })
}

/// Every service item file under `bundle_root`, as `(item path relative to the
/// services tree, file)`.
pub fn service_item_files(bundle_root: &Path) -> Result<Vec<(String, PathBuf)>> {
    fn walk(root: &Path, dir: &Path, out: &mut Vec<(String, PathBuf)>) -> Result<()> {
        let entries = match std::fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error).with_context(|| format!("read {}", dir.display())),
        };
        for entry in entries {
            let path = entry?.path();
            if path.is_dir() {
                walk(root, &path, out)?;
            } else if path.extension().and_then(|ext| ext.to_str()) == Some("yaml") {
                let relative = path.strip_prefix(root).unwrap_or(&path).with_extension("");
                out.push((relative.to_string_lossy().into_owned(), path));
            }
        }
        Ok(())
    }
    let services = bundle_root.join(ryeos_engine::AI_DIR).join("services");
    let mut out = Vec::new();
    walk(&services, &services, &mut out)?;
    out.sort();
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    fn caps(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    #[test]
    fn two_bundles_holding_one_namespace_are_refused_naming_it_and_both() {
        let refusal = refuse_taken_service_namespaces(&[
            ("a".to_owned(), set(&["x", "shared"])),
            ("b".to_owned(), set(&["shared"])),
        ])
        .unwrap_err();
        assert_eq!(refusal.namespace, "shared");
        assert_eq!(
            (refusal.first.as_str(), refusal.second.as_str()),
            ("a", "b")
        );
        assert!(
            refusal
                .to_string()
                .starts_with(SERVICE_NAMESPACE_TAKEN_CODE)
        );
    }

    #[test]
    fn disjoint_namespaces_pass() {
        refuse_taken_service_namespaces(&[
            ("a".to_owned(), set(&["x"])),
            ("b".to_owned(), set(&["y"])),
        ])
        .unwrap();
    }

    #[test]
    fn an_item_naming_only_foreign_capabilities_is_refused_naming_item_and_capability() {
        let refusal = check_service_capabilities(
            "service:ui/a",
            &caps(&["ryeos.execute.service.node/locality/groups"]),
            &set(&["ui"]),
        )
        .unwrap_err();
        assert_eq!(refusal.item, "service:ui/a");
        assert!(refusal.to_string().contains("node/locality/groups"));
        assert!(
            refusal
                .to_string()
                .starts_with(CAPABILITY_OUTSIDE_NAMESPACE_CODE)
        );
    }

    #[test]
    fn a_foreign_capability_beside_an_own_one_passes() {
        check_service_capabilities(
            "service:ui/a",
            &caps(&[
                "ryeos.execute.service.node/locality/groups",
                "ryeos.execute.service.ui/a",
            ]),
            &set(&["ui"]),
        )
        .unwrap();
    }

    #[test]
    fn a_top_level_item_names_its_own_namespace_without_a_slash() {
        check_service_capabilities(
            "service:fetch",
            &caps(&["ryeos.execute.service.fetch"]),
            &set(&["fetch"]),
        )
        .unwrap();
    }

    #[test]
    fn an_empty_list_is_not_this_rules_refusal() {
        check_service_capabilities("service:ui/a", &[], &set(&["ui"])).unwrap();
    }

    #[test]
    fn a_capability_of_another_kind_is_not_a_service_namespace_name() {
        assert!(
            check_service_capabilities(
                "service:ui/a",
                &caps(&["ryeos.execute.tool.ui/a"]),
                &set(&["ui"]),
            )
            .is_err()
        );
    }

    #[test]
    fn namespaces_are_the_first_level_entries_of_the_services_tree() {
        let root = tempfile::tempdir().unwrap();
        let services = root.path().join(".ryeos/services");
        std::fs::create_dir_all(services.join("ui/deeper")).unwrap();
        std::fs::write(services.join("fetch.yaml"), "").unwrap();
        std::fs::write(services.join("ui/deeper/x.yaml"), "").unwrap();
        assert_eq!(
            service_namespaces(root.path()).unwrap(),
            set(&["fetch", "ui"])
        );
        let empty = tempfile::tempdir().unwrap();
        assert!(service_namespaces(empty.path()).unwrap().is_empty());
    }

    #[test]
    fn every_shipped_bundle_holds_its_namespaces_alone_and_names_one_of_its_own() {
        let bundles = ryeos_engine::test_support::workspace_root().join("bundles");
        let mut held = Vec::new();
        for entry in std::fs::read_dir(&bundles).unwrap() {
            let root = entry.unwrap().path();
            if !root.join(".ryeos/services").is_dir() {
                continue;
            }
            let namespaces = service_namespaces(&root).unwrap();
            for (item, file) in service_item_files(&root).unwrap() {
                let text = std::fs::read_to_string(&file).unwrap();
                let body = lillux::signature::strip_signature_lines(&text);
                let value: serde_yaml::Value = serde_yaml::from_str(&body).unwrap();
                let capabilities: Vec<String> = value
                    .get("required_caps")
                    .and_then(serde_yaml::Value::as_sequence)
                    .map(|list| {
                        list.iter()
                            .filter_map(|entry| entry.as_str().map(str::to_owned))
                            .collect()
                    })
                    .unwrap_or_default();
                check_service_capabilities(&format!("service:{item}"), &capabilities, &namespaces)
                    .unwrap();
            }
            held.push((
                root.file_name().unwrap().to_string_lossy().into_owned(),
                namespaces,
            ));
        }
        assert!(held.len() >= 4, "the shipped bundles were not found");
        refuse_taken_service_namespaces(&held).unwrap();
    }
}
