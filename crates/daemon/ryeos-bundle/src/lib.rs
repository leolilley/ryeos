pub mod dependency_plan;
pub mod installed;
pub mod lane;
pub mod manifest;
pub mod pictures;
pub mod plan;
pub mod preflight;
pub mod requirements;
pub mod runtime_authority;
pub mod service_namespaces;
pub mod signer_standing;
pub mod update;

/// The item namespace a release build's per-release recipes are written
/// under, inside the execution workspace's project space. No bundle may be
/// named for it or declare it in `owns_namespaces`, so the project-space
/// recipes resolve there without shadowing any installed bundle.
///
/// A macro, so `concat!` can build the `&'static str` recipe refs from the
/// same literal the directory constant uses.
#[macro_export]
macro_rules! release_execution_namespace {
    () => {
        "release-execution"
    };
}

/// See [`release_execution_namespace!`].
pub const RELEASE_EXECUTION_NAMESPACE: &str = release_execution_namespace!();

/// The Config ref of a per-release recipe file in the release-execution
/// namespace, e.g. `release_execution_recipe_ref!("native-build-products")`.
#[macro_export]
macro_rules! release_execution_recipe_ref {
    ($file:literal) => {
        concat!(
            "config:",
            $crate::release_execution_namespace!(),
            "/",
            $file
        )
    };
}

/// The execute capability that names a release-execution recipe file, e.g.
/// `release_execution_capability!("native-build-products")`.
#[macro_export]
macro_rules! release_execution_capability {
    ($file:literal) => {
        concat!(
            "ryeos.execute.config.",
            $crate::release_execution_namespace!(),
            "/",
            $file
        )
    };
}

/// The Config ref for a release-execution recipe file name without the
/// `.yaml` suffix.
pub fn release_execution_recipe_ref(file_stem: &str) -> String {
    format!("config:{RELEASE_EXECUTION_NAMESPACE}/{file_stem}")
}

/// Refuse a bundle that is named for, or declares in `owns_namespaces`, the
/// release-execution namespace. Both would let an installed bundle take the
/// namespace the release workspace's recipes resolve under.
pub fn refuse_reserved_release_execution_namespace(
    bundle_name: &str,
    owned_namespaces: &[String],
) -> Result<(), ReservedNamespaceRefusal> {
    let first_segment = |namespace: &str| namespace.split('/').next().map(str::to_owned);
    let claims_reserved = bundle_name == RELEASE_EXECUTION_NAMESPACE
        || owned_namespaces
            .iter()
            .any(|ns| first_segment(ns).as_deref() == Some(RELEASE_EXECUTION_NAMESPACE));
    if claims_reserved {
        return Err(ReservedNamespaceRefusal {
            bundle: bundle_name.to_owned(),
            namespace: RELEASE_EXECUTION_NAMESPACE.to_owned(),
        });
    }
    Ok(())
}

/// A bundle claimed a namespace the node reserves. Carries the stable code
/// `bundle_namespace_reserved` as a structured field.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "bundle `{bundle}` is refused: the `{namespace}` namespace is reserved for release workspaces and no bundle may be named for it or declare it in `owns_namespaces`"
)]
pub struct ReservedNamespaceRefusal {
    pub bundle: String,
    pub namespace: String,
}

impl ReservedNamespaceRefusal {
    /// Stable machine-readable code for this refusal.
    pub const CODE: &'static str = "bundle_namespace_reserved";
}

#[cfg(test)]
mod reserved_namespace_tests {
    use super::*;

    fn owned(namespaces: &[&str]) -> Vec<String> {
        namespaces.iter().map(|n| (*n).to_owned()).collect()
    }

    #[test]
    fn a_bundle_named_for_the_namespace_is_refused() {
        let refusal = refuse_reserved_release_execution_namespace("release-execution", &[])
            .expect_err("the namespace name is reserved");
        assert_eq!(refusal.bundle, "release-execution");
        assert_eq!(refusal.namespace, "release-execution");
        assert_eq!(ReservedNamespaceRefusal::CODE, "bundle_namespace_reserved");
    }

    #[test]
    fn a_bundle_declaring_the_namespace_is_refused_by_name_and_namespace() {
        for claim in [&["release-execution"][..], &["release-execution/sub"][..]] {
            let refusal = refuse_reserved_release_execution_namespace("squatter", &owned(claim))
                .expect_err("declaring the namespace is refused");
            assert_eq!(refusal.bundle, "squatter");
            assert_eq!(refusal.namespace, "release-execution");
            let text = refusal.to_string();
            assert!(
                text.contains("squatter") && text.contains("release-execution"),
                "{text}"
            );
        }
    }

    #[test]
    fn other_names_and_namespaces_are_admitted() {
        refuse_reserved_release_execution_namespace("bundle-release", &owned(&["ryeos/core"]))
            .unwrap();
        refuse_reserved_release_execution_namespace(
            "acme",
            &owned(&["release-execution-tools", "acme/release-execution"]),
        )
        .unwrap();
    }

    /// No bundle in this repository is named for the namespace or declares it,
    /// so the workspace recipes written there never shadow an installed bundle.
    #[test]
    fn no_repository_bundle_is_named_for_or_owns_the_release_execution_namespace() {
        let bundles = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../bundles");
        let mut checked = 0;
        for entry in std::fs::read_dir(&bundles).expect("read the repository bundles directory") {
            let entry = entry.unwrap();
            if !entry.file_type().unwrap().is_dir() {
                continue;
            }
            let directory = entry.file_name().to_string_lossy().into_owned();
            assert_ne!(
                directory, RELEASE_EXECUTION_NAMESPACE,
                "a bundle directory is named for the reserved namespace"
            );
            for manifest in ["manifest.source.yaml", "manifest.yaml"] {
                let path = entry.path().join(".ryeos").join(manifest);
                let Ok(text) = std::fs::read_to_string(&path) else {
                    continue;
                };
                let body = lillux::signature::strip_signature_lines(&text);
                let value: serde_yaml::Value = serde_yaml::from_str(&body)
                    .unwrap_or_else(|error| panic!("parse {}: {error}", path.display()));
                let name = value
                    .get("name")
                    .and_then(serde_yaml::Value::as_str)
                    .unwrap_or_default()
                    .to_owned();
                let owned: Vec<String> = value
                    .get("owns_namespaces")
                    .and_then(serde_yaml::Value::as_sequence)
                    .map(|items| {
                        items
                            .iter()
                            .filter_map(|item| item.as_str().map(str::to_owned))
                            .collect()
                    })
                    .unwrap_or_default();
                refuse_reserved_release_execution_namespace(&name, &owned)
                    .unwrap_or_else(|refusal| panic!("{}: {refusal}", path.display()));
                checked += 1;
            }
        }
        assert!(checked > 0, "no bundle manifests were found to check");
    }

    #[test]
    fn the_refusal_survives_anyhow_context_as_a_typed_error() {
        let error = anyhow::Error::new(ReservedNamespaceRefusal {
            bundle: "squatter".to_owned(),
            namespace: RELEASE_EXECUTION_NAMESPACE.to_owned(),
        })
        .context("preflight");
        assert!(error.downcast_ref::<ReservedNamespaceRefusal>().is_some());
    }

    #[test]
    fn recipe_refs_derive_from_the_namespace_constant() {
        assert_eq!(
            release_execution_recipe_ref!("native-build-products"),
            "config:release-execution/native-build-products"
        );
        assert_eq!(
            release_execution_recipe_ref("native-build-products"),
            release_execution_recipe_ref!("native-build-products")
        );
    }
}

// X-90 throwaway: whole-repository timing proof, not for merge.
