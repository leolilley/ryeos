//! What a project's own `.ryeos` paths the UI bundle adds to the composed sync
//! table, read from the shipped manifests.

use std::fs;
use std::path::{Path, PathBuf};

use ryeos_state::project_sync::{SyncInclude, SyncIncludeDecl};

use crate::manifest::{BundleManifestSource, parse_current_manifest_body};

fn bundle_root(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../bundles")
        .join(name)
        .join(".ryeos")
}

fn kind_directory(kind: &str) -> Option<String> {
    ["core", "ryeos-ui"].iter().find_map(|bundle| {
        let path = bundle_root(bundle)
            .join("node/engine/kinds")
            .join(kind)
            .join(format!("{kind}.kind-schema.yaml"));
        let body = lillux::signature::strip_signature_lines(&fs::read_to_string(path).ok()?);
        let value: serde_yaml::Value = serde_yaml::from_str(&body).ok()?;
        value["location"]["directory"].as_str().map(str::to_owned)
    })
}

fn generated(name: &str) -> Vec<SyncIncludeDecl> {
    let root = bundle_root(name);
    let raw = fs::read_to_string(root.join("manifest.yaml")).unwrap();
    parse_current_manifest_body(
        &lillux::signature::strip_signature_lines(&raw),
        &root.join("manifest.yaml"),
    )
    .unwrap()
    .sync_include
}

/// The UI bundle's source and signed manifests agree, it declares exactly the
/// view, view set and Surface kinds, and the table composed with core's adds
/// those three roots and nothing under `.ryeos/services` or
/// `.ryeos/config/ryeos/ui`.
#[test]
fn the_ui_bundle_declares_views_view_sets_and_surfaces_only() {
    let source: BundleManifestSource = serde_yaml::from_str(
        &fs::read_to_string(bundle_root("ryeos-ui").join("manifest.source.yaml")).unwrap(),
    )
    .unwrap();
    let ui = generated("ryeos-ui");
    assert_eq!(
        source.sync_include, ui,
        "regenerate and re-sign bundles/ryeos-ui/.ryeos/manifest.yaml"
    );

    let core_only =
        SyncInclude::compose(&[("core".to_owned(), generated("core"))], &kind_directory).unwrap();
    let composed = SyncInclude::compose(
        &[
            ("core".to_owned(), generated("core")),
            ("ryeos-ui".to_owned(), ui),
        ],
        &kind_directory,
    )
    .unwrap();

    let roots = |table: &SyncInclude| -> std::collections::BTreeSet<String> {
        table.entries().iter().map(|e| e.root.clone()).collect()
    };
    let added: Vec<String> = roots(&composed)
        .difference(&roots(&core_only))
        .cloned()
        .collect();
    assert_eq!(
        added,
        vec![
            ".ryeos/surfaces".to_owned(),
            ".ryeos/view_sets".to_owned(),
            ".ryeos/views".to_owned(),
        ]
    );
    for root in roots(&composed) {
        assert!(
            root != ".ryeos/services" && !root.starts_with(".ryeos/config/ryeos/ui"),
            "the composed table declares {root}"
        );
    }
    for path in [
        ".ryeos/services/health.yaml",
        ".ryeos/config/ryeos/ui/layout.yaml",
    ] {
        assert!(composed.entry_for_path(path).is_none(), "{path} is carried");
    }
}
