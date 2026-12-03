//! Every Surface a session opens first draws its theme's picture: each
//! Surface a shipped presentation opens at start, and member-home (the
//! Surface a member class opens), has a ground in every shipped theme. A
//! Surface with no ground of its own draws flat, so a Home left out of a
//! theme draws nothing behind it.

use std::collections::BTreeSet;

fn yaml(path: &std::path::Path) -> serde_yaml::Value {
    serde_yaml::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn yaml_files(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut paths: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "yaml"))
        .collect();
    paths.sort();
    paths
}

#[test]
fn every_first_surface_has_a_ground_in_every_shipped_theme() {
    let ai = ryeos_engine::test_support::workspace_root().join("bundles/ryeos-ui/.ryeos");
    let mut first: BTreeSet<String> = BTreeSet::from(["surface:ryeos/ui/member-home".to_owned()]);
    for path in yaml_files(&ai.join("config/ryeos/ui")) {
        let doc = yaml(&path);
        for seed in doc["shared_presentation"]["initial_surfaces"]
            .as_sequence()
            .into_iter()
            .flatten()
        {
            first.insert(seed["surface"].as_str().unwrap().to_owned());
        }
    }
    assert!(
        first.contains("surface:ryeos/ui/base-observe"),
        "the browser presentation opens base-observe at start: {first:?}"
    );
    let themes = yaml_files(&ai.join("themes/ryeos"));
    assert!(!themes.is_empty(), "shipped themes exist");
    for theme in themes {
        let doc = yaml(&theme);
        let grounds = doc["surface_grounds"]
            .as_mapping()
            .unwrap_or_else(|| panic!("{} names surface grounds", theme.display()));
        for surface in &first {
            let ground = grounds
                .get(serde_yaml::Value::from(surface.as_str()))
                .unwrap_or_else(|| panic!("{} has no ground for {surface}", theme.display()));
            assert!(
                ground["picture"]
                    .as_str()
                    .is_some_and(|picture| picture.starts_with("picture:")),
                "{} grounds {surface} with a picture ref: {ground:?}",
                theme.display()
            );
        }
    }
}
