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

/// Every picture a shipped theme names, as a Surface ground or a subject slot,
/// is a picture item the bundle ships: open licence (CC0), a Met source, and
/// a hero and a card rendition whose bytes are in the bundle.
#[test]
fn every_picture_a_theme_names_is_a_shipped_cc0_met_picture() {
    let ai = ryeos_engine::test_support::workspace_root().join("bundles/ryeos-ui/.ryeos");
    let pictures = ai.join("pictures");
    let mut named: BTreeSet<String> = BTreeSet::new();
    for theme in yaml_files(&ai.join("themes/ryeos")) {
        let doc = yaml(&theme);
        for (_, ground) in doc["surface_grounds"].as_mapping().into_iter().flatten() {
            named.insert(ground["picture"].as_str().unwrap().to_owned());
        }
        for (_, slots) in doc["grounds"].as_mapping().into_iter().flatten() {
            for ground in slots.as_sequence().into_iter().flatten() {
                named.insert(ground["picture"].as_str().unwrap().to_owned());
            }
        }
    }
    assert!(
        named.len() > 3,
        "the themes name the study's pictures: {named:?}"
    );
    for picture in &named {
        let name = picture
            .strip_prefix("picture:ryeos/")
            .unwrap_or_else(|| panic!("{picture} is a shipped ryeos picture ref"));
        let path = pictures.join("ryeos").join(format!("{name}.yaml"));
        assert!(path.is_file(), "{picture} is shipped at {}", path.display());
        let doc = yaml(&path);
        assert_eq!(doc["licence"].as_str(), Some("cc0"), "{picture} is CC0");
        assert!(
            doc["source_url"].as_str().is_some_and(
                |url| url.starts_with("https://www.metmuseum.org/art/collection/search/")
            ),
            "{picture} names its Met source"
        );
        let mut roles = BTreeSet::new();
        for rendition in doc["renditions"].as_sequence().into_iter().flatten() {
            roles.insert(rendition["role"].as_str().unwrap().to_owned());
            let sha = rendition["sha256"].as_str().unwrap();
            assert!(
                pictures.join("blobs").join(format!("{sha}.webp")).is_file(),
                "{picture}: the {sha} rendition's bytes are shipped"
            );
        }
        assert!(
            roles.contains("hero") && roles.contains("card"),
            "{picture} has a hero and a card rendition: {roles:?}"
        );
    }
}
