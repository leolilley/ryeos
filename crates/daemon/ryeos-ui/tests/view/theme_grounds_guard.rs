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

/// What is wrong with one picture ref against a pictures directory: shipped
/// as an item, open licence (CC0), a Met source, a hero and a card rendition,
/// and each rendition's bytes shipped and hashing to the sha256 its record
/// names. Empty when the picture is sound.
fn picture_problems(pictures: &std::path::Path, picture: &str) -> Vec<String> {
    use sha2::{Digest, Sha256};
    let Some(name) = picture.strip_prefix("picture:ryeos/") else {
        return vec![format!("{picture} is not a shipped ryeos picture ref")];
    };
    let path = pictures.join("ryeos").join(format!("{name}.yaml"));
    if !path.is_file() {
        return vec![format!("{picture} is not shipped at {}", path.display())];
    }
    let doc = yaml(&path);
    let mut problems = Vec::new();
    if doc["licence"].as_str() != Some("cc0") {
        problems.push(format!("{picture} is not CC0"));
    }
    if !doc["source_url"]
        .as_str()
        .is_some_and(|url| url.starts_with("https://www.metmuseum.org/art/collection/search/"))
    {
        problems.push(format!("{picture} names no Met source"));
    }
    let mut roles = BTreeSet::new();
    for rendition in doc["renditions"].as_sequence().into_iter().flatten() {
        if let Some(role) = rendition["role"].as_str() {
            roles.insert(role.to_owned());
        }
        let Some(sha) = rendition["sha256"].as_str() else {
            problems.push(format!("{picture}: a rendition names no sha256"));
            continue;
        };
        let blob = pictures.join("blobs").join(format!("{sha}.webp"));
        match std::fs::read(&blob) {
            Err(_) => problems.push(format!(
                "{picture}: the {sha} rendition's bytes are not shipped"
            )),
            Ok(bytes) => {
                let actual = format!("{:x}", Sha256::digest(&bytes));
                if actual != sha {
                    problems.push(format!(
                        "{picture}: the {sha} rendition's bytes hash to {actual}"
                    ));
                }
            }
        }
    }
    if !(roles.contains("hero") && roles.contains("card")) {
        problems.push(format!(
            "{picture} lacks a hero or a card rendition: {roles:?}"
        ));
    }
    problems
}

/// Every picture a shipped theme names, as a Surface ground or a subject slot,
/// is a sound shipped picture (see `picture_problems`).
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
    let problems: Vec<String> = named
        .iter()
        .flat_map(|picture| picture_problems(&pictures, picture))
        .collect();
    assert!(problems.is_empty(), "{problems:#?}");
}

/// The check has teeth: a theme naming a picture the bundle does not ship
/// fails, and so does a rendition whose bytes do not hash to its record.
#[test]
fn an_unshipped_picture_and_a_rendition_with_the_wrong_bytes_are_refused() {
    let ai = ryeos_engine::test_support::workspace_root().join("bundles/ryeos-ui/.ryeos");
    let unshipped = picture_problems(&ai.join("pictures"), "picture:ryeos/never-shipped");
    assert!(
        unshipped
            .iter()
            .any(|problem| problem.contains("is not shipped")),
        "{unshipped:?}"
    );

    let planted = tempfile::tempdir().unwrap();
    let pictures = planted.path();
    std::fs::create_dir_all(pictures.join("ryeos")).unwrap();
    std::fs::create_dir_all(pictures.join("blobs")).unwrap();
    let claimed = "ab".repeat(32);
    std::fs::write(
        pictures.join("blobs").join(format!("{claimed}.webp")),
        b"not the bytes the record names",
    )
    .unwrap();
    std::fs::write(
        pictures.join("ryeos").join("planted.yaml"),
        format!(
            "licence: cc0\nsource_url: https://www.metmuseum.org/art/collection/search/1\nrenditions:\n  - role: hero\n    sha256: {claimed}\n  - role: card\n    sha256: {claimed}\n"
        ),
    )
    .unwrap();
    let wrong = picture_problems(pictures, "picture:ryeos/planted");
    assert!(
        wrong.iter().any(|problem| problem.contains("hash to")),
        "{wrong:?}"
    );
}
