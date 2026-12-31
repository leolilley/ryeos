//! The `node-profiles` member: the shipped profiles as data in the set.

use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .expect("repository root")
}

/// Stage the member the way publishing does: the manifest beside the profiles
/// copied from the one authored source, by content only.
fn stage(into: &Path, touch: std::time::SystemTime) {
    let root = repo_root();
    let manifest_dir = into.join(".ryeos");
    std::fs::create_dir_all(&manifest_dir).unwrap();
    for name in ["manifest.yaml", "manifest.source.yaml"] {
        std::fs::copy(
            root.join("bundles/node-profiles/.ryeos").join(name),
            manifest_dir.join(name),
        )
        .unwrap();
    }
    let profiles = into.join("profiles");
    std::fs::create_dir_all(&profiles).unwrap();
    for entry in std::fs::read_dir(root.join("bundles/.ryeos/node/init/profiles")).unwrap() {
        let path = entry.unwrap().path();
        let target = profiles.join(path.file_name().unwrap());
        std::fs::copy(&path, &target).unwrap();
        std::fs::File::options()
            .write(true)
            .open(&target)
            .unwrap()
            .set_modified(touch)
            .unwrap();
    }
}

#[cfg(unix)]
#[test]
fn two_stagings_from_one_commit_capture_the_same_tree() {
    let first = tempfile::tempdir().unwrap();
    let second = tempfile::tempdir().unwrap();
    stage(first.path(), std::time::UNIX_EPOCH);
    stage(
        second.path(),
        std::time::UNIX_EPOCH + std::time::Duration::from_secs(86_400),
    );
    let a = ryeos_app::bundle_publication::tree::inspect_bundle_tree(first.path()).unwrap();
    let b = ryeos_app::bundle_publication::tree::inspect_bundle_tree(second.path()).unwrap();
    assert_eq!(
        serde_json::to_value(&a).unwrap(),
        serde_json::to_value(&b).unwrap(),
        "the member's tree must not depend on when or where it was staged"
    );
}

#[test]
fn the_member_holds_profiles_at_a_non_item_path_and_registers_no_item() {
    let staged = tempfile::tempdir().unwrap();
    stage(staged.path(), std::time::UNIX_EPOCH);
    let mut found = Vec::new();
    for entry in walk(staged.path()) {
        found.push(
            entry
                .strip_prefix(staged.path())
                .unwrap()
                .to_string_lossy()
                .into_owned(),
        );
    }
    for path in &found {
        let in_profiles = path.starts_with("profiles/") && path.ends_with(".yaml");
        let is_manifest = path == ".ryeos/manifest.yaml" || path == ".ryeos/manifest.source.yaml";
        assert!(
            in_profiles || is_manifest,
            "`{path}` is neither a shipped profile nor a manifest: the member would register an item"
        );
        assert!(
            !path.starts_with(".ryeos/node/"),
            "`{path}` is under the node item root"
        );
    }
}

fn walk(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(root).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            out.extend(walk(&path));
        } else {
            out.push(path);
        }
    }
    out
}
