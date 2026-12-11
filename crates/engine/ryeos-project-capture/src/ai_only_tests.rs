use std::sync::Arc;

use super::*;
use ryeos_state::ignore::{IgnoreConfig, IgnoreMatcher};
use ryeos_state::project_sync::{ProjectSyncScope, SyncInclude};

fn shipped(files: &[&str]) -> Vec<String> {
    let project = tempfile::tempdir().unwrap();
    for relative in files {
        let path = project.path().join(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, relative.as_bytes()).unwrap();
    }
    let state_root = tempfile::tempdir().unwrap();
    let state_db = ryeos_state::test_support::TestState::open(
        state_root.path(),
        Arc::new(ryeos_state::TrustStore::new()),
    )
    .unwrap();
    let authority = state_db.pinned_authority().unwrap();
    let guard = authority.acquire_shared_guard().unwrap();
    let root = lillux::PinnedDirectory::open(project.path())
        .unwrap()
        .unwrap();
    let matcher = IgnoreMatcher::from_config(&IgnoreConfig {
        patterns: Vec::new(),
    })
    .unwrap();
    let policy = ryeos_state::project_sync::capture_snapshot_policy_from_pinned(
        &root,
        &matcher,
        ProjectSyncScope::AiOnly,
    )
    .unwrap();
    ingest_project_tree_ai_only(
        &authority,
        &guard,
        &root,
        &policy,
        &SyncInclude::for_tests(),
    )
    .unwrap()
    .files
    .keys()
    .cloned()
    .collect()
}

#[test]
fn every_listed_ryeos_path_ships_through_its_ancestor_directories() {
    let shipped = shipped(&[
        ".ryeos/knowledge/a.md",
        ".ryeos/tools/t/tool.py",
        ".ryeos/config/execution/x.yaml",
        ".ryeos/node/engine/kinds/k/k.kind-schema.yaml",
        ".ryeos/manifest.yaml",
    ]);
    assert_eq!(
        shipped,
        vec![
            ".ryeos/config/execution/x.yaml",
            ".ryeos/knowledge/a.md",
            ".ryeos/manifest.yaml",
            ".ryeos/node/engine/kinds/k/k.kind-schema.yaml",
            ".ryeos/tools/t/tool.py",
        ]
    );
}

#[test]
fn nothing_outside_the_table_ships() {
    let shipped = shipped(&[
        ".ryeos/knowledge/a.md",
        ".ryeos/custom/unlisted.txt",
        ".ryeos/loose.txt",
        ".ryeos/config/other/x.yaml",
        ".ryeos/config/keys/signing/k.pem",
        ".ryeos/node/state/x",
        "src/main.rs",
        "README.md",
    ]);
    assert_eq!(shipped, vec![".ryeos/knowledge/a.md"]);
}

#[test]
fn a_directory_that_is_not_above_a_root_is_still_skipped_whole() {
    let include = SyncInclude::for_tests();
    assert!(include.is_ancestor_of_a_root(".ryeos"));
    assert!(include.is_ancestor_of_a_root(".ryeos/config"));
    assert!(include.is_ancestor_of_a_root(".ryeos/node"));
    assert!(!include.is_ancestor_of_a_root(".ryeos/custom"));
    assert!(!include.is_ancestor_of_a_root(".ryeos/config/other"));
    assert!(!include.is_ancestor_of_a_root(".rye"));
    assert!(!include.is_ancestor_of_a_root("src"));
}
