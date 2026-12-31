use std::sync::Arc;

use super::*;
use ryeos_state::ignore::{IgnoreConfig, IgnoreMatcher};
use ryeos_state::project_sync::{ProjectSyncScope, SyncInclude};

fn project_with(files: &[&str]) -> tempfile::TempDir {
    let project = tempfile::tempdir().unwrap();
    for relative in files {
        let path = project.path().join(relative);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, relative.as_bytes()).unwrap();
    }
    project
}

struct Run {
    shipped: Vec<String>,
    plain: Vec<String>,
    left_out: Vec<LeftOutPath>,
}

fn capture(files: &[&str], ignore: &[&str]) -> Run {
    let project = project_with(files);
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
        patterns: ignore.iter().map(|p| (*p).to_owned()).collect(),
    })
    .unwrap();
    let policy = ryeos_state::project_sync::capture_snapshot_policy_from_pinned(
        &root,
        &matcher,
        ProjectSyncScope::AiOnly,
    )
    .unwrap();
    let include = SyncInclude::for_tests();
    let plain = ingest_project_tree_ai_only(&authority, &guard, &root, &policy, &include).unwrap();
    let reported =
        ingest_project_tree_ai_only_reporting(&authority, &guard, &root, &policy, &include)
            .unwrap();
    Run {
        shipped: reported.tree.files.keys().cloned().collect(),
        plain: plain.files.keys().cloned().collect(),
        left_out: reported.left_out,
    }
}

#[test]
fn an_unlisted_ryeos_path_is_reported_by_path_and_reason() {
    let run = capture(
        &[
            ".ryeos/knowledge/a.md",
            ".ryeos/custom/unlisted.txt",
            "src/main.rs",
        ],
        &[],
    );
    assert!(
        run.left_out
            .iter()
            .any(|left| left.path.starts_with(".ryeos/custom")
                && left.reason == LeftOutReason::NotInSyncInclude),
        "{:?}",
        run.left_out
    );
}

#[test]
fn a_path_outside_ryeos_is_never_reported() {
    let run = capture(&[".ryeos/knowledge/a.md", "src/main.rs"], &[]);
    assert!(
        run.left_out
            .iter()
            .all(|left| left.path.starts_with(".ryeos")),
        "{:?}",
        run.left_out
    );
}

#[test]
fn a_secret_and_an_ignored_ryeos_path_carry_their_own_reasons() {
    let run = capture(
        &[
            ".ryeos/knowledge/a.md",
            ".ryeos/node/identity/k.pem",
            ".ryeos/knowledge/skip.tmp",
        ],
        &["*.tmp"],
    );
    let reason = |prefix: &str| {
        run.left_out
            .iter()
            .find(|left| left.path.starts_with(prefix))
            .map(|left| left.reason)
    };
    assert_eq!(
        reason(".ryeos/node/identity"),
        Some(LeftOutReason::NeverDeploySecret),
        "{:?}",
        run.left_out
    );
    assert_eq!(
        reason(".ryeos/knowledge/skip.tmp"),
        Some(LeftOutReason::Ignored),
        "{:?}",
        run.left_out
    );
}

#[test]
fn reporting_ships_exactly_what_the_plain_capture_ships() {
    let run = capture(
        &[
            ".ryeos/knowledge/a.md",
            ".ryeos/custom/unlisted.txt",
            ".ryeos/node/identity/k.pem",
            "src/main.rs",
        ],
        &[],
    );
    assert_eq!(run.shipped, run.plain);
    assert!(
        run.shipped.contains(&".ryeos/knowledge/a.md".to_owned()),
        "{:?}",
        run.shipped
    );
    assert!(run.shipped.iter().all(|path| !path.contains("custom")));
}

#[test]
fn the_report_is_sorted_by_path() {
    let run = capture(
        &[
            ".ryeos/zeta/z.txt",
            ".ryeos/alpha/a.txt",
            ".ryeos/knowledge/a.md",
        ],
        &[],
    );
    let paths: Vec<&str> = run.left_out.iter().map(|l| l.path.as_str()).collect();
    let mut sorted = paths.clone();
    sorted.sort_unstable();
    assert_eq!(paths, sorted);
}

#[test]
fn a_folder_the_sync_list_no_longer_names_is_reported_as_left_out() {
    let run = capture(
        &[".ryeos/knowledge/a.md", ".ryeos/config/agent/agent.yaml"],
        &[],
    );
    assert!(
        !run.shipped
            .iter()
            .any(|path| path.starts_with(".ryeos/config/agent")),
        "{:?}",
        run.shipped
    );
    assert!(
        run.left_out
            .iter()
            .any(|left| left.path.starts_with(".ryeos/config/agent")
                && left.reason == LeftOutReason::NotInSyncInclude),
        "{:?}",
        run.left_out
    );
}
