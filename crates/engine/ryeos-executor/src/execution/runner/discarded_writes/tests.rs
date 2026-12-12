use std::collections::BTreeMap;
use std::fs;

use ryeos_state::objects::{ProjectFile, ProjectSnapshotPolicy};

use super::*;

fn policy() -> ProjectSnapshotPolicy {
    ProjectSnapshotPolicy::new(
        ryeos_state::project_sync::ProjectSyncScope::FullProject,
        vec![],
        vec!["cache/".into()],
        Default::default(),
    )
    .unwrap()
}

fn start_file(bytes: &[u8]) -> ProjectFile {
    ProjectFile {
        blob_hash: lillux::sha256_hex(bytes),
        size: bytes.len() as u64,
        normalized_mode: ProjectFile::REGULAR_MODE,
    }
}

fn project_with(files: &[(&str, &[u8])]) -> (tempfile::TempDir, BTreeMap<String, ProjectFile>) {
    let dir = tempfile::tempdir().unwrap();
    let mut baseline = BTreeMap::new();
    for (rel, bytes) in files {
        let path = dir.path().join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, bytes).unwrap();
        baseline.insert((*rel).to_owned(), start_file(bytes));
    }
    (dir, baseline)
}

fn scan(
    dir: &tempfile::TempDir,
    baseline: &BTreeMap<String, ProjectFile>,
) -> Vec<(String, ChangeKind)> {
    scan_discarded_writes(dir.path(), baseline, &policy(), &[])
        .unwrap()
        .paths()
        .map(|(path, kind)| (path.to_owned(), kind))
        .collect()
}

#[test]
fn untouched_workspace_has_no_discarded_writes() {
    let (dir, baseline) = project_with(&[("a.txt", b"one"), ("sub/b.txt", b"two")]);
    assert!(scan(&dir, &baseline).is_empty());
}

#[test]
fn created_changed_and_deleted_paths_all_count() {
    let (dir, baseline) = project_with(&[
        ("keep.txt", b"keep"),
        ("edit.txt", b"old"),
        ("gone.txt", b"bye"),
    ]);
    fs::write(dir.path().join("edit.txt"), b"new").unwrap();
    fs::remove_file(dir.path().join("gone.txt")).unwrap();
    fs::create_dir_all(dir.path().join("out")).unwrap();
    fs::write(dir.path().join("out/report.txt"), b"fresh").unwrap();
    assert_eq!(
        scan(&dir, &baseline),
        vec![
            ("edit.txt".to_owned(), ChangeKind::Changed),
            ("gone.txt".to_owned(), ChangeKind::Deleted),
            ("out/report.txt".to_owned(), ChangeKind::Created),
        ]
    );
}

#[test]
fn same_size_rewrite_is_detected_by_content() {
    let (dir, baseline) = project_with(&[("edit.txt", b"old")]);
    fs::write(dir.path().join("edit.txt"), b"new").unwrap();
    assert_eq!(
        scan(&dir, &baseline),
        vec![("edit.txt".to_owned(), ChangeKind::Changed)]
    );
}

#[test]
fn rewriting_a_file_with_its_own_bytes_is_not_a_write() {
    let (dir, baseline) = project_with(&[("same.txt", b"same")]);
    fs::write(dir.path().join("same.txt"), b"same").unwrap();
    assert!(scan(&dir, &baseline).is_empty());
}

#[test]
fn ignored_and_shadowed_paths_are_not_counted() {
    let (dir, baseline) = project_with(&[("a.txt", b"a")]);
    fs::create_dir_all(dir.path().join("cache")).unwrap();
    fs::write(dir.path().join("cache/scratch.bin"), b"x").unwrap();
    fs::create_dir_all(dir.path().join("inputs")).unwrap();
    fs::write(dir.path().join("inputs/copy.txt"), b"x").unwrap();
    let writes =
        scan_discarded_writes(dir.path(), &baseline, &policy(), &["inputs".to_owned()]).unwrap();
    assert!(writes.is_empty());
}

#[test]
fn payload_names_paths_and_caps_the_list() {
    let (dir, baseline) = project_with(&[]);
    for index in 0..(MAX_REPORTED_PATHS + 5) {
        fs::write(dir.path().join(format!("f{index:04}.txt")), b"x").unwrap();
    }
    let writes = scan_discarded_writes(dir.path(), &baseline, &policy(), &[]).unwrap();
    let payload = writes.error_payload();
    assert_eq!(payload["code"], SOURCED_RUN_DISCARDED_WRITES);
    assert_eq!(
        payload["paths"].as_array().unwrap().len(),
        MAX_REPORTED_PATHS
    );
    assert_eq!(payload["omitted"], 5);
    assert_eq!(payload["total"], MAX_REPORTED_PATHS + 5);
    assert_eq!(payload["paths"][0]["path"], "f0000.txt");
    assert_eq!(payload["paths"][0]["change"], "created");
    assert_eq!(payload["supported_ways"].as_array().unwrap().len(), 5);
}
