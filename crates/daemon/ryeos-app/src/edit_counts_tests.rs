use super::*;

fn put(cas: &lillux::CasStore, bytes: &[u8]) -> ProjectFile {
    ProjectFile {
        blob_hash: cas.store_blob(bytes).unwrap(),
        size: bytes.len() as u64,
        normalized_mode: 0o644,
    }
}

fn tree(cas: &lillux::CasStore, files: &[(&str, &[u8])]) -> BTreeMap<String, ProjectFile> {
    files
        .iter()
        .map(|(path, bytes)| ((*path).to_owned(), put(cas, bytes)))
        .collect()
}

fn count(old: &[(&str, &[u8])], new: &[(&str, &[u8])]) -> EditCounts {
    let dir = tempfile::tempdir().unwrap();
    let cas = lillux::CasStore::new(dir.path().to_path_buf());
    let (old, new) = (tree(&cas, old), tree(&cas, new));
    count_files(&cas, &old, &new).unwrap()
}

#[test]
fn a_known_edit_is_three_added_one_removed_in_one_file() {
    let counts = count(
        &[("a.txt", b"one\ntwo\nthree\nfour\n")],
        &[("a.txt", b"one\nTWO\nthree\nfour\nfive\nsix\n")],
    );
    assert_eq!(
        (
            counts.files_touched,
            counts.lines_added,
            counts.lines_removed
        ),
        (1, 3, 1)
    );
    assert!(!counts.truncated);
}

#[test]
fn no_change_is_zeros() {
    let files: &[(&str, &[u8])] = &[("a.txt", b"x\n"), ("b.txt", b"y\n")];
    assert_eq!(count(files, files), EditCounts::NONE);
}

#[test]
fn a_new_file_counts_every_line_added_and_a_deleted_file_every_line_removed() {
    let counts = count(&[("old.txt", b"1\n2\n")], &[("new.txt", b"a\nb\nc\n")]);
    assert_eq!(
        (
            counts.files_touched,
            counts.lines_added,
            counts.lines_removed
        ),
        (2, 3, 2)
    );
}

#[test]
fn a_binary_file_is_touched_with_no_line_counts() {
    let counts = count(
        &[("img.bin", b"\0\x01\x02"), ("a.txt", b"x\n")],
        &[("img.bin", b"\0\x01\x03"), ("a.txt", b"x\ny\n")],
    );
    assert_eq!(counts.files_touched, 2);
    assert_eq!(counts.binary_files, 1);
    assert_eq!((counts.lines_added, counts.lines_removed), (1, 0));
}

#[test]
fn a_mode_change_alone_is_touched_with_no_lines() {
    let dir = tempfile::tempdir().unwrap();
    let cas = lillux::CasStore::new(dir.path().to_path_buf());
    let old = tree(&cas, &[("run.sh", b"echo\n")]);
    let mut new = old.clone();
    new.get_mut("run.sh").unwrap().normalized_mode = 0o755;
    let counts = count_files(&cas, &old, &new).unwrap();
    assert_eq!(
        (
            counts.files_touched,
            counts.lines_added,
            counts.lines_removed
        ),
        (1, 0, 0)
    );
}

#[test]
fn interleaved_edits_count_by_line_not_by_block() {
    let (added, removed, exact) = line_edit(b"a\nb\nc\nd\ne\n", b"a\nB\nc\nD\ne\n");
    assert_eq!((added, removed, exact), (2, 2, true));
}

#[test]
fn a_file_over_the_read_bound_is_touched_and_marks_the_count_truncated() {
    let big = vec![b'x'; MAX_BLOB_BYTES as usize + 1];
    let counts = count(&[("big.txt", b"a\n")], &[("big.txt", &big)]);
    assert_eq!(counts.files_touched, 1);
    assert!(counts.truncated);
}

#[test]
fn an_edit_past_the_distance_bound_counts_the_file_as_replaced() {
    let old: String = (0..2500).map(|i| format!("old {i}\n")).collect();
    let new: String = (0..2500).map(|i| format!("new {i}\n")).collect();
    let (added, removed, exact) = line_edit(old.as_bytes(), new.as_bytes());
    assert_eq!((added, removed, exact), (2500, 2500, false));
}

fn store_snapshot(cas: &lillux::CasStore, files: &[(&str, &[u8])]) -> String {
    use ryeos_state::objects::{ProjectSnapshot, ProjectSnapshotPolicy, ProjectTree};
    let files = tree(cas, files)
        .into_iter()
        .map(|(path, file)| (path, cas.store_object(&file.to_value()).unwrap()))
        .collect();
    let policy = ProjectSnapshotPolicy::from_matcher(
        ryeos_state::project_sync::ProjectSyncScope::FullProject,
        &ryeos_state::ignore::IgnoreMatcher::from_config(&ryeos_state::ignore::IgnoreConfig {
            patterns: Vec::new(),
        })
        .unwrap(),
    )
    .unwrap();
    let snapshot = ProjectSnapshot {
        project_tree_hash: cas.store_object(&ProjectTree { files }.to_value()).unwrap(),
        effective_policy_hash: cas.store_object(&policy.to_value()).unwrap(),
        parent_hashes: vec![],
        created_at: "2026-12-06T00:00:00Z".into(),
        source: "test".into(),
        message: None,
    };
    cas.store_object(&snapshot.to_value()).unwrap()
}

#[test]
fn two_stored_snapshots_give_the_known_edit() {
    let dir = tempfile::tempdir().unwrap();
    let cas = lillux::CasStore::new(dir.path().to_path_buf());
    let start = store_snapshot(
        &cas,
        &[("a.txt", b"one\ntwo\nthree\nfour\n"), ("b.txt", b"keep\n")],
    );
    let end = store_snapshot(
        &cas,
        &[
            ("a.txt", b"one\nTWO\nthree\nfour\nfive\nsix\n"),
            ("b.txt", b"keep\n"),
        ],
    );
    let counts = edit_counts_between(&cas, &start, &end).unwrap();
    assert_eq!(
        (
            counts.files_touched,
            counts.lines_added,
            counts.lines_removed
        ),
        (1, 3, 1)
    );
    assert_eq!(
        edit_counts_between(&cas, &start, &start).unwrap(),
        EditCounts::NONE
    );
}
