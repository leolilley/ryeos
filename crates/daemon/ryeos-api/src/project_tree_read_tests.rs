use super::*;
use ryeos_state::ignore::{IgnoreConfig, IgnoreMatcher};
use ryeos_state::objects::ProjectSnapshot;
use tempfile::TempDir;

fn store_file(cas: &CasStore, bytes: &[u8], mode: u32) -> String {
    let blob_hash = cas.store_blob(bytes).unwrap();
    let file = ProjectFile {
        blob_hash,
        size: bytes.len() as u64,
        normalized_mode: mode,
    };
    cas.store_object(&file.to_value()).unwrap()
}

fn tree_of(cas: &CasStore, paths: &[&str]) -> ProjectTree {
    let mut files = std::collections::BTreeMap::new();
    for path in paths {
        files.insert((*path).to_owned(), store_file(cas, path.as_bytes(), 0o644));
    }
    ProjectTree { files }
}

fn store() -> (TempDir, CasStore) {
    let dir = TempDir::new().unwrap();
    let cas = CasStore::new(dir.path().to_path_buf());
    (dir, cas)
}

fn names(listing: &Listing) -> Vec<&str> {
    listing.entries.iter().map(|e| e.name.as_str()).collect()
}

#[test]
fn the_top_directory_lists_files_and_each_directory_once() {
    let (_dir, cas) = store();
    let tree = tree_of(
        &cas,
        &[
            "README.md",
            "src/a.rs",
            "src/b.rs",
            "src/deep/c.rs",
            "zeta.txt",
        ],
    );
    let listing = list_directory(&cas, &tree, "", 100).unwrap();
    assert_eq!(names(&listing), ["README.md", "src", "zeta.txt"]);
    assert!(!listing.truncated);
    assert_eq!(listing.entries[1].kind, EntryKind::Directory);
    assert_eq!(
        listing.entries[0].kind,
        EntryKind::File {
            size: "README.md".len() as u64,
            mode: 0o644
        }
    );
}

#[test]
fn a_nested_directory_lists_only_its_own_entries() {
    let (_dir, cas) = store();
    let tree = tree_of(
        &cas,
        &[
            "src.rs",
            "src/a.rs",
            "src/deep/c.rs",
            "src/deep/d.rs",
            "src0",
        ],
    );
    let listing = list_directory(&cas, &tree, "src", 100).unwrap();
    assert_eq!(names(&listing), ["a.rs", "deep"]);
    let deeper = list_directory(&cas, &tree, "src/deep", 100).unwrap();
    assert_eq!(names(&deeper), ["c.rs", "d.rs"]);
}

#[test]
fn a_file_mode_is_the_one_the_tree_holds() {
    let (_dir, cas) = store();
    let mut files = std::collections::BTreeMap::new();
    files.insert("run.sh".to_owned(), store_file(&cas, b"#!/bin/sh\n", 0o755));
    let listing = list_directory(&cas, &ProjectTree { files }, "", 10).unwrap();
    assert_eq!(
        listing.entries[0].kind,
        EntryKind::File {
            size: 10,
            mode: 0o755
        }
    );
}

#[test]
fn a_directory_holding_exactly_the_limit_is_not_truncated() {
    let (_dir, cas) = store();
    let tree = tree_of(&cas, &["d/1", "d/2", "d/3"]);
    let listing = list_directory(&cas, &tree, "d", 3).unwrap();
    assert_eq!(names(&listing), ["1", "2", "3"]);
    assert!(!listing.truncated);
}

#[test]
fn a_directory_over_the_limit_answers_the_first_entries_and_says_so() {
    let (_dir, cas) = store();
    let tree = tree_of(&cas, &["d/1", "d/2", "d/3", "d/4"]);
    let listing = list_directory(&cas, &tree, "d", 3).unwrap();
    assert_eq!(names(&listing), ["1", "2", "3"]);
    assert!(listing.truncated);
}

#[test]
fn a_subdirectory_counts_as_one_entry_however_many_files_it_holds() {
    let (_dir, cas) = store();
    let tree = tree_of(
        &cas,
        &[
            "a/1", "a/2", "a/3", "b/1", "b/2", "b/3", "c/1", "c/2", "c/3",
        ],
    );
    let listing = list_directory(&cas, &tree, "", 3).unwrap();
    assert_eq!(names(&listing), ["a", "b", "c"]);
    assert!(!listing.truncated);
    let short = list_directory(&cas, &tree, "", 2).unwrap();
    assert_eq!(names(&short), ["a", "b"]);
    assert!(short.truncated);
}

#[test]
fn an_empty_tree_lists_an_empty_top_directory() {
    let (_dir, cas) = store();
    let listing = list_directory(
        &cas,
        &ProjectTree {
            files: std::collections::BTreeMap::new(),
        },
        "",
        10,
    )
    .unwrap();
    assert!(listing.entries.is_empty());
    assert!(!listing.truncated);
}

#[test]
fn a_directory_the_tree_does_not_hold_is_not_found() {
    let (_dir, cas) = store();
    let tree = tree_of(&cas, &["a/b.rs", "file"]);
    for missing in ["nope", "a/deeper", "file", "a/b.rs"] {
        assert!(
            matches!(
                list_directory(&cas, &tree, missing, 10),
                Err(TreeReadError::NoSuchDirectory(_))
            ),
            "{missing}"
        );
    }
}

#[test]
fn a_path_that_is_not_canonical_is_refused_before_the_tree_is_read() {
    let (_dir, cas) = store();
    let tree = tree_of(&cas, &["a/b.rs"]);
    for bad in ["..", "a/..", "/a", "a/", "a//b", "a\\b", "./a", "a/\u{7}"] {
        assert!(
            matches!(
                list_directory(&cas, &tree, bad, 10),
                Err(TreeReadError::InvalidPath(_))
            ),
            "{bad:?}"
        );
        assert!(
            matches!(
                file_at(&cas, &tree, bad),
                Err(TreeReadError::InvalidPath(_))
            ),
            "{bad:?}"
        );
    }
}

#[test]
fn a_file_is_found_by_its_path_alone() {
    let (_dir, cas) = store();
    let tree = tree_of(&cas, &["a/b.rs", "a/c.rs"]);
    let file = file_at(&cas, &tree, "a/b.rs").unwrap();
    assert_eq!(file.size, "a/b.rs".len() as u64);
    assert_eq!(
        cas.open_blob(&file.blob_hash).unwrap().unwrap().1,
        file.size
    );
    for missing in ["a", "a/d.rs", "b.rs"] {
        assert!(
            matches!(
                file_at(&cas, &tree, missing),
                Err(TreeReadError::NoSuchFile(_))
            ),
            "{missing}"
        );
    }
}

#[test]
fn the_tree_of_a_snapshot_is_the_one_its_hash_names() {
    let (_dir, cas) = store();
    let tree = tree_of(&cas, &["a/b.rs"]);
    let tree_hash = cas.store_object(&tree.to_value()).unwrap();
    let snapshot = ProjectSnapshot {
        project_tree_hash: tree_hash.clone(),
        effective_policy_hash: tree_hash,
        message: None,
        parent_hashes: Vec::new(),
        created_at: "2026-12-22T00:00:00Z".to_owned(),
        source: ProjectSnapshot::SOURCE_PUSH.to_owned(),
        restored_from: None,
    };
    let snapshot_hash = cas.store_object(&snapshot.to_value()).unwrap();
    assert_eq!(tree_of_snapshot(&cas, &snapshot_hash).unwrap(), tree);
    assert!(matches!(
        tree_of_snapshot(&cas, &"ab".repeat(32)),
        Err(TreeReadError::Store(_))
    ));
}

#[test]
fn a_read_lists_what_the_capture_kept_and_applies_no_ignore_rule_of_its_own() {
    let (_dir, cas) = store();
    let matcher = IgnoreMatcher::from_config(&IgnoreConfig {
        patterns: vec![".env".to_owned(), "target/".to_owned()],
    })
    .unwrap();
    let on_disk = ["src/main.rs", ".env", "target/debug/app", "notes.txt"];
    for ignored in [".env", "target/debug/app"] {
        assert!(matcher.is_ignored(ignored), "{ignored} is ignorable");
    }
    // A capture that applied the rule left the ignored files out; the read
    // lists exactly what it kept.
    let captured: Vec<&str> = on_disk
        .iter()
        .copied()
        .filter(|path| !matcher.is_ignored(path))
        .collect();
    let kept = tree_of(&cas, &captured);
    assert_eq!(
        names(&list_directory(&cas, &kept, "", 10).unwrap()),
        ["notes.txt", "src"]
    );
    // A tree that does hold such files lists them: the read has no matcher.
    let holding = tree_of(&cas, &on_disk);
    assert_eq!(
        names(&list_directory(&cas, &holding, "", 10).unwrap()),
        [".env", "notes.txt", "src", "target"]
    );
    assert!(file_at(&cas, &holding, ".env").is_ok());
    let source = include_str!("project_tree_read.rs");
    for matcher_use in ["IgnoreMatcher", "ignore::", "is_ignored"] {
        assert!(
            !source.contains(matcher_use),
            "the tree read must not apply an ignore rule: found {matcher_use}"
        );
    }
}
