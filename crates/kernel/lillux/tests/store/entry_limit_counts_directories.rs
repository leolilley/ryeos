//! A traversal's entry limit counts every directory as well as every file.
//!
//! The tree below holds two directories (`a` and `a/b`) and three files, so
//! its inventory holds five entries and a limit of five admits it while a
//! limit of four refuses it. A node policy's `max_entries` for an import is
//! this same count, plus the few entries the import itself adds, so the figure
//! it declares overstates the number of files.

#![cfg(unix)]

use lillux::{DirectoryTraversalBudget, PinnedDirectory};

fn planted_tree() -> tempfile::TempDir {
    let temporary = tempfile::tempdir().expect("temporary directory");
    let root = temporary.path();
    std::fs::create_dir_all(root.join("a/b")).unwrap();
    std::fs::write(root.join("f3"), b"3").unwrap();
    std::fs::write(root.join("a/f2"), b"2").unwrap();
    std::fs::write(root.join("a/b/f1"), b"1").unwrap();
    temporary
}

fn admits(max_entries: usize) -> bool {
    let temporary = planted_tree();
    let directory = PinnedDirectory::open(temporary.path())
        .unwrap()
        .expect("the planted root is a directory");
    directory
        .inventory_tree_bounded(
            DirectoryTraversalBudget {
                max_entries,
                max_depth: 8,
            },
            1 << 20,
        )
        .is_ok()
}

#[test]
fn the_limit_is_the_count_of_directories_and_files_together() {
    assert!(
        admits(5),
        "two directories and three files are five entries"
    );
    assert!(!admits(4), "one entry fewer than the tree holds refuses it");
}

#[test]
fn a_limit_equal_to_the_file_count_alone_refuses_the_tree() {
    assert!(
        !admits(3),
        "three files alone is not enough: directories count"
    );
}
