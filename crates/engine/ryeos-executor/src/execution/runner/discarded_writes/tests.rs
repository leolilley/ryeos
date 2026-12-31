use std::fs;
use std::sync::Arc;

use ryeos_app::temp_dir_guard::TempDirGuard;

use super::*;

fn root_with(
    files: &[(&str, &[u8])],
) -> (tempfile::TempDir, std::path::PathBuf, Arc<TempDirGuard>) {
    let cache = tempfile::tempdir().unwrap();
    let (path, guard) = ryeos_app::temp_dir_guard::create_admitted_input_workspace(
        cache.path(),
        "T-00000000-0000-0000-0000-000000000008",
    )
    .unwrap();
    for (rel, bytes) in files {
        let file = path.join(rel);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, bytes).unwrap();
    }
    install_baseline(&guard).unwrap();
    (cache, path, guard)
}

#[test]
fn an_untouched_root_is_not_refused() {
    let (_cache, _path, guard) = root_with(&[("a.txt", b"one")]);
    assert!(scratch_writes_refusal(Some(&guard), true, false).is_none());
}

#[test]
fn created_changed_and_deleted_paths_are_all_named() {
    let (_cache, dir, guard) =
        root_with(&[("keep.txt", b"k"), ("edit.txt", b"old"), ("gone.txt", b"g")]);
    fs::write(dir.join("edit.txt"), b"new").unwrap();
    fs::remove_file(dir.join("gone.txt")).unwrap();
    fs::create_dir_all(dir.join("out")).unwrap();
    fs::write(dir.join("out/report.txt"), b"fresh").unwrap();
    let (code, payload) = scratch_writes_refusal(Some(&guard), true, false).unwrap();
    assert_eq!(code, SOURCED_RUN_DISCARDED_WRITES);
    assert_eq!(
        payload["paths"],
        json!([
            {"path": "edit.txt", "change": "changed"},
            {"path": "gone.txt", "change": "deleted"},
            {"path": "out/report.txt", "change": "created"},
        ])
    );
    assert_eq!(payload["total"], 3);
    assert_eq!(payload["omitted"], 0);
    assert_eq!(payload["supported_ways"].as_array().unwrap().len(), 5);
}

#[test]
fn the_list_is_capped_and_the_rest_counted() {
    let (_cache, dir, guard) = root_with(&[("a.txt", b"a")]);
    for index in 0..(MAX_REPORTED_PATHS + 5) {
        fs::write(dir.join(format!("f{index:04}.txt")), b"x").unwrap();
    }
    let (_, payload) = scratch_writes_refusal(Some(&guard), true, false).unwrap();
    assert_eq!(
        payload["paths"].as_array().unwrap().len(),
        MAX_REPORTED_PATHS
    );
    assert_eq!(payload["omitted"], 5);
    assert_eq!(payload["total"], MAX_REPORTED_PATHS + 5);
}

#[test]
fn only_a_completed_non_integration_run_with_a_baseline_is_judged() {
    let (_cache, dir, guard) = root_with(&[("a.txt", b"a")]);
    fs::write(dir.join("new.txt"), b"x").unwrap();
    assert!(scratch_writes_refusal(Some(&guard), false, false).is_none());
    assert!(scratch_writes_refusal(Some(&guard), true, true).is_none());
    assert!(scratch_writes_refusal(None, true, false).is_none());
    let cache = tempfile::tempdir().unwrap();
    let (_path, bare) = ryeos_app::temp_dir_guard::create_admitted_input_workspace(
        cache.path(),
        "T-00000000-0000-0000-0000-000000000009",
    )
    .unwrap();
    assert!(scratch_writes_refusal(Some(&bare), true, false).is_none());
}
