//! The recorded digests of the host's id-mapping tools are shown, never used
//! to refuse a launch.
//!
//! Only these source files name the record or the digest helper: the helper
//! itself, the record and its module line, the daemon's start (which writes it) and the doctor row
//! (which shows a difference). A launch path, such as the root enclosure that
//! runs the tools, naming either would be a place a changed digest could
//! refuse a launch, so the guard turns red until the new file is classified
//! here.

use std::path::{Path, PathBuf};

const CLASSIFIED: &[&str] = &[
    "crates/bin/cli/src/doctor_host_id_map_tools.rs",
    "crates/bin/daemon/src/reconcile.rs",
    "crates/daemon/ryeos-app/src/host_id_map_tool_record.rs",
    "crates/daemon/ryeos-app/src/lib.rs",
    "crates/kernel/lillux/src/host_id_map_tools.rs",
];

const NAMES: &[&str] = &[
    "host_id_map_tool_record",
    "id_map_tool_digests",
    "host_id_map_tools::id_map_tool_digests",
];

fn repository() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

fn rust_files(directory: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn only_the_helper_the_record_the_daemon_start_and_the_doctor_name_the_digests() {
    let root = repository();
    let mut files = Vec::new();
    rust_files(&root.join("crates"), &mut files);
    let mut found: Vec<String> = files
        .into_iter()
        .filter(|file| {
            let relative = file.strip_prefix(&root).unwrap().to_string_lossy();
            // Test sources and tests directories are not launch paths.
            !relative.contains("/tests/") && !relative.ends_with("_tests.rs")
        })
        .filter(|file| {
            let text = std::fs::read_to_string(file).unwrap_or_default();
            NAMES.iter().any(|name| text.contains(name))
        })
        .map(|file| {
            file.strip_prefix(&root)
                .unwrap()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    found.sort();
    assert_eq!(
        found, CLASSIFIED,
        "a file now names the host id-map tool record or digests; a launch path must not (a changed digest is shown, never a reason to refuse)"
    );
}

#[test]
fn the_root_enclosure_runs_the_tools_without_digesting_them() {
    let enclosure =
        std::fs::read_to_string(repository().join("crates/kernel/lillux/src/root_enclosure.rs"))
            .unwrap();
    assert!(enclosure.contains("ID_MAP_TOOL_PATHS"));
    assert!(!enclosure.contains("digest"));
}
