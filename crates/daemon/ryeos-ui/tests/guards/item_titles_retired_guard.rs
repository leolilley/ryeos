//! Item names come from each kind's signed kind-schema `display_name` block,
//! computed by the engine for every reader. The UI's own naming config, its
//! loader and its rule type are gone, and nothing may bring them back: no
//! file under `crates/` or `bundles/` other than this guard names the old
//! config ref, the old module file or the old rule type.

use std::path::{Path, PathBuf};

/// The retired names, spelled in parts so this file does not match itself.
const NEEDLES: &[&str] = &[
    concat!("ItemTitle", "Config"),
    concat!("item_", "titles.rs"),
    concat!("ryeos/ui/", "item-titles"),
];

/// This guard, the one file allowed to spell the needles (in parts).
const THIS_FILE: &str = "crates/daemon/ryeos-ui/tests/guards/item_titles_retired_guard.rs";

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .expect("workspace root")
}

/// Every file under `directory`, skipping `target` and every dot-directory
/// except `.ryeos`, where bundle items live.
fn files_under(directory: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let Ok(file_type) = entry.file_type() else {
            continue;
        };
        if file_type.is_dir() {
            if name == "target" || (name.starts_with('.') && name != ".ryeos") {
                continue;
            }
            files_under(&path, out);
        } else if file_type.is_file() {
            out.push(path);
        }
    }
}

/// The text files under `crates/` and `bundles/`, as (relative path, text).
/// A file that is not UTF-8 (a built binary) is not source and is skipped.
fn workspace_texts() -> Vec<(String, String)> {
    let root = workspace_root();
    let mut files = Vec::new();
    files_under(&root.join("crates"), &mut files);
    files_under(&root.join("bundles"), &mut files);
    assert!(files.len() > 100, "the scan reached the workspace's files");
    files
        .into_iter()
        .filter_map(|path| {
            let text = String::from_utf8(std::fs::read(&path).ok()?).ok()?;
            let relative = path
                .strip_prefix(&root)
                .expect("under the workspace")
                .to_string_lossy()
                .replace('\\', "/");
            Some((relative, text))
        })
        .collect()
}

/// Every (file, needle) pair where a file other than this guard names a
/// retired name.
fn offenders(texts: &[(String, String)]) -> Vec<(String, &'static str)> {
    let mut found = Vec::new();
    for (relative, text) in texts {
        if relative == THIS_FILE {
            continue;
        }
        for needle in NEEDLES {
            if text.contains(needle) {
                found.push((relative.clone(), *needle));
            }
        }
    }
    found
}

#[test]
fn no_file_names_the_retired_item_titles_config() {
    let texts = workspace_texts();
    assert!(
        texts.iter().any(|(relative, _)| relative == THIS_FILE),
        "the scan reached this guard"
    );
    assert_eq!(
        offenders(&texts),
        Vec::<(String, &str)>::new(),
        "item names come from the kind schema's display_name block; the UI naming config is retired"
    );
}

#[test]
fn a_planted_reference_is_found() {
    let mut texts = workspace_texts();
    let planted = "bundles/ryeos-ui/.ryeos/views/ryeos/planted.yaml";
    texts.push((
        planted.to_owned(),
        format!("sources:\n  titles:\n    ref: config:{}\n", NEEDLES[2]),
    ));
    let found = offenders(&texts);
    assert_eq!(found, vec![(planted.to_owned(), NEEDLES[2])]);
}
