//! Guard: `lillux::executable_checks::open_read_no_follow` has one caller.
//!
//! That helper refuses a symbolic link only as the LAST part of the path; a link in a directory on
//! the way is still followed. It is right where the caller checks the bytes it reads from the same
//! handle against a digest it already holds (the bundle executable resolver), and wrong as a
//! general-purpose open. A new caller must go through the pinned-directory open instead, or name itself here with
//! its reason.

use std::path::{Path, PathBuf};

/// Files outside Lillux that may call the helper, with the reason each may.
const CALLERS: [&str; 1] = [
    // The resolver checks the bytes it reads from the handle against the verified digest, so a
    // swapped path cannot change what it runs; only the final link is left to refuse.
    "crates/engine/ryeos-engine/src/registry/binary_resolver.rs",
];

fn visit(directory: &Path, found: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        if name == "target" || name == ".git" || name == "node_modules" {
            continue;
        }
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        if kind.is_dir() {
            visit(&path, found);
        } else if kind.is_file()
            && path.extension().is_some_and(|extension| extension == "rs")
            && std::fs::read_to_string(&path)
                .is_ok_and(|text| text.contains(concat!("open_read_", "no_follow")))
        {
            found.push(path);
        }
    }
}

#[test]
fn only_the_bundle_executable_resolver_calls_the_final_link_only_open() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .expect("workspace root")
        .to_path_buf();
    let mut found = Vec::new();
    visit(&root.join("crates"), &mut found);
    let mut outside: Vec<String> = found
        .iter()
        .map(|path| {
            path.strip_prefix(&root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/")
        })
        .filter(|path| {
            !path.starts_with("crates/kernel/lillux/") && !CALLERS.contains(&path.as_str())
        })
        .collect();
    outside.sort();
    assert!(
        outside.is_empty(),
        "open_read_no_follow refuses only a final symbolic link; use the pinned-directory open, or \
         add the file to CALLERS with its reason: {outside:#?}"
    );
    for caller in CALLERS {
        assert!(
            found.iter().any(|path| path.ends_with(caller)),
            "{caller} no longer calls the helper; drop it from CALLERS"
        );
    }
}
