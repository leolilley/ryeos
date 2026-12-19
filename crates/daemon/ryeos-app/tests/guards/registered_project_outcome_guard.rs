//! The registration-only project judgement states what a seat is bound to and
//! grants nothing. Admission, every offline caller and every act judge the
//! project with live project write required, so only the seat's own
//! judgement may call `registered_project_outcome`.

use std::path::{Path, PathBuf};

/// Where the function is defined, its one caller, and this guard's own file
/// and the module list that names it.
const ALLOWED: &[&str] = &[
    "crates/daemon/ryeos-app/src/project_registry.rs",
    "crates/daemon/ryeos-app/src/seat_authority.rs",
    "crates/daemon/ryeos-app/tests/guards/main.rs",
    "crates/daemon/ryeos-app/tests/guards/registered_project_outcome_guard.rs",
];

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        if name == "target" || name.to_string_lossy().starts_with('.') {
            continue;
        }
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn admission_never_judges_by_registration_alone() {
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let workspace = workspace.canonicalize().expect("workspace root");
    let mut files = Vec::new();
    rust_files(&workspace.join("crates"), &mut files);
    assert!(files.len() > 100, "the scan reached the workspace's crates");
    let mut callers = Vec::new();
    for file in files {
        let relative = file
            .strip_prefix(&workspace)
            .expect("under the workspace")
            .to_string_lossy()
            .replace('\\', "/");
        if ALLOWED.contains(&relative.as_str()) {
            continue;
        }
        let text = std::fs::read_to_string(&file).unwrap_or_default();
        if text.contains("registered_project_outcome") {
            callers.push(relative);
        }
    }
    assert!(
        callers.is_empty(),
        "only the seat's own judgement may call registered_project_outcome; also found in {callers:?}"
    );
}
