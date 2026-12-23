//! Nothing but the failure-reason module reads the failure table, so a caller
//! cannot reach a reason except through the diagnostics read that the handler
//! gates on its capability.

use std::path::{Path, PathBuf};

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("read dir") {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            let name = path
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("");
            if name != "target" && !name.starts_with('.') {
                rust_files(&path, out);
            }
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn only_the_failure_reason_module_and_the_runtime_db_name_the_failure_table() {
    // Built from parts so this file does not name the table itself.
    let table = ["thread_failure", "_reason"].concat();
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut files = Vec::new();
    rust_files(&crates, &mut files);
    // Full paths under the ryeos-app crate, never bare file names.
    let app = Path::new(env!("CARGO_MANIFEST_DIR"))
        .canonicalize()
        .expect("crate root");
    let allowed: Vec<PathBuf> = [
        "src/runtime_db.rs",
        "src/runtime_db/thread_failure_reason.rs",
        "src/runtime_db/thread_failure_reason_guard_tests.rs",
    ]
    .iter()
    .map(|relative| app.join(relative))
    .collect();
    let mut offenders = Vec::new();
    for file in files {
        let text = std::fs::read_to_string(&file).expect("read source");
        let full = file.canonicalize().expect("source path");
        if text.contains(&table) && !allowed.contains(&full) {
            offenders.push(file.display().to_string());
        }
    }
    assert!(
        offenders.is_empty(),
        "files naming the failure table: {offenders:?}"
    );
}

#[test]
fn the_runtime_db_names_the_failure_table_only_in_schema_cleanup_and_report_code() {
    let table = ["thread_failure", "_reason"].concat();
    let text =
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/runtime_db.rs"))
            .expect("read runtime_db.rs");
    for line in text.lines().filter(|line| line.contains(&table)) {
        let line = line.trim();
        let ok = line.starts_with("--")
            || line.contains(&["thread_failure", "_reasons"].concat())
            || line.starts_with("mod ")
            || line.starts_with("pub use thread_failure_reason")
            || line.starts_with("mod thread_failure_reason")
            || line.starts_with("CREATE TABLE")
            || line.starts_with("name:")
            || line.starts_with("\"DELETE FROM")
            || line.contains("count(connection")
            || line.contains("conn.execute(\"DELETE FROM");
        assert!(
            ok,
            "runtime_db.rs reads the failure table outside the reviewed places: {line}"
        );
    }
}
