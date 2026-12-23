//! A thread's interrupt and follow-up come from the acts its launch sealed,
//! never from a fact of its kind. No file that answers for a thread may read a
//! kind-level follow-up or interrupt fact: the one reader is the per-thread
//! one, which reads the sealed acts for a kind that takes them from its item.
//! A plant shows the scan finds a kind-level read.

use std::path::{Path, PathBuf};

use super::rust_source_text;

/// The files that answer for a thread's follow-up or interrupt.
const ANSWERING: &[&str] = &[
    "crates/daemon/ryeos-app/src/thread_lifecycle.rs",
    "crates/daemon/ryeos-app/src/command_service.rs",
    "crates/daemon/ryeos-api/src/handlers/threads_input.rs",
    "crates/daemon/ryeos-api/src/handlers/threads_list.rs",
    "crates/daemon/ryeos-ui/src/handlers/ui_field_runs.rs",
];

/// Reads of a kind's own interrupt or follow-up fact.
const KIND_LEVEL: &[&str] = &["followup_for_kind", "interrupt_for_kind"];

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .expect("workspace root")
        .to_path_buf()
}

fn kind_level_reads(text: &str) -> Vec<&'static str> {
    KIND_LEVEL
        .iter()
        .copied()
        .filter(|name| text.contains(name))
        .collect()
}

#[test]
fn no_file_answering_for_a_thread_reads_a_kind_level_act_fact() {
    let root = workspace_root();
    for file in ANSWERING {
        let source = std::fs::read_to_string(root.join(file))
            .unwrap_or_else(|error| panic!("read {file}: {error}"));
        let production = rust_source_text::production_text(file, &source);
        let found = kind_level_reads(&production);
        assert!(
            found.is_empty(),
            "{file} reads a kind-level act fact {found:?}: a thread's acts are the ones it sealed"
        );
    }
}

#[test]
fn a_planted_kind_level_read_is_found() {
    let planted = "let takes = threads.supports_operator_followup_for_kind(kind);";
    assert_eq!(kind_level_reads(planted), vec!["followup_for_kind"]);
}
