//! The status vocabulary table: the shipped definition words every status a
//! thread read returns, and a table that lists one status twice is refused.

use std::path::PathBuf;

use ryeos_timeline::Definition;

#[test]
fn a_status_listed_twice_is_refused() {
    let error = Definition::from_yaml(
        "statuses:\n  - {status: failed, label: Failed}\n  - {status: failed, label: Broken}\nevents: {}\n",
    )
    .unwrap_err();
    assert!(error.contains("`failed` is listed twice"), "{error}");
}

#[test]
fn the_shipped_definition_words_the_thread_statuses() {
    let text = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../bundles/ryeos-ui/.ryeos/config/ryeos/ui/timeline/thread.yaml"),
    )
    .unwrap();
    let definition = Definition::from_yaml(&text).unwrap();
    for status in [
        "created",
        "running",
        "completed",
        "failed",
        "cancelled",
        "killed",
        "timed_out",
        "continued",
    ] {
        let row = definition
            .status_row(status)
            .unwrap_or_else(|| panic!("{status}"));
        assert!(!row.label.is_empty());
    }
    assert!(definition.status_row("exploded").is_none());
}
