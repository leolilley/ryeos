//! Every progressive event type something emits is either a running text the
//! shipped `event_storage` policy declares, or listed here as whole records
//! with the reason. The secret floor holds back the end of a running text
//! across records; a progressive type that streams a text in pieces and is on
//! neither list would let a secret split across two of its records reach a
//! caller that is not the operator. The sweep reads non-test source the way
//! the callers guards do.

use std::path::{Path, PathBuf};

use ryeos_node_runtime::node_policy::sections::event_storage::shipped_running_texts;
use ryeos_runtime::events::RuntimeEventType;

#[path = "../../../../tests/support/rust_source_text.rs"]
mod rust_source_text;

/// Every progressive event type, with the name its emitters spell.
const PROGRESSIVE: [(RuntimeEventType, &str); 5] = [
    (RuntimeEventType::TokenDelta, "TokenDelta"),
    (RuntimeEventType::StreamSnapshot, "StreamSnapshot"),
    (RuntimeEventType::CognitionReasoning, "CognitionReasoning"),
    (RuntimeEventType::Observation, "Observation"),
    (
        RuntimeEventType::GraphForeachIteration,
        "GraphForeachIteration",
    ),
];

/// Progressive types whose every record is whole: no text continues from one
/// record into the next, so the floor masks each on its own.
const WHOLE_RECORDS: &[(&str, &str)] = &[
    (
        "stream_snapshot",
        "a snapshot carries the whole current value, never a piece of a longer one",
    ),
    (
        "cognition_reasoning",
        "each record is one hook's whole event and result",
    ),
    ("observation", "each record is one whole observation"),
    (
        "graph_foreach_iteration",
        "each record is one iteration's whole result",
    ),
];

/// The files that define the types or the policy, not emit them.
const DEFINITIONS: &[&str] = &[
    "crates/engine/ryeos-runtime/src/events.rs",
    "crates/engine/ryeos-node-runtime/src/node_policy/sections/event_storage.rs",
];

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../..")
        .canonicalize()
        .unwrap()
}

fn sources(root: &Path, dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if path.is_dir() {
            if matches!(name.as_str(), "tests" | "target" | "benches" | "examples") {
                continue;
            }
            sources(root, &path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs")
            && !name.ends_with("tests.rs")
            && !name.contains("test_support")
        {
            out.push(path.strip_prefix(root).unwrap().to_owned());
        }
    }
}

/// One reason per progressive type that `files` emit and neither list names.
fn unlisted_emitters(files: &[(String, String)]) -> Vec<String> {
    let running: Vec<String> = shipped_running_texts()
        .into_iter()
        .map(|entry| entry.event_type)
        .collect();
    let mut reasons = Vec::new();
    for (event_type, variant) in PROGRESSIVE {
        let wire = event_type.as_str();
        if running.iter().any(|name| name == wire)
            || WHOLE_RECORDS.iter().any(|(name, _)| *name == wire)
        {
            continue;
        }
        let needle = format!("RuntimeEventType::{variant}");
        let emitters: Vec<&str> = files
            .iter()
            .filter(|(path, _)| !DEFINITIONS.contains(&path.as_str()))
            .filter(|(path, text)| rust_source_text::production_text(path, text).contains(&needle))
            .map(|(path, _)| path.as_str())
            .collect();
        if !emitters.is_empty() {
            reasons.push(format!(
                "`{wire}` is emitted by {} and is neither a declared running text nor listed as \
                 whole records: declare its text in the shipped `event_storage` running_texts, \
                 or add it to WHOLE_RECORDS with the reason no text continues across its records",
                emitters.join(", ")
            ));
        }
    }
    reasons
}

#[test]
fn the_progressive_list_is_the_runtime_floor() {
    for (event_type, _) in PROGRESSIVE {
        assert!(event_type.is_progressive(), "{}", event_type.as_str());
    }
    for (name, _) in WHOLE_RECORDS {
        assert!(
            PROGRESSIVE
                .iter()
                .any(|(event_type, _)| event_type.as_str() == *name),
            "{name} is not a progressive type"
        );
    }
}

#[test]
fn every_progressive_emitter_is_a_running_text_or_listed_as_whole_records() {
    let root = workspace_root();
    let mut paths = Vec::new();
    sources(&root, &root.join("crates"), &mut paths);
    assert!(paths.len() > 500, "the sweep found {} files", paths.len());
    let files: Vec<(String, String)> = paths
        .iter()
        .map(|path| {
            (
                path.to_string_lossy().into_owned(),
                std::fs::read_to_string(root.join(path)).unwrap(),
            )
        })
        .collect();
    let reasons = unlisted_emitters(&files);
    assert!(reasons.is_empty(), "{}", reasons.join("\n"));
}

#[test]
fn an_unlisted_emitter_fails_the_guard() {
    let planted = vec![(
        "crates/runtimes/planted/src/stream.rs".to_owned(),
        "pub fn send(client: &Client) {\n    client.append(RuntimeEventType::TokenDelta, payload());\n}\n"
            .to_owned(),
    )];
    let reasons = unlisted_emitters(&planted);
    assert_eq!(reasons.len(), 1, "{reasons:?}");
    assert!(reasons[0].contains("`token_delta`"), "{}", reasons[0]);
    assert!(reasons[0].contains("planted"), "{}", reasons[0]);
}
