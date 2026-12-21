use ryeos_runtime::callback_contract::{
    DispatchResultProjection, RuntimeDispatchEffectClass, RuntimeDispatchEvidence,
    RuntimeDispatchPublication, RuntimeDispatchSource,
};
use serde_json::json;

use super::*;

fn config(runs: u64) -> ReplayReportConfig {
    ReplayReportConfig::from_yaml(&format!(
        "never_replayed_after_runs: {runs}\nmax_runs_per_graph: 50\nmax_threads_scanned: 1000\n"
    ))
    .unwrap()
}

fn receipt(
    node: &str,
    step: u32,
    source: RuntimeDispatchSource,
    publication: RuntimeDispatchPublication,
) -> ThreadArtifactRecord {
    let dispatch = RuntimeDispatchEvidence {
        source,
        effect_class: RuntimeDispatchEffectClass::Recorded,
        action_digest: "a".repeat(64),
        effect_identity: None,
        publication,
        record_hash: None,
        replayed_from: None,
        result_projection: DispatchResultProjection::DispatchedSubject,
    };
    ThreadArtifactRecord {
        artifact_id: i64::from(step),
        artifact_type: RECEIPT_ARTIFACT_TYPE.to_string(),
        uri: format!("graph://runs/r/node-receipts/{step}"),
        content_hash: None,
        metadata: Some(
            json!({"node": node, "step": step, "definition_ref": "graph:flows/fetch", "dispatch": dispatch}),
        ),
    }
}

fn miss(node: &str) -> ThreadArtifactRecord {
    receipt(
        node,
        0,
        RuntimeDispatchSource::Executed,
        RuntimeDispatchPublication::Inserted,
    )
}

fn replay(node: &str) -> ThreadArtifactRecord {
    receipt(
        node,
        0,
        RuntimeDispatchSource::EffectRecord,
        RuntimeDispatchPublication::NotApplicable,
    )
}

fn run(thread: &str, artifacts: &[ThreadArtifactRecord]) -> GraphRun {
    run_from_artifacts(thread, artifacts)
}

#[test]
fn a_recorded_node_that_never_replays_across_three_runs_is_named_with_its_graph() {
    let runs = [
        run("T-3", &[miss("fetch")]),
        run("T-2", &[miss("fetch")]),
        run("T-1", &[miss("fetch")]),
    ];
    let reported = judge_runs(&runs, &config(3));
    assert_eq!(reported.len(), 1);
    assert_eq!(reported[0].graph, "graph:flows/fetch");
    assert_eq!(reported[0].finding.node, "fetch");
    assert_eq!(reported[0].last_miss_thread, "T-3");
}

#[test]
fn one_replay_in_the_window_clears_the_node_across_runs() {
    let runs = [
        run("T-3", &[miss("fetch")]),
        run("T-2", &[replay("fetch")]),
        run("T-1", &[miss("fetch")]),
    ];
    assert!(judge_runs(&runs, &config(3)).is_empty());
}

#[test]
fn a_run_with_no_receipts_is_unobserved_and_never_a_miss() {
    // Two observed misses and a run whose receipts are gone: three runs, two
    // observations, so nothing is reported at a threshold of three.
    let runs = [
        run("T-3", &[miss("fetch")]),
        run("T-2", &[]),
        run("T-1", &[miss("fetch")]),
    ];
    assert!(judge_runs(&runs, &config(3)).is_empty());
}

#[test]
fn a_node_visited_twice_in_one_run_counts_one_replay_as_a_replay() {
    let both = [
        receipt(
            "fetch",
            1,
            RuntimeDispatchSource::Executed,
            RuntimeDispatchPublication::Inserted,
        ),
        receipt(
            "fetch",
            2,
            RuntimeDispatchSource::EffectRecord,
            RuntimeDispatchPublication::NotApplicable,
        ),
    ];
    assert_eq!(run("T-1", &both).nodes["fetch"], RunObservation::Replay);
}

#[test]
fn other_artifacts_and_receipts_without_dispatch_evidence_are_unobserved() {
    let mut other = miss("fetch");
    other.artifact_type = "something_else".to_string();
    let bare = ThreadArtifactRecord {
        artifact_id: 9,
        artifact_type: RECEIPT_ARTIFACT_TYPE.to_string(),
        uri: "graph://runs/r/node-receipts/9".to_string(),
        content_hash: None,
        metadata: Some(json!({"node": "plain", "step": 9})),
    };
    let observed = run("T-1", &[other, bare]);
    assert!(!observed.nodes.contains_key("fetch"));
    assert_eq!(observed.nodes["plain"], RunObservation::Unobserved);
}

#[test]
fn only_the_newest_runs_of_a_graph_are_judged() {
    let mut runs = Vec::new();
    for index in 0..50 {
        runs.push(run(&format!("T-{index}"), &[miss("fetch")]));
    }
    // An older replay beyond the per-graph bound does not clear the node.
    runs.push(run("T-old", &[replay("fetch")]));
    assert_eq!(judge_runs(&runs, &config(3)).len(), 1);
}

#[test]
fn a_graph_run_is_picked_by_its_receipts_and_named_by_their_definition_ref() {
    let observed = run("T-1", &[miss("fetch")]);
    assert_eq!(observed.graph_ref, "graph:flows/fetch");
    // A thread with no receipt artifacts is not a graph run at all.
    assert!(run("T-2", &[]).nodes.is_empty());
}

#[test]
fn the_report_echoes_the_bounds_it_was_judged_under() {
    let runs = [run("T-1", &[miss("fetch")])];
    let report = build_report(&config(3), 7, 1, &runs);
    assert_eq!(report.never_replayed_after_runs, 3);
    assert_eq!(report.max_runs_per_graph, 50);
    assert_eq!(report.max_threads_scanned, 1000);
    assert_eq!(report.threads_scanned, 7);
    assert_eq!(report.unreadable_threads, 1);
    assert_eq!(report.runs_with_receipts, 1);
}

#[test]
fn a_run_whose_receipts_name_no_graph_is_counted_and_never_judged() {
    let mut nameless = miss("fetch");
    nameless
        .metadata
        .as_mut()
        .unwrap()
        .as_object_mut()
        .unwrap()
        .remove("definition_ref");
    let runs = [
        run_from_artifacts("T-3", std::slice::from_ref(&nameless)),
        run_from_artifacts("T-2", std::slice::from_ref(&nameless)),
        run_from_artifacts("T-1", std::slice::from_ref(&nameless)),
    ];
    assert!(runs.iter().all(|run| run.graph_ref.is_empty()));
    let report = build_report(&config(3), 3, 0, &runs);
    assert_eq!(report.runs_without_graph_name, 3);
    assert!(report.nodes.is_empty());
}
