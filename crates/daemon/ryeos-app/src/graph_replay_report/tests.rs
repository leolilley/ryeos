use ryeos_runtime::callback_contract::{
    DispatchResultProjection, RuntimeDispatchEffectClass, RuntimeDispatchEvidence,
    RuntimeDispatchPublication, RuntimeDispatchSource,
};

use super::*;

const MISS: RunObservation = RunObservation::Miss;
const REPLAY: RunObservation = RunObservation::Replay;
const FOLDED: RunObservation = RunObservation::Folded;
const UNOBSERVED: RunObservation = RunObservation::Unobserved;

fn config(runs: u64) -> ReplayReportConfig {
    ReplayReportConfig::from_yaml(&format!(
        "never_replayed_after_runs: {runs}\nmax_runs_per_graph: {}\nmax_threads_scanned: 1000\n",
        runs.max(100)
    ))
    .unwrap()
}

fn evidence(
    source: RuntimeDispatchSource,
    class: RuntimeDispatchEffectClass,
    publication: RuntimeDispatchPublication,
) -> RuntimeDispatchEvidence {
    RuntimeDispatchEvidence {
        source,
        effect_class: class,
        action_digest: "a".repeat(64),
        effect_identity: None,
        publication,
        record_hash: None,
        replayed_from: None,
        result_projection: DispatchResultProjection::DispatchedSubject,
    }
}

#[test]
fn a_recorded_node_that_never_replays_is_reported() {
    let reported = judge("fetch", &[MISS, MISS, MISS], &config(3)).unwrap();
    assert_eq!(
        reported,
        NeverReplayed {
            node: "fetch".to_string(),
            runs_observed: 3,
            misses: 3,
        }
    );
}

#[test]
fn one_replay_in_the_window_clears_the_node() {
    assert_eq!(judge("fetch", &[MISS, REPLAY, MISS], &config(3)), None);
}

#[test]
fn fewer_than_n_observed_runs_reports_nothing() {
    assert_eq!(judge("fetch", &[MISS, MISS], &config(3)), None);
    assert_eq!(judge("fetch", &[], &config(3)), None);
}

#[test]
fn a_folded_or_unobserved_run_is_neither_a_miss_nor_a_clear() {
    // Folded and unobserved runs do not count toward the window, and do not
    // clear the node either.
    assert!(judge("fetch", &[MISS, FOLDED, UNOBSERVED, MISS, MISS], &config(3)).is_some());
    // They also do not make up the window: two misses and a folded run is two.
    assert_eq!(judge("fetch", &[MISS, FOLDED, MISS], &config(3)), None);
}

#[test]
fn only_the_newest_n_observed_runs_are_judged() {
    // An old replay outside the newest three does not clear the node.
    assert!(judge("fetch", &[MISS, MISS, MISS, REPLAY], &config(3)).is_some());
}

#[test]
fn dispatch_evidence_classifies_as_miss_replay_folded_or_unobserved() {
    use RuntimeDispatchEffectClass as Class;
    use RuntimeDispatchPublication as Publication;
    use RuntimeDispatchSource as Source;
    let observe_of =
        |source, class, publication| observe(Some(&evidence(source, class, publication)));
    assert_eq!(
        observe_of(Source::Executed, Class::Recorded, Publication::Inserted),
        MISS
    );
    assert_eq!(
        observe_of(Source::Executed, Class::Sealed, Publication::Inserted),
        MISS
    );
    assert_eq!(
        observe_of(
            Source::EffectRecord,
            Class::Recorded,
            Publication::NotApplicable
        ),
        REPLAY
    );
    assert_eq!(
        observe_of(Source::Executed, Class::Recorded, Publication::Folded),
        FOLDED
    );
    assert_eq!(
        observe_of(Source::Executed, Class::Live, Publication::NotApplicable),
        UNOBSERVED
    );
    assert_eq!(observe(None), UNOBSERVED);
}

#[test]
fn the_threshold_outside_its_bound_is_refused_at_load() {
    let missing = ReplayReportConfig::from_yaml("description: nothing here\n").unwrap_err();
    assert_eq!(missing.code, THRESHOLD_MISSING);
    for runs in [0u64, 1] {
        let refused = ReplayReportConfig::from_yaml(&format!(
            "never_replayed_after_runs: {runs}\nmax_runs_per_graph: 50\nmax_threads_scanned: 1000\n"
        ))
        .unwrap_err();
        assert_eq!(refused.code, THRESHOLD_BELOW_TWO, "{runs}");
    }
    for (text, code) in [
        (
            "never_replayed_after_runs: 3\nmax_threads_scanned: 1000\n",
            BOUND_MISSING,
        ),
        (
            "never_replayed_after_runs: 3\nmax_runs_per_graph: 50\n",
            BOUND_MISSING,
        ),
        (
            "never_replayed_after_runs: 3\nmax_runs_per_graph: 0\nmax_threads_scanned: 1000\n",
            BOUND_MISSING,
        ),
    ] {
        assert_eq!(ReplayReportConfig::from_yaml(text).unwrap_err().code, code);
    }
    assert_eq!(config(2).runs(), 2);
    assert_eq!(config(500).runs(), 500);
    let unreadable = ReplayReportConfig::from_yaml("never_replayed_after_runs: [").unwrap_err();
    assert_eq!(unreadable.code, CONFIG_UNREADABLE);
}

#[test]
fn a_window_smaller_than_the_threshold_is_refused_at_load() {
    let refused = ReplayReportConfig::from_yaml(
        "never_replayed_after_runs: 5\nmax_runs_per_graph: 4\nmax_threads_scanned: 1000\n",
    )
    .unwrap_err();
    assert_eq!(refused.code, WINDOW_BELOW_THRESHOLD);
    // Equal is allowed: the window then holds exactly the runs judged.
    let equal = ReplayReportConfig::from_yaml(
        "never_replayed_after_runs: 4\nmax_runs_per_graph: 4\nmax_threads_scanned: 1000\n",
    )
    .unwrap();
    assert_eq!(equal.max_runs_per_graph(), 4);
}

#[test]
fn the_shipped_configuration_reads_and_names_a_threshold() {
    let shipped =
        include_str!("../../../../../bundles/graph/.ryeos/config/ryeos/graph/replay-report.yaml");
    let shipped = ReplayReportConfig::from_yaml(shipped).unwrap();
    assert_eq!(shipped.runs(), 3);
    assert_eq!(shipped.max_runs_per_graph(), 50);
    assert_eq!(shipped.max_threads_scanned(), 2000);
}
