//! What the daemon observed of a run's recording depth at settle.
//!
//! A protocol declares a recording depth; the record states what the daemon
//! counted among the thread's stored events against it. A typed action or
//! effect is something the run did (a tool call, an approval, a hosted command,
//! a graph step, a child it spawned, an artifact it published), never model
//! input or output. The list is closed, and the guard test below requires every
//! event type the node registers or its emitters write to be counted here or
//! excluded with a reason, so a new emitter cannot slip past unclassified.

use std::collections::BTreeMap;

use ryeos_state::objects::RecordingObservation;

/// Event types that record something the run did.
pub const TYPED_EFFECT_EVENT_TYPES: &[&str] = &[
    "tool_call_start",
    "tool_call_result",
    "hosted_session.approval_requested",
    "approval.requested",
    "hosted_approval.decision_reserved",
    "hosted_approval.delivery_contacting",
    "hosted_approval.delivery_unknown",
    "hosted_approval.delivery_settled",
    "hosted_approval.delivery_expired",
    "hosted_command.contacting",
    "hosted_command.committed",
    "hosted_command.settled",
    "hosted_command.failed_uncontacted",
    "hosted_command.outcome_unknown",
    "graph_step_started",
    "graph_step_completed",
    "graph_branch_taken",
    "graph_foreach_iteration",
    "child_thread_spawned",
    "child_thread_settled",
    "artifact_published",
    "hosted_candidate.captured",
    "hosted_candidate.qualified",
    "hosted_candidate.publication_reserved",
    "hosted_candidate.published",
    "hosted_candidate.publication_not_applied",
    "hosted_candidate.publication_superseded",
    "hosted_candidate.publication_unknown",
    "hosted_candidate.discarded",
];

const MODEL_IO: &str = "model input or output, not an action the run did";
const HARNESS_FACT: &str =
    "a harness fact that reports a decision the run folded, not an action the run took";
const LIFECYCLE: &str = "thread lifecycle or continuation, not an action the run did";
const RECORD: &str =
    "a record about the run (observation, cost, launch fact, facet), not an action";
const STREAM: &str = "stream bytes or tokens, not a typed action";
const STATE: &str = "a state of the run, not an action it took";
const CLOCK: &str = "the clock, not the run";
const OUTCOME: &str = "a record of the outcome, not an action";
const SESSION: &str = "hosted session lifecycle, not an action the run did";
const GRAPH_LIFECYCLE: &str = "graph lifecycle, not an action the run took";

/// Event types that are not typed actions, each with its reason.
pub const EXCLUDED_EVENT_TYPES: &[(&str, &str)] = &[
    ("cognition_in", MODEL_IO),
    ("cognition_out", MODEL_IO),
    ("cognition_reasoning", MODEL_IO),
    ("cognition_frame", MODEL_IO),
    ("cognition_compaction", MODEL_IO),
    ("cognition_input_dropped", HARNESS_FACT),
    ("thread_created", LIFECYCLE),
    ("thread_started", LIFECYCLE),
    ("thread_completed", LIFECYCLE),
    ("thread_failed", LIFECYCLE),
    ("thread_cancelled", LIFECYCLE),
    ("thread_killed", LIFECYCLE),
    ("thread_timed_out", LIFECYCLE),
    ("thread_continued", LIFECYCLE),
    ("edge_recorded", LIFECYCLE),
    ("worker_continuation_admitted", LIFECYCLE),
    ("continuation_requested", LIFECYCLE),
    ("continuation_accepted", LIFECYCLE),
    ("command_submitted", LIFECYCLE),
    ("command_claimed", LIFECYCLE),
    ("command_completed", LIFECYCLE),
    ("stream_opened", STREAM),
    ("token_delta", STREAM),
    ("stream_snapshot", STREAM),
    ("stream_closed", STREAM),
    ("subprocess_output_observed", STREAM),
    ("observation", RECORD),
    ("hook_observation_recorded", RECORD),
    ("hook_failed", RECORD),
    ("project_observation_recorded", RECORD),
    ("provider_call_observation_recorded", RECORD),
    ("as_launched_resolution", RECORD),
    ("as_launched_ref_bindings", RECORD),
    ("runtime_launch_facts", RECORD),
    ("launch_augmentation_cache_hit", RECORD),
    ("process_input_root_selected", RECORD),
    ("launch_tool_reads", RECORD),
    ("launch_binding_rebound", RECORD),
    ("live_root_identity_unchecked", RECORD),
    ("job_attested", RECORD),
    ("thread_facet_set", RECORD),
    ("provider_retry", RECORD),
    ("cost_untracked", RECORD),
    ("thread_usage", RECORD),
    ("attention_acknowledged", RECORD),
    ("act_queued", RECORD),
    ("act_outcome", RECORD),
    ("run_stopped", RECORD),
    ("run_resumed", RECORD),
    ("thread_input_requested", RECORD),
    ("thread_stop_requested", RECORD),
    ("thread_stop_fenced", RECORD),
    ("thread_stop_acknowledged", RECORD),
    ("thread_stop_terminated", RECORD),
    ("thread_stop_observed", RECORD),
    ("thread_effect_unresolved", RECORD),
    ("thread_effect_resolved", RECORD),
    ("milestone", RECORD),
    ("graph_started", GRAPH_LIFECYCLE),
    ("graph_completed", GRAPH_LIFECYCLE),
    ("graph_foreach_started", GRAPH_LIFECYCLE),
    ("graph_node_retry", STATE),
    ("graph_state_recorded", STATE),
    ("graph_follow_suspended", STATE),
    ("approval.expired", CLOCK),
    ("hosted_session.approval_expired", CLOCK),
    ("hosted_session.turn_started", SESSION),
    ("hosted_session.turn_completed", SESSION),
    ("hosted_session.turn_abandoned", SESSION),
    ("worker_session.restored", SESSION),
    ("worker_session.handoff_aborted", SESSION),
    ("provider_attempt_budget_transition_v1", RECORD),
    ("resource_budget_transition_v1", RECORD),
    ("resource_precontact_budget_transition_v1", RECORD),
    ("hosted_bounded_execution.terminal_outcome", OUTCOME),
    (
        "hosted_candidate.integration_process_completed",
        "durable proof that the sealed integration process exited, not an action the run took",
    ),
];

/// Whether an event type records something the run did.
pub fn is_typed_effect(event_type: &str) -> bool {
    TYPED_EFFECT_EVENT_TYPES.contains(&event_type)
}

/// What the daemon observed, from the thread's stored events counted by type.
/// An event type in neither list counts as stored and not typed.
/// The settle path writes a run's recording depth exactly once. A snapshot
/// that already carries one is refused with this typed error, never
/// overwritten.
#[derive(Debug, thiserror::Error)]
#[error(
    "recording_depth_already_recorded: the thread snapshot already records its recording depth; \
     it is written once, at terminal settle"
)]
pub struct RecordingDepthAlreadyRecorded;

impl RecordingDepthAlreadyRecorded {
    pub const CODE: &'static str = "recording_depth_already_recorded";
}

/// Refuse a second write of the recording depth.
pub fn require_unrecorded(
    existing: Option<&ryeos_state::objects::RecordingDepthRecord>,
) -> Result<(), RecordingDepthAlreadyRecorded> {
    match existing {
        None => Ok(()),
        Some(_) => Err(RecordingDepthAlreadyRecorded),
    }
}

pub fn observe(counts: &BTreeMap<String, u64>) -> RecordingObservation {
    let stored_events = counts.values().sum();
    let typed_events = counts
        .iter()
        .filter(|(event_type, _)| is_typed_effect(event_type))
        .map(|(_, count)| count)
        .sum();
    RecordingObservation {
        stored_events,
        typed_events,
    }
}

#[cfg(test)]
mod tests {
    /// The refusal travels as a type a caller can downcast, with its code a
    /// constant on that type, never only as a message prefix.
    #[test]
    fn the_second_write_refusal_is_a_typed_error() {
        let error: anyhow::Error = RecordingDepthAlreadyRecorded.into();
        assert!(
            error
                .downcast_ref::<RecordingDepthAlreadyRecorded>()
                .is_some()
        );
        assert_eq!(
            RecordingDepthAlreadyRecorded::CODE,
            "recording_depth_already_recorded"
        );
    }

    #[test]
    fn the_recording_depth_is_written_once() {
        let record = ryeos_state::objects::RecordingDepthRecord {
            declared: "structured".to_owned(),
            observed: observe(&BTreeMap::new()),
        };
        require_unrecorded(None).unwrap();
        let error = require_unrecorded(Some(&record)).unwrap_err();
        assert!(
            error
                .to_string()
                .starts_with(RecordingDepthAlreadyRecorded::CODE)
        );
    }

    use super::*;
    use std::collections::BTreeSet;
    use std::path::{Path, PathBuf};

    fn classified() -> BTreeSet<&'static str> {
        let mut known: BTreeSet<&'static str> = TYPED_EFFECT_EVENT_TYPES.iter().copied().collect();
        for (event_type, reason) in EXCLUDED_EVENT_TYPES {
            assert!(!reason.is_empty(), "{event_type} has no reason");
            assert!(
                known.insert(event_type),
                "{event_type} is both counted and excluded, or listed twice"
            );
        }
        known
    }

    fn repository() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(3)
            .expect("repository root")
            .to_path_buf()
    }

    #[test]
    fn the_counted_and_excluded_lists_are_disjoint_and_every_exclusion_has_a_reason() {
        classified();
    }

    #[test]
    fn every_registered_event_type_is_counted_or_excluded() {
        let known = classified();
        for event_type in ryeos_state::event_types::ALL {
            assert!(
                known.contains(event_type),
                "registered event type `{event_type}` is neither counted nor excluded"
            );
        }
    }

    /// The timeline names the empty-reply correction by the prefix of its
    /// recorded kind; the runtime owns that prefix, so a change to either one
    /// fails here until the other follows.
    #[test]
    fn the_timeline_names_the_empty_reply_prefix_the_runtime_writes() {
        let timeline = std::fs::read_to_string(
            repository().join("bundles/ryeos-ui/.ryeos/config/ryeos/ui/timeline/thread.yaml"),
        )
        .expect("read the timeline vocabulary");
        let literal = format!(
            "starts_with: [payload.kind, {}]",
            ryeos_runtime::cognition::KIND_EMPTY_REPLY_PREFIX
        );
        assert!(
            timeline.contains(&literal),
            "the timeline does not carry `{literal}`"
        );
    }

    #[test]
    fn every_event_type_the_timeline_reads_is_counted_or_excluded() {
        let known = classified();
        let timeline = std::fs::read_to_string(
            repository().join("bundles/ryeos-ui/.ryeos/config/ryeos/ui/timeline/thread.yaml"),
        )
        .expect("read the timeline vocabulary");
        let mut keys = 0;
        for line in timeline.lines() {
            let Some(rest) = line.strip_prefix("  ") else {
                continue;
            };
            if rest.starts_with(' ') || rest.starts_with('#') {
                continue;
            }
            let Some(key) = rest.strip_suffix(':') else {
                continue;
            };
            if !key
                .chars()
                .all(|c| c.is_ascii_lowercase() || c == '_' || c == '.')
            {
                continue;
            }
            keys += 1;
            assert!(
                known.contains(key),
                "timeline event type `{key}` is neither counted nor excluded"
            );
        }
        assert!(keys > 30, "the timeline scan found only {keys} event types");
    }

    /// The dotted families the hosted emitters write. Every literal of one of
    /// them in an emitter's source must be classified, so an emitted type the
    /// timeline does not show cannot go unclassified.
    #[test]
    fn every_event_type_literal_the_emitters_write_is_counted_or_excluded() {
        const FAMILIES: [&str; 7] = [
            "hosted_command.",
            "hosted_session.",
            "hosted_approval.",
            "hosted_candidate.",
            "hosted_bounded_execution.",
            "worker_session.",
            "approval.",
        ];
        const EMITTERS: [&str; 3] = [
            "crates/daemon/ryeos-app/src/dedicated_session_service.rs",
            "crates/daemon/ryeos-api/src/handlers/dedicated_sessions.rs",
            "crates/tools/structured-session/src/main.rs",
        ];
        let known = classified();
        let root = repository();
        let mut scanned = 0;
        for emitter in EMITTERS {
            let source = std::fs::read_to_string(root.join(emitter)).expect("read an emitter");
            for literal in source.split('"').skip(1).step_by(2) {
                let is_event_type = FAMILIES.iter().any(|family| literal.starts_with(family))
                    && !literal.ends_with(".json")
                    && literal
                        .chars()
                        .all(|c| c.is_ascii_lowercase() || c == '_' || c == '.');
                if !is_event_type {
                    continue;
                }
                scanned += 1;
                assert!(
                    known.contains(literal),
                    "{emitter} writes event type `{literal}`, which is neither counted nor excluded"
                );
            }
        }
        assert!(
            scanned > 20,
            "the emitter scan found only {scanned} literals"
        );
    }

    #[test]
    fn model_input_and_output_never_count() {
        let mut counts = BTreeMap::new();
        counts.insert("cognition_in".to_owned(), 5);
        counts.insert("cognition_out".to_owned(), 5);
        counts.insert("thread_started".to_owned(), 1);
        let observed = observe(&counts);
        assert_eq!(observed.stored_events, 11);
        assert_eq!(observed.typed_events, 0);
        counts.insert("tool_call_result".to_owned(), 2);
        counts.insert("hosted_command.settled".to_owned(), 1);
        assert_eq!(observe(&counts).typed_events, 3);
    }

    #[test]
    fn a_structured_run_with_no_typed_event_is_flagged_not_changed() {
        let record = ryeos_state::objects::RecordingDepthRecord {
            declared: "structured".to_owned(),
            observed: RecordingObservation {
                stored_events: 4,
                typed_events: 0,
            },
        };
        assert!(record.declared_exceeds_observed());
        assert_eq!(record.declared, "structured");
        let opaque = ryeos_state::objects::RecordingDepthRecord {
            declared: "opaque".to_owned(),
            ..record
        };
        assert!(!opaque.declared_exceeds_observed());
    }
}
