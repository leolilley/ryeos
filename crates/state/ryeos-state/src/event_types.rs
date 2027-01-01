//! Canonical wire strings for runtime event types — the single source of truth.
//!
//! `ryeos-state` is the lowest layer that both the projection (here) and the
//! higher-level `RuntimeEventType` enum (`ryeos-runtime`, which depends on this
//! crate) share. Defining the strings here lets the enum map its variants to
//! these constants AND lets the projection match against them, so neither side
//! spells a literal and a wire-string change happens in exactly one place.

/// Defines each wire-string constant and `ALL`, the list of every one of them,
/// from a single declaration so a constant cannot exist without being listed.
macro_rules! event_types {
    ($($(#[$meta:meta])* $name:ident = $value:literal;)*) => {
        $($(#[$meta])* pub const $name: &str = $value;)*

        /// Every event type registered here, in declaration order.
        pub const ALL: &[&str] = &[$($name),*];
    };
}

event_types! {
    THREAD_CREATED = "thread_created";
    THREAD_STARTED = "thread_started";
    THREAD_COMPLETED = "thread_completed";
    THREAD_FAILED = "thread_failed";
    THREAD_CANCELLED = "thread_cancelled";
    THREAD_KILLED = "thread_killed";
    THREAD_TIMED_OUT = "thread_timed_out";
    THREAD_CONTINUED = "thread_continued";

    /// Daemon-authored, once per stop request: the intent (`cancel` or
    /// `kill`), the origin, who asked (from authentication only: the caller's
    /// principal, the thread whose stop or end this one follows from, or the
    /// node) and an optional bounded reason. A later request appends another.
    THREAD_STOP_REQUESTED = "thread_stop_requested";
    /// Daemon-authored, once per thread, beside its first stop request: the
    /// time from which the thread admits no new work.
    THREAD_STOP_FENCED = "thread_stop_fenced";
    /// Daemon-authored when the stopped thread showed it saw the stop: the
    /// source (`runtime`, `command_claim` or `session_cancel`) and the time. A
    /// thread that never shows it has no such event.
    THREAD_STOP_ACKNOWLEDGED = "thread_stop_acknowledged";
    /// Daemon-authored when a stopped thread reaches its terminal: the status,
    /// how its process was stopped and, when one is recorded, the process
    /// settlement it ended on.
    THREAD_STOP_TERMINATED = "thread_stop_terminated";
    /// Daemon-authored at a stopped thread's terminal, one per effect left
    /// with an unknown outcome: the subsystem, the subsystem's own record id
    /// and the kind of effect. It names the record and copies none of it.
    THREAD_EFFECT_UNRESOLVED = "thread_effect_unresolved";
    /// Daemon-authored when a record named by an unresolved effect later
    /// settles: the subsystem, the record id and the outcome.
    THREAD_EFFECT_RESOLVED = "thread_effect_resolved";
    /// Runtime-asserted, at most once per thread and only between the stop's
    /// fence and its termination: the runtime saw the stop.
    THREAD_STOP_OBSERVED = "thread_stop_observed";

    EDGE_RECORDED = "edge_recorded";
    CHILD_THREAD_SPAWNED = "child_thread_spawned";
    /// Written to a following parent when a followed child settles: the child,
    /// its follow, status, closed `outcome_kind`, a bounded result summary and
    /// cost. One per followed child, keyed by the child thread id.
    CHILD_THREAD_SETTLED = "child_thread_settled";
    /// Written to a worker placement admitted to continue a completed
    /// predecessor's upstream conversation: the predecessor placement and the
    /// upstream session id the successor was admitted with. One per successor.
    WORKER_CONTINUATION_ADMITTED = "worker_continuation_admitted";
    CONTINUATION_REQUESTED = "continuation_requested";
    CONTINUATION_ACCEPTED = "continuation_accepted";
    COMMAND_SUBMITTED = "command_submitted";
    COMMAND_CLAIMED = "command_claimed";
    COMMAND_COMPLETED = "command_completed";

    STREAM_OPENED = "stream_opened";
    TOKEN_DELTA = "token_delta";
    STREAM_SNAPSHOT = "stream_snapshot";
    STREAM_CLOSED = "stream_closed";
    /// Daemon projection of a validated subprocess frame. Multiple bounded pieces
    /// of one frame are committed atomically; this is observation, not exit authority.
    SUBPROCESS_OUTPUT_OBSERVED = "subprocess_output_observed";
    OBSERVATION = "observation";
    /// Daemon-authored durable result of a hook declared as `observation`.
    HOOK_OBSERVATION_RECORDED = "hook_observation_recorded";
    /// Daemon-authored classified failure for an observation hook.
    HOOK_FAILED = "hook_failed";
    /// Daemon-authored, source-scoped project observation with a stable identity.
    PROJECT_OBSERVATION_RECORDED = "project_observation_recorded";
    PROVIDER_CALL_OBSERVATION_RECORDED = "provider_call_observation_recorded";

    ARTIFACT_PUBLISHED = "artifact_published";
    AS_LAUNCHED_RESOLUTION = "as_launched_resolution";
    AS_LAUNCHED_REF_BINDINGS = "as_launched_ref_bindings";
    RUNTIME_LAUNCH_FACTS = "runtime_launch_facts";
    LAUNCH_AUGMENTATION_CACHE_HIT = "launch_augmentation_cache_hit";
    /// Daemon-authored, once per launch attempt: the kind of root the process's
    /// inputs were laid out in (`live`, `sparse_private`, `pinned`, ...). Names no path.
    PROCESS_INPUT_ROOT_SELECTED = "process_input_root_selected";
    /// Daemon-authored, once per launch attempt of a directive: the tools of
    /// the run's inventory that declare `reads`, each with the argument that
    /// names what it reads and the space (bundle, node or project) it resolved
    /// in. Built from descriptors the daemon made; a runtime cannot append it.
    LAUNCH_TOOL_READS = "launch_tool_reads";
    /// Daemon-authored, once in the birth batch of an operator rebind
    /// successor: the source thread, each replaced ref binding (`from`, `to`)
    /// and the launch's runtime facts before and after.
    LAUNCH_BINDING_REBOUND = "launch_binding_rebound";
    /// Daemon-authored, once on a resumed run of a live project root whose
    /// recorded directory identity could not be compared with the re-admitted
    /// directory (`reason`: `different_boot` or `boot_id_unavailable`). It
    /// tells the run's owner that the resume checked less than it does within
    /// one boot.
    LIVE_ROOT_IDENTITY_UNCHECKED = "live_root_identity_unchecked";
    /// Daemon-authored, once per launched thread, in the commit that attaches
    /// its admitted launch capsule: `attestation_hash` names the node-signed
    /// attestation of who launched it, on which backend, under which policy.
    JOB_ATTESTED = "job_attested";
    THREAD_FACET_SET = "thread_facet_set";

    COGNITION_IN = "cognition_in";
    COGNITION_OUT = "cognition_out";
    COGNITION_REASONING = "cognition_reasoning";
    COGNITION_FRAME = "cognition_frame";
    COGNITION_COMPACTION = "cognition_compaction";
    /// A harness input the run stopped carrying, with the reason.
    COGNITION_INPUT_DROPPED = "cognition_input_dropped";

    TOOL_CALL_START = "tool_call_start";
    TOOL_CALL_RESULT = "tool_call_result";

    GRAPH_STARTED = "graph_started";
    GRAPH_COMPLETED = "graph_completed";
    GRAPH_STEP_STARTED = "graph_step_started";
    GRAPH_STEP_COMPLETED = "graph_step_completed";
    GRAPH_BRANCH_TAKEN = "graph_branch_taken";
    GRAPH_FOREACH_STARTED = "graph_foreach_started";
    GRAPH_FOREACH_ITERATION = "graph_foreach_iteration";
    GRAPH_FOLLOW_SUSPENDED = "graph_follow_suspended";
    GRAPH_NODE_RETRY = "graph_node_retry";
    GRAPH_STATE_RECORDED = "graph_state_recorded";

    PROVIDER_RETRY = "provider_retry";
    PROVIDER_ATTEMPT_BUDGET_TRANSITION_V1 = "provider_attempt_budget_transition_v1";
    RESOURCE_BUDGET_TRANSITION_V1 = "resource_budget_transition_v1";
    RESOURCE_PRECONTACT_BUDGET_TRANSITION_V1 = "resource_precontact_budget_transition_v1";
    COST_UNTRACKED = "cost_untracked";
    THREAD_USAGE = "thread_usage";
    /// Daemon-authored on the subject's chain when the operator acknowledges an
    /// attention item: the item id, kind and the acknowledging principal. The
    /// item stays hidden until it has activity newer than this event.
    ATTENTION_ACKNOWLEDGED = "attention_acknowledged";
    /// Daemon-authored when a follow-up, interrupt or decline reason is admitted
    /// and queued for a running thread: the acting identity, the act, the grant
    /// it was admitted on (digest and authority-log position) and the owner at
    /// queue time. Its one outcome is `act_outcome`.
    ACT_QUEUED = "act_queued";
    /// Daemon-authored, exactly one per `act_queued`: the queued event, and
    /// whether the act was delivered or refused with its typed code.
    /// `delivered` means judged and released to the runtime's poll, at most
    /// once: a node crash after the outcome is written and before the runtime
    /// folds the input loses the input, and the record still says delivered.
    ACT_OUTCOME = "act_outcome";
    /// Daemon-authored when a running thread's act is refused because its
    /// owner's grant no longer holds what the step needs and the node's policy
    /// parks the run before that step: what the step needed, the one check's
    /// code and the authority-log head the daemon saw. Written before the
    /// parked-run index row it names.
    RUN_STOPPED = "run_stopped";
    /// Daemon-authored on the stopped thread's chain when its parked run
    /// resumes: the `run_stopped` it ends, the successor launched and the
    /// authority-log head the daemon saw when it judged the step again.
    RUN_RESUMED = "run_resumed";
    /// Daemon-authored on the asking thread's chain when a run asks a person
    /// for input: the ask id, the prompt, the options (ids and labels), the
    /// source, and the two digests an answer must echo. The answer is not an
    /// event of its own: it is the cause the `run_resumed` that follows carries.
    THREAD_INPUT_REQUESTED = "thread_input_requested";

    /// Generic domain-event channel: one engine event carrying a namespaced
    /// `kind` plus a free `payload`, emitted by the runtime on behalf of a
    /// tool/directive result. Content declares the kinds and styles them via
    /// view-yaml `projections.event_kinds`; the engine stays domain-agnostic.
    MILESTONE = "milestone";
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThreadOutcomeKind {
    Success,
    Failure,
}

/// Terminal classification for a thread lifecycle event. The one
/// authority: clients must consume this, never re-type the sets.
pub fn thread_terminal_outcome(event_type: &str) -> Option<ThreadOutcomeKind> {
    match event_type {
        THREAD_COMPLETED | THREAD_CONTINUED => Some(ThreadOutcomeKind::Success),
        THREAD_FAILED | THREAD_CANCELLED | THREAD_KILLED | THREAD_TIMED_OUT => {
            Some(ThreadOutcomeKind::Failure)
        }
        _ => None,
    }
}

/// Whether an `outcome_code` names a failed run. Lives beside the event
/// vocabulary so outcome words have a single home. A child stopped because its
/// session ended (`cancelled_by_parent_end`) is stopped, never failed.
pub fn outcome_code_is_failure(code: &str) -> bool {
    if let Some(suffix) = code.strip_prefix("exit:") {
        return suffix != "0";
    }
    matches!(
        code,
        "failure"
            | "failed"
            | "error"
            | "cancelled"
            | "canceled"
            | "timeout"
            | "timed_out"
            | "nonzero"
            | "not_ok"
    )
}

#[cfg(test)]
mod tests {
    use super::{ALL, outcome_code_is_failure};
    use std::collections::BTreeSet;

    #[test]
    fn a_child_stopped_by_its_session_ending_is_not_a_failure() {
        assert!(!outcome_code_is_failure("cancelled_by_parent_end"));
        assert!(outcome_code_is_failure("cancelled"));
        assert!(outcome_code_is_failure("failed"));
    }

    #[test]
    fn all_has_no_duplicates() {
        let unique: BTreeSet<&str> = ALL.iter().copied().collect();
        assert_eq!(unique.len(), ALL.len(), "duplicate wire string in ALL");
    }
}
