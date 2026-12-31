use std::collections::BTreeMap;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine as _;
use rand::RngCore;
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::env_contract::{DaemonRootEnv, EnvBinding, EnvSourceDetail};
use crate::event_store_service::EventStoreService;
use crate::event_stream::ThreadEventHub;
use crate::kind_profiles::KindProfileRegistry;
use crate::state_store::{
    ChildLineageAppendOutcome,
    FinalizeCreatedUnattachedOutcome as StoreFinalizeCreatedUnattachedOutcome,
    FinalizeIfNonterminalOutcome as StoreFinalizeIfNonterminalOutcome, FinalizeThreadRecord,
    NewArtifactRecord, NewEventRecord, NewThreadRecord, PersistedEventRecord,
    StateAnchorPublication, StateAnchorPublishParams, StateStore, ThreadArtifactRecord,
    ThreadDetail, ThreadEdgeRecord, ThreadListItem, ThreadResultRecord,
};
use ryeos_engine::canonical_ref::CanonicalRef;
use ryeos_engine::contracts::{
    EffectivePrincipal, EngineContext, ExecutionArtifact, ExecutionCompletion, ExecutionHints,
    ExecutionPlan, FinalCost, ItemMetadata, ItemSourceRoot, ItemSpace, LaunchMode, PinnedVersion,
    PlanArgument, PlanContext, PlanSubprocessSpec, Principal, ProjectContext, ResolvedItem,
    ResolvedSourceFormat, RuntimeEnvSource, ShadowedCandidate, SignatureEnvelope, SignatureHeader,
    SignerFingerprint, SubjectResolutionAuthority, ThreadTerminalStatus, TrustClass, VerifiedItem,
};
use ryeos_engine::engine::Engine;
use ryeos_engine::history_policy::{
    NodeHistoryPolicyProvenance, PolicyProvenance, ResolvedNodeThreadHistoryPolicy,
    ResolvedThreadHistoryPolicy,
};
use ryeos_engine::resolution::TrustClass as ResolutionTrustClass;
use ryeos_state::UsageSubject;
use ryeos_state::external_content::qualification_purpose::QualificationLaunchPurpose;
use ryeos_state::objects::ThreadStatus;

/// Re-export so daemon crates that depend only on `ryeos-app` (e.g. `ryeos-ui`)
/// can name the watch sort without a direct `ryeos-state` dependency.
pub use ryeos_state::queries::{ThreadListFilter, ThreadSort};

mod direct_execution;
#[cfg(test)]
mod dispatch_child_lineage_tests;
#[cfg(test)]
mod dispatch_child_settle_tests;
#[cfg(test)]
mod engine_error_context_tests;
mod fenced_retirement;
pub mod managed_runtime_identity;
mod sealed_request;
mod validation;

#[cfg(test)]
pub(crate) use direct_execution::external_direct_program_test_fixture;
pub use direct_execution::{
    ADMITTED_DIRECT_PROJECT_ROOT, ItemReleaseError, PlanProgram, PreparedExternalDirectProjectFile,
    PreparedItemPlan, ProcessContainmentRequirement, ProcessContainmentUnavailable,
    RealizationMemberRefused, RunningItem, SpawnItemFailure, SpawnItemFailureDisposition,
    SpawnItemParams, SpawnedItemAwaitingAttachment, SpawnedPersistentSessionAwaitingAttachment,
    capsule_requires_external_direct, effective_child_external_content_declarations,
    external_direct_environment, prepare_bundle_item_plan_for_qualification,
    prepare_captured_item_plan, prepare_external_direct_project_file,
    prepare_external_qualification_local_worker_plan, prepare_item_plan,
    qualification_worker_selection_admits_posture, spawn_item,
    with_prepared_external_qualification_local_worker_plan,
};
pub(crate) use direct_execution::{
    ComparablePlan, CompiledExternalDirectProgram, compile_external_direct_program,
    differing_plan_paths, plan_ignoring_run_bound, retained_plan_matches_rederivation,
    validate_retained_external_direct_program,
};
#[cfg(test)]
use sealed_request::SEALED_ROOT_EXECUTION_REQUEST_SCHEMA_VERSION;
pub use sealed_request::{AdmittedProgramSubject, SealedRootExecutionRequest};

const RECORDED_SERVICE_ADMISSION_SCHEMA: u64 = 1;
const RECORDED_SERVICE_PARAMETERS_DIGEST_FIELD: &str = "admitted_parameters_digest";

use validation::{
    normalize_terminal_status, validate_kind, validate_launch_mode, validate_thread_id_format,
};

/// Read-only observation issued exclusively by this module after durable
/// completion. Payload/status are observations, not launch authorization.
pub struct DurableThreadTerminal<'a> {
    thread_id: &'a str,
    terminal_status: &'a str,
    outcome_code: Option<&'a str>,
    result: Option<&'a Value>,
    state_store: &'a StateStore,
}

impl DurableThreadTerminal<'_> {
    pub fn thread_id(&self) -> &str {
        self.thread_id
    }
    pub fn terminal_status(&self) -> &str {
        self.terminal_status
    }
    pub fn outcome_code(&self) -> Option<&str> {
        self.outcome_code
    }
    pub fn result(&self) -> Option<&Value> {
        self.result
    }
    pub fn admitted_launch_capsule_hash(&self) -> Result<Option<String>> {
        self.state_store
            .admitted_launch_capsule_hash(self.thread_id)
    }
}

/// Typed code for a child with an upstream that no signed parent event can record.
pub const CHILD_LINEAGE_UNRECORDABLE: &str = "child_lineage_unrecordable";

pub struct ThreadLifecycleService {
    state_store: Arc<StateStore>,
    engine: Arc<Engine>,
    kind_profiles: Arc<KindProfileRegistry>,
    _events: Arc<EventStoreService>,
    /// Live broadcast hub. Lifecycle writes (create / start / finalize /
    /// continuation) persist through `state_store` and THEN publish the
    /// resulting records here, so SSE subscribers see the same persisted
    /// events — including terminal ones — live, not only via replay. This
    /// is the "persist then publish" invariant in one place rather than
    /// re-derived per call site (see `publish_records`).
    event_hub: Arc<ThreadEventHub>,
    current_site_id: String,
    scheduler: std::sync::RwLock<SchedulerParticipantSlot>,
    /// Retention gate and sealed pin sources shared by every path that
    /// deletes or fences thread chain state.
    retention: crate::retention_exclusion::RetentionCoordinator,
    /// Keyset position of the fenced-kind retirement pass.
    fenced_retirement_after: std::sync::Mutex<Option<String>>,
    /// Operator live-input staging, shared with `AppState`. Wired once after
    /// construction (`set_live_input_queue`) so the existing constructor call
    /// sites stay unchanged. Finalization closes the per-thread entry after the
    /// terminal state write so no queued input survives a terminal status and
    /// late enqueues are refused (see `live_input_queue`). Absent in tests
    /// that don't wire it — the persist-path running-guard still prevents any
    /// `cognition_in` append after terminal regardless.
    live_input: std::sync::RwLock<Option<Arc<crate::live_input_queue::LiveInputQueue>>>,
}

enum SchedulerParticipantSlot {
    Available,
    Installed(Arc<dyn crate::scheduler_boundary::SchedulerParticipant>),
    Withdrawn,
}

impl std::fmt::Debug for ThreadLifecycleService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ThreadLifecycleService")
            .field("current_site_id", &self.current_site_id)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ExecuteResponseResult {
    pub outcome_code: Option<String>,
    pub result: Option<Value>,
    pub error: Option<Value>,
    pub artifacts: Vec<ThreadArtifactRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreadCreateParams {
    pub thread_id: String,
    pub chain_root_id: String,
    pub kind: String,
    pub item_ref: String,
    pub executor_ref: String,
    pub launch_mode: String,
    pub current_site_id: String,
    pub origin_site_id: String,
    #[serde(default)]
    pub upstream_thread_id: Option<String>,
    #[serde(default)]
    pub requested_by: Option<String>,
    #[serde(default)]
    pub project_root: Option<PathBuf>,
    pub project_authority: ryeos_state::objects::ExecutionProjectAuthority,
    #[serde(default)]
    pub base_project_snapshot_hash: Option<String>,
    #[serde(default)]
    pub usage_subject: Option<UsageSubject>,
    #[serde(default)]
    pub usage_subject_asserted_by: Option<String>,
    #[serde(default)]
    pub captured_history_policy: Option<ryeos_state::objects::CapturedThreadHistoryPolicy>,
    /// A root's owner named outright: a handler route's verified caller, or a
    /// fixture that has no succession graph to resolve `requested_by` through.
    /// Never read off the wire; otherwise `None`, and the owner is resolved
    /// from `requested_by`.
    #[serde(skip)]
    pub run_owner: Option<ryeos_state::principal_id::PrincipalId>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreadMarkRunningParams {
    pub thread_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreadAttachProcessParams {
    pub thread_id: String,
    pub pid: i64,
    /// Daemon-observed process-group id. UDS self-attachment accepts no numeric
    /// process claim: its authenticated peer supplies the target and group
    /// identity. Trusted spawn callers also set these host coordinates.
    #[serde(default)]
    pub pgid: i64,
    /// Daemon-captured, PID-reuse-safe identity. This is an internal contract,
    /// not the UDS request; attachment always requires a captured identity.
    #[serde(default)]
    pub process_identity: Option<crate::process::ExecutionProcessIdentity>,
    #[serde(default)]
    pub metadata: Option<Value>,
    /// Spawn-time metadata persisted alongside pid/pgid (cancellation
    /// policy, checkpoint dir, etc.). Every caller states it: an attach that
    /// has no launch facts of its own passes metadata naming only the
    /// generation.
    pub launch_metadata: crate::launch_metadata::RuntimeLaunchMetadata,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreadGetParams {
    pub thread_id: String,
}

#[derive(Debug, Serialize)]
pub struct ThreadChainResult {
    pub threads: Vec<ThreadView>,
    pub edges: Vec<ThreadEdgeRecord>,
}

/// A list row's execution facts from the read of its thread: the facts and
/// sealed acts, or, when the read failed, the kind's continuation, no follow-up,
/// and the failure as the row's error, so one unreadable thread never fails
/// the list.
/// The row's error when its sealed acts cannot be read. The cause goes to the
/// log, never into the row, where a path or an internal chain could be
/// disclosed.
const SEALED_ACTS_UNREADABLE: &str = "sealed_acts_unreadable";

/// A row's error from its terminal summary and its unreadable seal: both stay.
fn combine_row_errors(terminal: Option<String>, acts: Option<String>) -> Option<String> {
    match (terminal, acts) {
        (Some(terminal), Some(acts)) => Some(format!("{terminal}; {acts}")),
        (terminal, acts) => terminal.or(acts),
    }
}

fn list_row_facts(
    continues: bool,
    thread_id: &str,
    read: Result<(ExecutionFacts, Option<crate::thread_acts::SealedThreadActs>)>,
) -> (
    ExecutionFacts,
    Option<crate::thread_acts::SealedThreadActs>,
    Option<String>,
) {
    match read {
        Ok((facts, acts)) => (facts, acts, None),
        Err(error) => (
            ExecutionFacts {
                supports_continuation: continues,
                supports_operator_followup: false,
            },
            None,
            {
                tracing::warn!(thread_id, error = %format!("{error:#}"), "a thread's sealed acts could not be read");
                Some(SEALED_ACTS_UNREADABLE.to_string())
            },
        ),
    }
}

/// Whether a thread takes an operator follow-up: continuation, and then
/// either the kind's own fact or, for a kind that reads its acts from the item,
/// the follow-up mode its launch sealed (a thread that sealed none takes none).
fn followup_fact(
    continues: bool,
    profile: &crate::kind_profiles::ThreadKindProfile,
    sealed: Option<&crate::thread_acts::SealedThreadActs>,
) -> bool {
    if !continues {
        return false;
    }
    if profile.acts_from_item {
        return sealed.is_some_and(|acts| acts.takes_followup());
    }
    profile.supports_operator_followup
}

/// Daemon-authored execution facts decorated onto a client-facing thread
/// projection. These are kind-policy values (mirroring what lifecycle
/// enforcement already consults), composed here in the lifecycle layer — the
/// persistence module (`state_store`) stays free of kind-policy vocabulary. A
/// client gates machine-continuation affordances on `supports_continuation` and
/// operator-input affordances on `supports_operator_followup`, rather than on a
/// self-declared surface flag.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct ExecutionFacts {
    /// Whether this thread's kind can continue into a successor — chain-fold for
    /// conversation kinds, checkpoint resume (machine) for graph.
    pub supports_continuation: bool,
    /// Whether an OPERATOR follow-up (`threads.input`) can continue this kind.
    /// `false` for machine-only kinds (graph) even when `supports_continuation`
    /// is `true`, so a client gates the operator-input affordance on this rather
    /// than on `supports_continuation` alone.
    pub supports_operator_followup: bool,
}

/// Which side of a graph `follow:` relationship a thread sits on. Serialized as
/// the `follow.role` wire string a client branches on.
pub mod follow_role {
    /// This thread issued a follow and settled `continued`, suspended until its
    /// followed child chain reaches terminal.
    pub const SUSPENDED_PARENT: &str = "suspended_parent";
    /// This thread is the suspended parent's resume successor — created (and
    /// later launched) to consume the child's result and continue the parent.
    pub const RESUME_SUCCESSOR: &str = "resume_successor";
}

/// The computed, display-facing lineage state a view tones and labels off,
/// serialized as `follow.display_state`. Coarser than [`follow_role`]: it drops
/// the parent/successor mechanics into the operator-legible question "is this
/// thread WAITING on a child, or RESUMING from one" — so a suspended follow
/// parent reads distinctly from a stalled segment-cut `continued` thread (which
/// carries no follow fact at all).
pub mod follow_display_state {
    /// A suspended parent awaiting its followed child chain
    /// (`follow_role::SUSPENDED_PARENT`).
    pub const SUSPENDED: &str = "suspended";
    /// A resume successor has been created and is waiting for the followed
    /// child chain to finish before it can consume the result.
    pub const RESUME_QUEUED: &str = "resume_queued";
    /// A resume successor consuming (or having consumed) the child's result
    /// (`follow_role::RESUME_SUCCESSOR`).
    pub const RESUMED: &str = "resumed";
}

/// Instance-derived follow-lineage fact decorated onto a thread projection when
/// the thread participates in a graph `follow:` relationship. Distinct from
/// [`ExecutionFacts`] (which are KIND-derived policy): this is per-thread INSTANCE
/// state, sourced live from the follow waiter (`runtime_db`) and, for terminal
/// history that outlives the waiter, from the projected `graph_follow_resume`
/// continuation edge (CAS is truth). Absent — the whole `follow` field is omitted
/// — for non-follow threads, so they pay nothing.
#[derive(Debug, Clone, Serialize)]
pub struct FollowFact {
    /// `suspended_parent` | `resume_successor` (see [`follow_role`]).
    pub role: &'static str,
    /// Computed display state (`suspended` | `resumed`, see
    /// [`follow_display_state`]): the coarse, tone-friendly lineage state a view
    /// labels/tones off so a suspended parent reads distinctly from a stalled
    /// `continued` thread. Always present alongside `role`.
    pub display_state: &'static str,
    /// Live waiter phase (`waiting` | `ready` | `resuming`); present for
    /// `suspended_parent` only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub phase: Option<String>,
    /// The graph node id that issued the follow. Absent only on a waiter-cleared
    /// resume successor recognized from the projection edge alone.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub follow_node: Option<String>,
    /// The followed child chain's head thread.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub child_thread_id: Option<String>,
    /// The followed child chain's root id.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub child_chain_root_id: Option<String>,
    /// The child chain's terminal status once known; `null` while the child is
    /// still running. Always present (nullable) for a waiter-sourced fact.
    pub child_terminal_status: Option<String>,
    /// The parent's resume-successor thread id (the thread that consumes the
    /// child's result).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_successor_thread_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cohort: Option<FollowCohortProgress>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct FollowCohortProgress {
    pub done: u32,
    pub expected: u32,
}

impl FollowFact {
    /// A suspended parent (found by its own thread id in the live waiter).
    fn suspended_parent(w: &crate::runtime_db::FollowWaiter) -> Self {
        let child = w.children.first();
        Self {
            role: follow_role::SUSPENDED_PARENT,
            display_state: follow_display_state::SUSPENDED,
            phase: Some(w.phase.clone()),
            follow_node: Some(w.follow_node.clone()),
            child_thread_id: child.map(|c| c.child_thread_id.clone()),
            child_chain_root_id: child.map(|c| c.child_chain_root_id.clone()),
            child_terminal_status: child.and_then(|c| c.terminal_status.clone()),
            parent_successor_thread_id: w.parent_successor_thread_id.clone(),
            cohort: w.fanout.then(|| FollowCohortProgress {
                done: w
                    .children
                    .iter()
                    .filter(|c| c.terminal_status.is_some())
                    .count() as u32,
                expected: w.expected_children,
            }),
        }
    }

    /// A resume successor recognized from the still-live waiter.
    fn resume_successor_live(w: &crate::runtime_db::FollowWaiter) -> Self {
        let child = w.children.first();
        Self {
            role: follow_role::RESUME_SUCCESSOR,
            display_state: if w.children.iter().all(|c| c.terminal_status.is_some()) {
                follow_display_state::RESUMED
            } else {
                follow_display_state::RESUME_QUEUED
            },
            phase: None,
            follow_node: Some(w.follow_node.clone()),
            child_thread_id: child.map(|c| c.child_thread_id.clone()),
            child_chain_root_id: child.map(|c| c.child_chain_root_id.clone()),
            child_terminal_status: child.and_then(|c| c.terminal_status.clone()),
            parent_successor_thread_id: w.parent_successor_thread_id.clone(),
            cohort: w.fanout.then(|| FollowCohortProgress {
                done: w
                    .children
                    .iter()
                    .filter(|c| c.terminal_status.is_some())
                    .count() as u32,
                expected: w.expected_children,
            }),
        }
    }

    /// The list-path equivalent of [`Self::suspended_parent`], sourced from a
    /// bounded waiter summary that never loads child terminal envelopes.
    fn suspended_parent_summary(w: &crate::runtime_db::FollowWaiterSummary) -> Self {
        Self {
            role: follow_role::SUSPENDED_PARENT,
            display_state: follow_display_state::SUSPENDED,
            phase: Some(w.phase.clone()),
            follow_node: Some(w.follow_node.clone()),
            child_thread_id: w.first_child_thread_id.clone(),
            child_chain_root_id: w.first_child_chain_root_id.clone(),
            child_terminal_status: w.first_child_terminal_status.clone(),
            parent_successor_thread_id: w.parent_successor_thread_id.clone(),
            cohort: w.fanout.then_some(FollowCohortProgress {
                done: w.terminal_child_count,
                expected: w.expected_children,
            }),
        }
    }

    /// The list-path equivalent of [`Self::resume_successor_live`], sourced
    /// from the same envelope-free bounded waiter summary.
    fn resume_successor_live_summary(w: &crate::runtime_db::FollowWaiterSummary) -> Self {
        Self {
            role: follow_role::RESUME_SUCCESSOR,
            display_state: if w.all_children_terminal() {
                follow_display_state::RESUMED
            } else {
                follow_display_state::RESUME_QUEUED
            },
            phase: None,
            follow_node: Some(w.follow_node.clone()),
            child_thread_id: w.first_child_thread_id.clone(),
            child_chain_root_id: w.first_child_chain_root_id.clone(),
            child_terminal_status: w.first_child_terminal_status.clone(),
            parent_successor_thread_id: w.parent_successor_thread_id.clone(),
            cohort: w.fanout.then_some(FollowCohortProgress {
                done: w.terminal_child_count,
                expected: w.expected_children,
            }),
        }
    }

    /// A resume successor recognized after the waiter is cleared, from the
    /// predecessor's projected `graph_follow_resume` continuation edge. The child
    /// identities did not survive the waiter, so only the lineage role and this
    /// thread's own identity are known.
    fn resume_successor_durable(successor_thread_id: &str) -> Self {
        Self {
            role: follow_role::RESUME_SUCCESSOR,
            display_state: follow_display_state::RESUMED,
            phase: None,
            follow_node: None,
            child_thread_id: None,
            child_chain_root_id: None,
            child_terminal_status: None,
            parent_successor_thread_id: Some(successor_thread_id.to_string()),
            cohort: None,
        }
    }
}

/// A `ThreadDetail` projection decorated with daemon-authored [`ExecutionFacts`]
/// (kind-policy) plus per-instance follow lineage ([`FollowFact`]) and the live
/// operator-input staging depth. The detail's fields serialize flat alongside an
/// `execution` object, so a client gates affordances on
/// `execution.{supports_continuation, supports_operator_followup}` (substrate
/// authority for the actual target thread) rather than a self-declared surface
/// flag; `follow` names the graph follow lineage when present; `pending` is the
/// count of operator inputs staged for delivery (omitted when zero).
#[derive(Debug, Serialize)]
pub struct ThreadView {
    #[serde(flatten)]
    pub thread: ThreadDetail,
    pub execution: ExecutionFacts,
    /// The acts the thread's item signed and its launch sealed, for a kind
    /// that declares them per item. Left out when nothing is sealed, which is
    /// not the same as `none`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acts: Option<crate::thread_acts::SealedThreadActs>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub follow: Option<FollowFact>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project: Option<ProjectSummary>,
    #[serde(skip_serializing_if = "is_zero_usize")]
    pub pending: usize,
}

/// The facet key under which a thread's title is stored.
pub const TITLE_FACET_KEY: &str = "title";

/// Longest accepted stated title (and rename), in Unicode scalar values.
pub const TITLE_MAX_SCALARS: usize = 160;

/// Longest stretch of text a derived title keeps, in Unicode scalar values.
pub const DERIVED_TITLE_MAX_SCALARS: usize = 80;

/// A stated title or rename: trimmed, `1..=TITLE_MAX_SCALARS` Unicode scalars,
/// no control characters. The refusal is the sentence a caller reads. This is
/// the one check every path that stores a stated title runs.
pub fn validate_title(raw: &str) -> Result<String, String> {
    let title = raw.trim();
    let scalars = title.chars().count();
    if scalars == 0 || scalars > TITLE_MAX_SCALARS {
        return Err(format!(
            "title must be 1..={TITLE_MAX_SCALARS} characters after trimming; got {scalars}"
        ));
    }
    if title.chars().any(char::is_control) {
        return Err("title must not contain control characters".to_string());
    }
    Ok(title.to_string())
}

/// The default title for `text`: its first non-empty line with whitespace and
/// control characters collapsed to single spaces, cut to at most
/// `DERIVED_TITLE_MAX_SCALARS` Unicode scalar values on a scalar boundary, with
/// a single `…` appended only when something was cut. `None` when no line has
/// any text.
pub fn derive_title(text: &str) -> Option<String> {
    let line = text.split(['\n', '\r']).find_map(|line| {
        let collapsed = line
            .split(|c: char| c.is_whitespace() || c.is_control())
            .filter(|word| !word.is_empty())
            .collect::<Vec<_>>()
            .join(" ");
        (!collapsed.is_empty()).then_some(collapsed)
    })?;
    let mut scalars = line.chars();
    let kept: String = scalars.by_ref().take(DERIVED_TITLE_MAX_SCALARS).collect();
    if scalars.next().is_none() {
        return Some(kept);
    }
    Some(format!("{}…", kept.trim_end()))
}

/// The title a launch with no stated title and no input text gets: the last
/// segment of its item ref (`directive:a/b/plan` titles `plan`), cleaned as
/// [`derive_title`] cleans text. Reads the item ref and nothing else.
pub fn item_ref_title(item_ref: &str) -> Option<String> {
    let segment = item_ref
        .rsplit(['/', ':'])
        .find(|segment| !segment.trim().is_empty())?;
    derive_title(segment)
}

/// `facets` with a title added from `item_ref` when none is stated. A stated
/// title (a caller's, a schedule's, or one derived from input) always wins.
pub fn facets_with_default_title(
    facets: &BTreeMap<String, String>,
    item_ref: &str,
) -> BTreeMap<String, String> {
    let mut out = facets.clone();
    if !out.contains_key(TITLE_FACET_KEY)
        && let Some(title) = item_ref_title(item_ref)
    {
        out.insert(TITLE_FACET_KEY.to_string(), title);
    }
    out
}

/// A `ThreadListItem` projection decorated with daemon-authored
/// [`ExecutionFacts`], follow lineage, and staged-input depth — the list-row
/// analogue of [`ThreadView`].
#[derive(Debug, Clone, Serialize)]
pub struct ThreadListView {
    #[serde(flatten)]
    pub item: ThreadListItem,
    pub execution: ExecutionFacts,
    /// The acts the thread's item signed and its launch sealed, for a kind
    /// that declares them per item; left out when nothing is sealed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acts: Option<crate::thread_acts::SealedThreadActs>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub follow: Option<FollowFact>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub project: Option<ProjectSummary>,
    #[serde(skip_serializing_if = "is_zero_usize")]
    pub pending: usize,
    /// Operator-stamped `(key, value)` facets (cohort/fleet tags via
    /// `threads.set_facet`), so a client view can column on `facets.<key>`
    /// (e.g. `facets.game`, `facets.fleet`). Empty for untagged threads.
    #[serde(skip_serializing_if = "is_empty_str_map")]
    pub facets: std::collections::BTreeMap<String, String>,
    /// The thread's `title` facet, lifted out for list views; null until a
    /// title is set, and null when this view did not load facets. Never
    /// derived here: `threads.input` stamps it at launch and
    /// `threads.set_facet` edits it.
    pub title: Option<String>,
    /// Live execution head for a graph thread: `{node, step}` from its latest
    /// `graph_step_started`. `None` for a non-graph or not-yet-started thread.
    /// Lets a fleet overview show "where is each thread now" without a trace
    /// replay.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_node: Option<CurrentNode>,
    /// Compact terminal cause for table expansion. Full structured error data
    /// remains available from thread inspect.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// A dashboard-decorated thread row plus its structural position in one
/// execution closure. `tree` is deliberately separate from thread/follow data:
/// it describes durable ancestry, while `follow` describes live/resume state.
#[derive(Debug, Serialize)]
pub struct ExecutionTreeView {
    #[serde(flatten)]
    pub thread: ThreadListView,
    pub tree: ExecutionTreePosition,
}

#[derive(Debug, Serialize)]
pub struct ExecutionTreePosition {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_thread_id: Option<String>,
    pub relation: String,
    pub depth: usize,
    pub has_children: bool,
}

#[derive(Debug, Serialize)]
pub struct ExecutionTreeResult {
    pub root_thread_id: Option<String>,
    pub threads: Vec<ExecutionTreeView>,
    pub truncated: bool,
}

fn expand_execution_tree_paths(
    decorated: Vec<ThreadListView>,
    paths: Vec<(String, ExecutionTreePosition)>,
) -> Result<Vec<ExecutionTreeView>> {
    let snapshots = decorated
        .into_iter()
        .map(|thread| (thread.item.thread_id.clone(), thread))
        .collect::<BTreeMap<_, _>>();
    paths
        .into_iter()
        .map(|(thread_id, tree)| {
            let thread = snapshots
                .get(&thread_id)
                .with_context(|| {
                    format!("execution tree path references missing thread `{thread_id}`")
                })?
                .clone();
            Ok(ExecutionTreeView { thread, tree })
        })
        .collect()
}

/// A graph thread's current node/step (see [`ThreadListView::current_node`]).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CurrentNode {
    pub node: String,
    pub step: u32,
}

/// Project context attached to a thread from its launch metadata. This is
/// display/scoping metadata for the ryeos UI, not an authorization boundary.
#[derive(Debug, Clone, Serialize)]
pub struct ProjectSummary {
    pub path: String,
    pub name: String,
}

fn is_zero_usize(n: &usize) -> bool {
    *n == 0
}

fn is_empty_str_map(m: &std::collections::BTreeMap<String, String>) -> bool {
    m.is_empty()
}

fn project_summary(path: &Path) -> ProjectSummary {
    ProjectSummary {
        path: path.display().to_string(),
        name: path
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or_else(|| path.to_str().unwrap_or("project"))
            .to_string(),
    }
}

fn sort_thread_list_items(items: &mut [ThreadListItem], sort: ryeos_state::queries::ThreadSort) {
    match sort {
        ryeos_state::queries::ThreadSort::Default => {
            items.sort_by(|a, b| a.created_at.cmp(&b.created_at));
        }
        ryeos_state::queries::ThreadSort::Newest | ryeos_state::queries::ThreadSort::Watch => {
            items.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        }
    }
}

fn terminal_error_summary(raw: &str) -> Option<String> {
    fn candidate(value: &Value) -> Option<&str> {
        match value {
            Value::String(message) => Some(message),
            Value::Object(map) => ["result", "message", "error", "reason"]
                .into_iter()
                .find_map(|key| map.get(key).and_then(candidate)),
            _ => None,
        }
    }

    let parsed = serde_json::from_str::<Value>(raw).ok();
    let message = parsed
        .as_ref()
        .and_then(candidate)
        .unwrap_or(raw)
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if message.is_empty() {
        return None;
    }
    const MAX_SUMMARY_CHARS: usize = 512;
    let mut chars = message.chars();
    let summary = chars.by_ref().take(MAX_SUMMARY_CHARS).collect::<String>();
    Some(if chars.next().is_some() {
        format!("{summary}…")
    } else {
        summary
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactPublishParams {
    pub thread_id: String,
    pub artifact_type: String,
    pub uri: String,
    #[serde(default)]
    pub content_hash: Option<String>,
    #[serde(default)]
    pub metadata: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreadFinalizeParams {
    pub thread_id: String,
    pub status: String,
    #[serde(default)]
    pub outcome_code: Option<String>,
    #[serde(default)]
    pub result: Option<Value>,
    #[serde(default)]
    pub error: Option<Value>,
    #[serde(default)]
    pub metadata: Option<Value>,
    #[serde(default)]
    pub artifacts: Vec<ExecutionArtifact>,
    #[serde(default)]
    pub final_cost: Option<FinalCost>,
    #[serde(default)]
    pub summary_json: Option<Value>,
}

/// Compare a recorded-service terminal JSON field using the signed CAS wire
/// contract. `serde_json::Value` equality is too strong here: a typed float
/// can retain a different in-memory representation after canonical JSON is
/// decoded even though its durable bytes are identical.
pub fn recorded_service_terminal_json_equal(
    authoritative: Option<&Value>,
    requested: Option<&Value>,
) -> Result<bool> {
    match (authoritative, requested) {
        (None, None) => Ok(true),
        (Some(authoritative), Some(requested)) => {
            Ok(lillux::canonical_json(authoritative)? == lillux::canonical_json(requested)?)
        }
        (None, Some(_)) | (Some(_), None) => Ok(false),
    }
}

/// Project a live successful result into its signed, kind-declared durable
/// representation. This is deliberately generic: no kind, item, endpoint, or
/// payload field is interpreted here.
pub fn retained_thread_result(
    value: &Value,
    policy: &ryeos_engine::history_policy::ResolvedThreadResultPolicy,
) -> Result<Value> {
    use ryeos_engine::history_policy::ThreadResultRetention;

    let retained = match policy.retention {
        ThreadResultRetention::Full => value.clone(),
        ThreadResultRetention::DigestOnly => json!({
            "schema": 1,
            "kind": "ryeos.digest_only_result",
            "result_digest": ryeos_state::objects::canonical_value_digest(value)?,
            "policy": policy,
        }),
    };
    ryeos_state::objects::validate_thread_result_content(Some(&retained), None)
        .context("validate retained thread result")?;
    Ok(retained)
}

/// Apply the same frozen terminal-retention contract to an execution error.
/// The live caller still receives the original error; a digest-only terminal
/// retains no error text or structured handler body.
pub fn retained_thread_error(
    value: &Value,
    policy: &ryeos_engine::history_policy::ResolvedThreadResultPolicy,
) -> Result<Value> {
    use ryeos_engine::history_policy::ThreadResultRetention;

    let retained = match policy.retention {
        ThreadResultRetention::Full => value.clone(),
        ThreadResultRetention::DigestOnly => json!({
            "schema": 1,
            "kind": "ryeos.digest_only_error",
            "error_digest": ryeos_state::objects::canonical_value_digest(value)?,
            "policy": policy,
        }),
    };
    ryeos_state::objects::validate_thread_result_content(None, Some(&retained))
        .context("validate retained thread error")?;
    Ok(retained)
}

/// Lifecycle-layer result of a conditional pre-launch cleanup. `Finalized` and
/// `AlreadyTerminal` are settled outcomes; `NotCurrent` means another owner
/// advanced or claimed the child, so the caller must not overwrite it.
#[derive(Debug)]
pub enum FinalizeCreatedUnattachedOutcome {
    Finalized(ThreadDetail),
    AlreadyTerminal(ThreadDetail),
    NotCurrent {
        thread: ThreadDetail,
        process_attached: bool,
        launch_claimed: bool,
    },
}

impl FinalizeCreatedUnattachedOutcome {
    pub fn is_settled(&self) -> bool {
        matches!(self, Self::Finalized(_) | Self::AlreadyTerminal(_))
    }
}

/// Lifecycle-layer result of an atomic finalize-if-live transition.
#[derive(Debug)]
pub enum FinalizeIfNonterminalOutcome {
    Finalized(Box<ThreadDetail>),
    AlreadyTerminal { status: String },
    PreservedForShutdown,
}

/// Default auto-launch attempt budget for a machine continuation successor. The
/// reconciler/launcher reuses the runtime-db resume-attempts counter against
/// this ceiling so a poisoned successor can't relaunch forever.
pub const MAX_CONTINUATION_AUTO_ATTEMPTS: u32 = 3;

/// The chain-level ceiling: the maximum length of an AUTONOMOUS (machine)
/// continuation run. A directive cut off by its turn limit hands off to a
/// successor that folds and continues; without a bound, a task that never
/// completes would spawn an unbounded chain. At this many CONSECUTIVE machine
/// continuations the cut-off thread does not continue — the chain terminates.
/// An operator follow-up resets the count, so this never caps an operator
/// conversation, only a runaway autonomous one. This bound is what makes
/// autonomous machine continuation safe to be always-on (no env gate).
///
/// This is the daemon's backstop. The working limit is the directive runtime's
/// signed continuation config (`chain_depth_limit`, default 12), which fails a
/// chain with `continuation_chain_limit` before it reaches this.
pub const MAX_CONTINUATION_CHAIN_DEPTH: u32 = 64;

/// Stable fingerprint of an OPERATOR follow-up request over its launch-significant
/// boundary inputs. Two `threads/input` calls with the same fingerprint are the
/// SAME logical request (a double-submit) and resolve to the same successor; a
/// different fingerprint onto an already-continued source is a conflict.
///
/// Covers the item ref, project, principal + scopes, launch mode, the predecessor
/// thread id, and the raw parameters — everything that distinguishes one launch
/// from another. The dedup must work BEFORE the runtime launches (a crash between
/// create and launch must still dedup), so this is persisted on the successor's
/// `thread_continued` edge, not re-derived from runtime-emitted input. Not
/// canonical JSON: identical requests serialize identically, which is all dedup
/// needs; scopes are sorted so ordering is not significant.
// Every launch-significant input is deliberately explicit so callers cannot
// accidentally omit a field from the persisted idempotency identity.
pub fn continuation_request_fingerprint(
    item_ref: &str,
    ref_bindings: &BTreeMap<String, String>,
    project_path: &str,
    principal_fingerprint: &str,
    scopes: &[String],
    launch_mode: &str,
    previous_thread_id: &str,
    parameters: &Value,
    project_authority: &ryeos_state::objects::ExecutionProjectAuthority,
    lifecycle_authority: ryeos_state::objects::ExecutionLifecycleAuthority,
    sealed_root_request: Option<&SealedRootExecutionRequest>,
) -> String {
    use sha2::{Digest, Sha256};
    let mut scopes_sorted: Vec<&str> = scopes.iter().map(String::as_str).collect();
    scopes_sorted.sort_unstable();
    let canonical = json!({
        "item_ref": item_ref,
        "ref_bindings": ref_bindings,
        "project_path": project_path,
        "principal": principal_fingerprint,
        "scopes": scopes_sorted,
        "launch_mode": launch_mode,
        "previous_thread_id": previous_thread_id,
        "parameters": parameters,
        "project_authority": project_authority,
        "lifecycle_authority": lifecycle_authority,
        "sealed_root_request": sealed_root_request,
    });
    let bytes = lillux::canonical_json(&canonical).expect("fingerprint input is canonical JSON");
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    format!("sha256:{:x}", hasher.finalize())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreadContinuationParams {
    pub thread_id: String,
    /// Optional free-form string from the runtime for logs only. Continuation is
    /// autonomous by construction — it carries no reason/gate/mode.
    #[serde(default)]
    pub reason: Option<String>,
    /// Exact terminal payload the runtime will emit after this atomic handoff.
    pub completion: ryeos_runtime::TerminalCompletion,
}

fn validate_continued_completion(completion: &ryeos_runtime::TerminalCompletion) -> Result<()> {
    if completion.status != ThreadTerminalStatus::Continued {
        bail!(
            "continuation completion status must be `{}`, received `{}`",
            ThreadTerminalStatus::Continued.as_str(),
            completion.status.as_str()
        );
    }
    if completion.error.is_some() {
        bail!("continued completion must not carry a terminal error");
    }
    if let Some(outcome_code) = completion.outcome_code.as_deref()
        && outcome_code != ThreadTerminalStatus::Continued.as_str()
    {
        bail!(
            "continued completion outcome_code must be `{}`, received `{outcome_code}`",
            ThreadTerminalStatus::Continued.as_str()
        );
    }

    let runtime_cost = completion
        .cost
        .as_ref()
        .map(|raw| serde_json::from_value::<ryeos_runtime::envelope::RuntimeCost>(raw.clone()))
        .transpose()
        .context("decode continued runtime cost")?;
    if let Some(cost) = runtime_cost.as_ref() {
        cost.validate().context("validate continued runtime cost")?;
    }
    Ok(())
}

#[derive(Debug, Serialize)]
pub struct ThreadContinuationResult {
    pub source_thread_id: String,
    pub successor_thread_id: String,
    pub chain_root_id: String,
    pub successor: ThreadDetail,
}

/// Outcome of an idempotent operator follow-up (see
/// [`ThreadLifecycleService::create_or_get_operator_continuation`]). The handler
/// returns the successor's real id in every non-conflict case, so a double-submit
/// never acknowledges a phantom id.
#[derive(Debug)]
pub enum OperatorContinuation {
    /// A new successor was created — the caller should launch it.
    Created(ThreadDetail),
    /// A same-fingerprint successor already exists (a duplicate submit) — return
    /// it; do not mint or launch a second.
    Existing(ThreadDetail),
    /// The source is already continued by a DIFFERENT request — refuse, pointing
    /// at the existing successor. Carries the successor's detail (not just its
    /// id) so the API decorates execution facts for the ACTUAL target object and
    /// fails loud if that row is missing/corrupt.
    Conflict(ThreadDetail),
}

#[derive(Debug, Clone)]
pub struct ResolvedExecutionRequest {
    pub kind: String,
    pub item_ref: String,
    pub executor_ref: String,
    pub launch_mode: String,
    pub current_site_id: String,
    pub origin_site_id: String,
    pub target_site_id: Option<String>,
    pub requested_by: Option<String>,
    pub usage_subject: Option<UsageSubject>,
    pub usage_subject_asserted_by: Option<String>,
    /// The identity that owns the root this request starts, when the route's
    /// own principal is not a key: a handler route's verified caller. Set only
    /// by the route invoker from the verified caller, never read from a
    /// request; the root's owner stamp is the sealed record of it.
    pub run_owner: Option<ryeos_state::principal_id::PrincipalId>,
    pub parameters: Value,
    pub ref_bindings: BTreeMap<String, String>,
    /// Invocation-time product selectors, keyed by the exact environment
    /// dependency binding. This control input is distinct from workload
    /// parameters and canonical item ref bindings.
    pub product_selections:
        ryeos_state::external_content::products::composition::ProductSelectionInputs,
    /// The engine's resolved item — carried through for verify/build_plan/execute.
    pub resolved_item: ResolvedItem,
    /// Digest of the verified signature-stripped root bytes supplied to the
    /// runtime. Callback capabilities bind hook identities to this exact value.
    pub root_raw_content_digest: String,
    /// The PlanContext used during resolution — reused for verify/build_plan.
    pub plan_context: PlanContext,
    /// Immutable admission contract for a new chain root. It binds the exact
    /// verified subject bytes and provenance to the exact captured history
    /// policy persisted by root creation. `None` is valid only for an existing
    /// row or continuation, which inherits its authoritative root contract.
    pub root_admission: Option<RootExecutionAdmission>,
}

#[derive(Clone)]
enum AdmittedProjectMaterialization {
    Projectless {
        effective_path: Option<PathBuf>,
        workspace_lifeline: Option<Arc<crate::temp_dir_guard::TempDirGuard>>,
    },
    Live {
        canonical_root: PathBuf,
        workspace_lifeline: Option<Arc<crate::temp_dir_guard::TempDirGuard>>,
    },
    Pinned {
        original_project_path: Option<PathBuf>,
        effective_path: Option<PathBuf>,
        snapshot_hash: String,
        workspace_lifeline: Option<Arc<crate::temp_dir_guard::TempDirGuard>>,
        verified_materialization: Option<ryeos_state::PinnedProjectMaterialization>,
    },
}

impl std::fmt::Debug for AdmittedProjectMaterialization {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Projectless { effective_path, .. } => f
                .debug_struct("Projectless")
                .field("effective_path", effective_path)
                .finish(),
            Self::Live { canonical_root, .. } => f
                .debug_struct("Live")
                .field("canonical_root", canonical_root)
                .finish(),
            Self::Pinned {
                original_project_path,
                effective_path,
                snapshot_hash,
                ..
            } => f
                .debug_struct("Pinned")
                .field("original_project_path", original_project_path)
                .field("effective_path", effective_path)
                .field("snapshot_hash", snapshot_hash)
                .finish(),
        }
    }
}

/// Exact project authority, engine identity, and planning materialization
/// admitted for one new execution root. Its fields are private so callers
/// cannot pair an authority from one provenance with another engine or
/// planning context.
#[derive(Clone)]
pub struct AdmittedProjectBinding {
    request_engine: Arc<Engine>,
    exact_authority: ryeos_state::objects::ExecutionProjectAuthority,
    subject_resolution_authority: ryeos_engine::contracts::SubjectResolutionAuthority,
    project_context: ProjectContext,
    materialization: AdmittedProjectMaterialization,
}

/// Exact purpose admitted for one two-generation candidate operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum CandidateOperationPurpose {
    /// Resolve a trusted evaluator from the base and execute it against the
    /// candidate without retaining evaluator writes.
    Evaluate,
    /// Resolve a narrowly-authorized item-authoring wrapper from the base and
    /// execute it in a retained private integration workspace. The candidate
    /// must already have independent accepted evaluator testimony.
    Integrate { accepted_evaluation_hash: String },
}

/// Exact two-generation authority for one independently authorized frozen
/// candidate operation. This is deliberately narrower than a general
/// dual-project execution mode: only the owner-authorized candidate services
/// may construct the runtime scope that pairs this durable coordinate with two
/// independently verified project bindings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CandidateEvaluationAuthority {
    pub schema_version: u32,
    pub source_chain_root_id: String,
    pub source_placement_thread_id: String,
    pub owner_principal: String,
    pub base_snapshot_hash: String,
    pub candidate_snapshot_hash: String,
    pub candidate_validation_hash: String,
    /// Canonical testimony hash for the isolated integration operation that
    /// produced `candidate_snapshot_hash`. It is absent when evaluating the
    /// worker's directly retained candidate and present when independently
    /// evaluating an integrated descendant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub integration_operation_hash: Option<String>,
    /// Caller-retained launch coordinate reserved by the accepted source
    /// evaluation. Present only for the one integration operation it admits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub integration_launch_id: Option<String>,
    pub purpose: CandidateOperationPurpose,
}

impl CandidateEvaluationAuthority {
    pub const SCHEMA_VERSION: u32 = 3;

    pub fn validate(&self) -> Result<()> {
        if self.schema_version != Self::SCHEMA_VERSION {
            bail!("unsupported candidate-evaluation authority schema");
        }
        validate_thread_id_format(&self.source_chain_root_id)?;
        validate_thread_id_format(&self.source_placement_thread_id)?;
        validate_principal_identifier("candidate evaluator owner", &self.owner_principal)?;
        for (label, hash) in [
            ("base snapshot", &self.base_snapshot_hash),
            ("candidate snapshot", &self.candidate_snapshot_hash),
            ("candidate validation", &self.candidate_validation_hash),
        ] {
            if !lillux::valid_hash(hash) || hash.bytes().any(|byte| byte.is_ascii_uppercase()) {
                bail!("candidate-evaluation {label} hash is not canonical");
            }
        }
        if let Some(integration_operation_hash) = &self.integration_operation_hash
            && (!lillux::valid_hash(integration_operation_hash)
                || integration_operation_hash
                    .bytes()
                    .any(|byte| byte.is_ascii_uppercase()))
        {
            bail!("candidate integration operation hash is not canonical");
        }
        if self
            .integration_launch_id
            .as_deref()
            .is_some_and(|launch_id| !crate::state_store::is_canonical_launch_id(launch_id))
        {
            bail!("candidate integration launch id is not canonical");
        }
        if let CandidateOperationPurpose::Integrate {
            accepted_evaluation_hash,
        } = &self.purpose
            && (!lillux::valid_hash(accepted_evaluation_hash)
                || accepted_evaluation_hash
                    .bytes()
                    .any(|byte| byte.is_ascii_uppercase()))
        {
            bail!("candidate-integration evaluation hash is not canonical");
        }
        match (
            &self.purpose,
            &self.integration_operation_hash,
            &self.integration_launch_id,
        ) {
            (CandidateOperationPurpose::Integrate { .. }, Some(_), _) => {
                bail!("candidate integration may not claim a predecessor integration operation")
            }
            (CandidateOperationPurpose::Integrate { .. }, None, None) => {
                bail!("candidate integration has no reserved launch identity")
            }
            (CandidateOperationPurpose::Evaluate, _, Some(_)) => {
                bail!("candidate evaluator may not claim an integration launch identity")
            }
            (CandidateOperationPurpose::Evaluate, _, None)
            | (CandidateOperationPurpose::Integrate { .. }, None, Some(_)) => {}
        }
        Ok(())
    }
}

pub const CANDIDATE_INTEGRATION_PROCESS_COMPLETED_EVENT: &str =
    "hosted_candidate.integration_process_completed";

/// Durable proof that the one capsule-sealed integration process exited
/// successfully before its retained COW workspace entered the freeze journal.
/// The process result itself is diagnostic; the daemon later derives the
/// public terminal result from this fact plus the journaled frozen generation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CandidateIntegrationProcessCompletionFact {
    pub schema_version: u32,
    pub operation_id: String,
    pub root_thread_id: String,
    pub admitted_capsule_hash: String,
    pub integration_launch_id: String,
    pub accepted_evaluation_hash: String,
    pub base_snapshot_hash: String,
    pub source_candidate_snapshot_hash: String,
    pub source_candidate_validation_hash: String,
    pub process_completion_digest: String,
    pub terminal_status: String,
    pub terminal_outcome_code: String,
}

impl CandidateIntegrationProcessCompletionFact {
    pub const SCHEMA_VERSION: u32 = 1;

    pub fn operation_id(
        authority: &CandidateEvaluationAuthority,
        root_thread_id: &str,
        admitted_capsule_hash: &str,
    ) -> Result<String> {
        authority.validate()?;
        validate_thread_id_format(root_thread_id)?;
        if !lillux::valid_hash(admitted_capsule_hash) {
            bail!("candidate integration admitted capsule hash is not canonical");
        }
        let CandidateOperationPurpose::Integrate {
            accepted_evaluation_hash,
        } = &authority.purpose
        else {
            bail!("candidate evaluator has no integration completion operation");
        };
        let integration_launch_id = authority
            .integration_launch_id
            .as_deref()
            .ok_or_else(|| anyhow!("candidate integration has no sealed launch identity"))?;
        ryeos_state::objects::canonical_value_digest(&json!({
            "schema":"ryeos.hosted_candidate_integration_process_operation.v1",
            "root_thread_id":root_thread_id,
            "admitted_capsule_hash":admitted_capsule_hash,
            "integration_launch_id":integration_launch_id,
            "accepted_evaluation_hash":accepted_evaluation_hash,
            "base_snapshot_hash":authority.base_snapshot_hash,
            "source_candidate_snapshot_hash":authority.candidate_snapshot_hash,
            "source_candidate_validation_hash":authority.candidate_validation_hash,
        }))
    }

    pub fn new(
        authority: &CandidateEvaluationAuthority,
        root_thread_id: &str,
        admitted_capsule_hash: &str,
        process_completion_digest: String,
    ) -> Result<Self> {
        let CandidateOperationPurpose::Integrate {
            accepted_evaluation_hash,
        } = &authority.purpose
        else {
            bail!("candidate evaluator cannot author an integration completion fact");
        };
        let fact = Self {
            schema_version: Self::SCHEMA_VERSION,
            operation_id: Self::operation_id(authority, root_thread_id, admitted_capsule_hash)?,
            root_thread_id: root_thread_id.to_owned(),
            admitted_capsule_hash: admitted_capsule_hash.to_owned(),
            integration_launch_id: authority
                .integration_launch_id
                .clone()
                .ok_or_else(|| anyhow!("candidate integration has no sealed launch identity"))?,
            accepted_evaluation_hash: accepted_evaluation_hash.clone(),
            base_snapshot_hash: authority.base_snapshot_hash.clone(),
            source_candidate_snapshot_hash: authority.candidate_snapshot_hash.clone(),
            source_candidate_validation_hash: authority.candidate_validation_hash.clone(),
            process_completion_digest,
            terminal_status: ThreadTerminalStatus::Completed.as_str().to_owned(),
            terminal_outcome_code: "success".to_owned(),
        };
        fact.validate_for(authority, root_thread_id, admitted_capsule_hash)?;
        Ok(fact)
    }

    pub fn validate_for(
        &self,
        authority: &CandidateEvaluationAuthority,
        root_thread_id: &str,
        admitted_capsule_hash: &str,
    ) -> Result<()> {
        let CandidateOperationPurpose::Integrate {
            accepted_evaluation_hash,
        } = &authority.purpose
        else {
            bail!("candidate evaluator cannot carry integration completion testimony");
        };
        if self.schema_version != Self::SCHEMA_VERSION
            || self.operation_id
                != Self::operation_id(authority, root_thread_id, admitted_capsule_hash)?
            || self.root_thread_id != root_thread_id
            || self.admitted_capsule_hash != admitted_capsule_hash
            || self.integration_launch_id
                != authority
                    .integration_launch_id
                    .as_deref()
                    .ok_or_else(|| anyhow!("candidate integration has no sealed launch identity"))?
            || self.accepted_evaluation_hash != *accepted_evaluation_hash
            || self.base_snapshot_hash != authority.base_snapshot_hash
            || self.source_candidate_snapshot_hash != authority.candidate_snapshot_hash
            || self.source_candidate_validation_hash != authority.candidate_validation_hash
            || !lillux::valid_hash(&self.process_completion_digest)
            || self.terminal_status != ThreadTerminalStatus::Completed.as_str()
            || self.terminal_outcome_code != "success"
        {
            bail!("candidate integration completion fact contradicts its sealed authority");
        }
        Ok(())
    }

    pub fn canonical_completion(&self, result_snapshot_hash: &str) -> Result<ExecutionCompletion> {
        if !lillux::valid_hash(result_snapshot_hash) {
            bail!("candidate integration result snapshot hash is not canonical");
        }
        Ok(ExecutionCompletion {
            launch_failure_diagnostic: None,
            status: ThreadTerminalStatus::Completed,
            outcome_code: Some("success".to_owned()),
            result: Some(json!({
                "schema_version":1,
                "operation":"candidate_integration",
                "integration_launch_id":self.integration_launch_id,
                "accepted_evaluation_hash":self.accepted_evaluation_hash,
                "base_snapshot_hash":self.base_snapshot_hash,
                "source_candidate_snapshot_hash":self.source_candidate_snapshot_hash,
                "source_candidate_validation_hash":self.source_candidate_validation_hash,
                "result_candidate_snapshot_hash":result_snapshot_hash,
                "result_candidate_validation_hash":candidate_validation_identity(result_snapshot_hash)?,
                "process_completion_digest":self.process_completion_digest,
            })),
            error: None,
            artifacts: Vec::new(),
            final_cost: None,
            continuation_request: None,
            metadata: None,
        })
    }
}

pub fn candidate_validation_identity(candidate_snapshot_hash: &str) -> Result<String> {
    if !lillux::valid_hash(candidate_snapshot_hash) {
        bail!("candidate snapshot hash is not canonical");
    }
    ryeos_state::objects::canonical_value_digest(&json!({
        "schema":"ryeos.dedicated_candidate_verification.v1",
        "candidate_snapshot_hash":candidate_snapshot_hash,
        "checks":["canonical_snapshot_manifest","base_ancestry_at_publication"]
    }))
}

impl std::fmt::Debug for AdmittedProjectBinding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdmittedProjectBinding")
            .field("exact_authority", &self.exact_authority)
            .field(
                "subject_resolution_authority",
                &self.subject_resolution_authority,
            )
            .field("project_context", &self.project_context)
            .field("materialization", &self.materialization)
            .finish_non_exhaustive()
    }
}

impl AdmittedProjectBinding {
    pub fn from_provenance(
        engine: &Arc<Engine>,
        plan_context: &PlanContext,
        provenance: &crate::execution_provenance::ExecutionProvenance,
    ) -> Result<Self> {
        if !Arc::ptr_eq(engine, provenance.request_engine()) {
            bail!("admitted planning engine does not match execution provenance engine");
        }
        let exact_authority = provenance.project_authority().clone();
        let subject_resolution_authority = provenance.subject_resolution_authority();
        let project_context = plan_context.project_context.clone();
        let materialization = match provenance {
            crate::execution_provenance::ExecutionProvenance::Projectless { .. } => {
                AdmittedProjectMaterialization::Projectless {
                    effective_path: Some(provenance.effective_path().to_path_buf()),
                    workspace_lifeline: provenance.workspace_lifeline(),
                }
            }
            crate::execution_provenance::ExecutionProvenance::RootLiveProject { .. }
            | crate::execution_provenance::ExecutionProvenance::ChildLiveProject { .. } => {
                AdmittedProjectMaterialization::Live {
                    canonical_root: provenance.original_project_path().to_path_buf(),
                    workspace_lifeline: provenance.workspace_lifeline(),
                }
            }
            crate::execution_provenance::ExecutionProvenance::RootPinnedGeneration { .. }
            | crate::execution_provenance::ExecutionProvenance::ChildPinnedGeneration { .. }
            | crate::execution_provenance::ExecutionProvenance::ChildImmutableWorkspaceInput {
                ..
            } => {
                let snapshot_hash = match &exact_authority {
                    ryeos_state::objects::ExecutionProjectAuthority::PinnedGeneration {
                        snapshot_hash,
                        ..
                    } => snapshot_hash,
                    _ => unreachable!("pinned provenance already validated pinned authority"),
                };
                let workspace_lifeline =
                    provenance.subject_workspace_lifeline().ok_or_else(|| {
                        anyhow!("pinned execution provenance has no workspace lifeline")
                    })?;
                AdmittedProjectMaterialization::Pinned {
                    original_project_path: Some(provenance.original_project_path().to_path_buf()),
                    effective_path: Some(provenance.subject_effective_path().to_path_buf()),
                    snapshot_hash: snapshot_hash.to_string(),
                    workspace_lifeline: Some(workspace_lifeline),
                    verified_materialization: Some(
                        provenance
                            .pinned_materialization()
                            .ok_or_else(|| {
                                anyhow!(
                                    "pinned execution provenance has no verified materialization"
                                )
                            })?
                            .clone(),
                    ),
                }
            }
        };
        let binding = Self {
            request_engine: Arc::clone(engine),
            exact_authority,
            subject_resolution_authority,
            project_context,
            materialization,
        };
        binding.validate_for(engine, plan_context)?;
        Ok(binding)
    }

    pub fn explicit_projectless(engine: &Arc<Engine>, plan_context: &PlanContext) -> Result<Self> {
        let binding = Self {
            request_engine: Arc::clone(engine),
            exact_authority: ryeos_state::objects::ExecutionProjectAuthority::PROJECTLESS,
            subject_resolution_authority:
                ryeos_engine::contracts::SubjectResolutionAuthority::Projectless,
            project_context: plan_context.project_context.clone(),
            materialization: AdmittedProjectMaterialization::Projectless {
                effective_path: None,
                workspace_lifeline: None,
            },
        };
        binding.validate_for(engine, plan_context)?;
        Ok(binding)
    }

    /// Rebuild a pinned verifier binding from the snapshot resolver's live
    /// content proof and lifetime guard. Unlike capsule restoration, this is
    /// for fresh current-identity checks and refuses a hash/path without the
    /// descriptor-rooted materialization that proves its bytes.
    pub(crate) fn from_qualification_snapshot(
        engine: &Arc<Engine>,
        plan_context: &PlanContext,
        exact_authority: ryeos_state::objects::ExecutionProjectAuthority,
        original_project_path: &Path,
        effective_path: &Path,
        verified_materialization: &ryeos_state::PinnedProjectMaterialization,
        workspace_lifeline: Arc<crate::temp_dir_guard::TempDirGuard>,
    ) -> Result<Self> {
        let (display_path, snapshot_hash) = match &exact_authority {
            ryeos_state::objects::ExecutionProjectAuthority::PinnedGeneration {
                display_path: Some(display_path),
                snapshot_hash,
                realization: ryeos_state::objects::PinnedProjectRealization::ReadOnly,
                ..
            } => (display_path, snapshot_hash),
            _ => bail!("qualification snapshot binding requires exact read-only pinned authority"),
        };
        if display_path != original_project_path
            || verified_materialization.snapshot_hash() != snapshot_hash
            || verified_materialization.path() != effective_path
        {
            bail!("qualification snapshot lease contradicts its sealed project authority");
        }
        verified_materialization.ensure_path_binding()?;
        if !verified_materialization.owns_path(effective_path)?
            || workspace_lifeline.path().is_none()
            || !workspace_lifeline.owns_effective_path(effective_path)
        {
            bail!("qualification snapshot lease lacks its exact materialization lifetime proof");
        }
        let materialization = AdmittedProjectMaterialization::Pinned {
            original_project_path: Some(original_project_path.to_path_buf()),
            effective_path: Some(effective_path.to_path_buf()),
            snapshot_hash: snapshot_hash.clone(),
            workspace_lifeline: Some(workspace_lifeline),
            verified_materialization: Some(verified_materialization.clone()),
        };
        let binding = Self {
            request_engine: Arc::clone(engine),
            exact_authority,
            subject_resolution_authority: plan_context.subject_resolution_authority.clone(),
            project_context: plan_context.project_context.clone(),
            materialization,
        };
        binding.validate_for(engine, plan_context)?;
        Ok(binding)
    }

    fn restore(
        engine: &Arc<Engine>,
        plan_context: &PlanContext,
        exact_authority: ryeos_state::objects::ExecutionProjectAuthority,
        subject_resolution_authority: ryeos_engine::contracts::SubjectResolutionAuthority,
    ) -> Result<Self> {
        let materialization = match (&exact_authority, &plan_context.project_context) {
            (
                ryeos_state::objects::ExecutionProjectAuthority::Projectless { .. },
                ProjectContext::None,
            ) => AdmittedProjectMaterialization::Projectless {
                effective_path: None,
                workspace_lifeline: None,
            },
            (
                ryeos_state::objects::ExecutionProjectAuthority::LiveProject {
                    canonical_root, ..
                },
                ProjectContext::LocalPath { .. },
            ) => AdmittedProjectMaterialization::Live {
                canonical_root: canonical_root.clone(),
                workspace_lifeline: None,
            },
            (
                ryeos_state::objects::ExecutionProjectAuthority::PinnedGeneration {
                    display_path,
                    snapshot_hash,
                    ..
                },
                ProjectContext::LocalPath { path },
            ) => AdmittedProjectMaterialization::Pinned {
                original_project_path: Some(display_path.clone().ok_or_else(|| {
                    anyhow!("restored pinned local authority has no durable display path")
                })?),
                effective_path: Some(path.clone()),
                snapshot_hash: snapshot_hash.clone(),
                workspace_lifeline: None,
                verified_materialization: None,
            },
            (
                ryeos_state::objects::ExecutionProjectAuthority::PinnedGeneration {
                    display_path,
                    snapshot_hash,
                    ..
                },
                ProjectContext::SnapshotHash { .. },
            ) => AdmittedProjectMaterialization::Pinned {
                effective_path: None,
                original_project_path: display_path.clone(),
                snapshot_hash: snapshot_hash.clone(),
                workspace_lifeline: None,
                verified_materialization: None,
            },
            _ => bail!("restored project context contradicts exact project authority"),
        };
        let binding = Self {
            request_engine: Arc::clone(engine),
            exact_authority,
            subject_resolution_authority,
            project_context: plan_context.project_context.clone(),
            materialization,
        };
        binding.validate_for(engine, plan_context)?;
        Ok(binding)
    }

    fn validate_for(&self, engine: &Arc<Engine>, plan_context: &PlanContext) -> Result<()> {
        if !Arc::ptr_eq(&self.request_engine, engine) {
            bail!("admitted project binding engine is not the supplied planning engine");
        }
        self.validate_sealed(plan_context)
    }

    fn validate_sealed(&self, plan_context: &PlanContext) -> Result<()> {
        self.exact_authority.validate()?;
        self.subject_resolution_authority
            .validate_for_project_context(&plan_context.project_context)?;
        if self.subject_resolution_authority != plan_context.subject_resolution_authority {
            bail!("admitted project binding subject authority does not match the planning context");
        }
        if self.project_context != plan_context.project_context {
            bail!("admitted project binding does not match the sealed planning context");
        }
        match (&self.exact_authority, &self.subject_resolution_authority) {
            (
                ryeos_state::objects::ExecutionProjectAuthority::Projectless { .. },
                ryeos_engine::contracts::SubjectResolutionAuthority::Projectless,
            )
            | (
                ryeos_state::objects::ExecutionProjectAuthority::LiveProject { .. },
                ryeos_engine::contracts::SubjectResolutionAuthority::LiveFs,
            ) => {}
            (
                ryeos_state::objects::ExecutionProjectAuthority::PinnedGeneration {
                    snapshot_hash,
                    realization: ryeos_state::objects::PinnedProjectRealization::ReadOnly,
                    ..
                },
                ryeos_engine::contracts::SubjectResolutionAuthority::PinnedGeneration {
                    snapshot_hash: subject_snapshot,
                },
            ) if snapshot_hash == subject_snapshot => {}
            (
                ryeos_state::objects::ExecutionProjectAuthority::PinnedGeneration {
                    base_snapshot_hash,
                    snapshot_hash,
                    realization: ryeos_state::objects::PinnedProjectRealization::Cow { .. },
                    ..
                },
                ryeos_engine::contracts::SubjectResolutionAuthority::CowWorkspace {
                    base_snapshot_hash: subject_base,
                    current_operational_generation,
                },
            ) if base_snapshot_hash == subject_base
                && snapshot_hash == current_operational_generation => {}
            _ => {
                bail!(
                    "subject resolution authority contradicts the exact execution project authority"
                )
            }
        }
        match (
            &self.exact_authority,
            &self.project_context,
            &self.materialization,
        ) {
            (
                ryeos_state::objects::ExecutionProjectAuthority::Projectless { .. },
                ProjectContext::None,
                AdmittedProjectMaterialization::Projectless {
                    effective_path,
                    workspace_lifeline,
                },
            ) => {
                if let (Some(path), Some(lifeline)) = (effective_path, workspace_lifeline)
                    && !lifeline.owns_effective_path(path)
                {
                    bail!("projectless materialization lifeline does not own its effective path");
                }
            }
            (
                ryeos_state::objects::ExecutionProjectAuthority::LiveProject {
                    canonical_root, ..
                },
                ProjectContext::LocalPath { path },
                AdmittedProjectMaterialization::Live {
                    canonical_root: materialized_root,
                    workspace_lifeline,
                },
            ) => {
                if canonical_root != path || canonical_root != materialized_root {
                    bail!("live project authority contradicts its planning materialization");
                }
                if let Some(lifeline) = workspace_lifeline
                    && !lifeline.owns_effective_path(canonical_root)
                {
                    bail!("live project materialization lifeline does not own its canonical root");
                }
            }
            (
                ryeos_state::objects::ExecutionProjectAuthority::PinnedGeneration {
                    display_path,
                    snapshot_hash,
                    ..
                },
                project_context @ (ProjectContext::LocalPath { .. }
                | ProjectContext::SnapshotHash { .. }),
                AdmittedProjectMaterialization::Pinned {
                    original_project_path,
                    effective_path,
                    snapshot_hash: materialized_snapshot,
                    workspace_lifeline,
                    verified_materialization,
                },
            ) => {
                if display_path.as_ref() != original_project_path.as_ref()
                    || snapshot_hash != materialized_snapshot
                {
                    bail!("pinned project authority contradicts its admitted materialization");
                }
                match project_context {
                    ProjectContext::LocalPath { path }
                        if effective_path.as_deref() != Some(path.as_path()) =>
                    {
                        bail!("pinned local planning path is not the admitted effective path")
                    }
                    ProjectContext::SnapshotHash { hash } if hash != snapshot_hash => {
                        bail!("pinned snapshot context does not match admitted authority")
                    }
                    _ => {}
                }
                if let Some(workspace_lifeline) = workspace_lifeline {
                    let effective_path = effective_path.as_deref().ok_or_else(|| {
                        anyhow!("pinned workspace lifeline has no admitted effective path")
                    })?;
                    workspace_lifeline.path().ok_or_else(|| {
                        anyhow!("pinned materialization lifeline was disarmed before persistence")
                    })?;
                    if !workspace_lifeline.owns_effective_path(effective_path) {
                        bail!("pinned materialization lifeline does not own its effective path");
                    }
                    let verified_materialization =
                        verified_materialization.as_ref().ok_or_else(|| {
                            anyhow!("active pinned materialization has no descriptor/content proof")
                        })?;
                    if verified_materialization.snapshot_hash() != materialized_snapshot
                        || !verified_materialization.owns_path(effective_path)?
                    {
                        bail!(
                            "pinned materialization proof does not bind its snapshot and effective path"
                        );
                    }
                    // Full-tree verification happened exactly once when the
                    // state authority constructed this opaque proof. Repeated
                    // lifecycle validation retains only the descriptor root
                    // identity; every project byte/absence consumed after
                    // admission is checked against the proof's CAS tree.
                    verified_materialization.ensure_root_binding()?;
                } else if verified_materialization.is_some() {
                    bail!("restored pinned materialization proof has no workspace lifeline");
                }
            }
            _ => bail!("project context contradicts exact admitted project authority"),
        }
        Ok(())
    }

    pub fn exact_authority(&self) -> &ryeos_state::objects::ExecutionProjectAuthority {
        &self.exact_authority
    }

    pub fn subject_resolution_authority(
        &self,
    ) -> &ryeos_engine::contracts::SubjectResolutionAuthority {
        &self.subject_resolution_authority
    }

    pub fn pinned_materialization_proof(
        &self,
    ) -> Option<&ryeos_state::PinnedProjectMaterialization> {
        match &self.materialization {
            AdmittedProjectMaterialization::Pinned {
                verified_materialization,
                ..
            } => verified_materialization.as_ref(),
            AdmittedProjectMaterialization::Projectless { .. }
            | AdmittedProjectMaterialization::Live { .. } => None,
        }
    }

    /// Admit the complete request authority for a content-addressed project.
    ///
    /// The state-issued materialization proof is mandatory. Live/projectless
    /// bindings deliberately return `None`; callers must never manufacture a
    /// snapshot from a pathname and claimed digest.
    pub fn admit_request_authority_snapshot(
        &self,
        engine: &Arc<Engine>,
        plan_context: &PlanContext,
    ) -> Result<Option<Arc<ryeos_engine::engine::AdmittedRequestAuthoritySnapshot>>> {
        self.validate_for(engine, plan_context)?;
        if self
            .subject_resolution_authority
            .operational_generation()
            .is_none()
        {
            return Ok(None);
        }
        let project_root = self.execution_workspace().ok_or_else(|| {
            anyhow!("content-addressed request authority has no execution workspace")
        })?;
        let materialization = self.pinned_materialization_proof().ok_or_else(|| {
            anyhow!(
                "content-addressed request authority has no descriptor/content materialization proof"
            )
        })?;
        engine
            .admit_request_authority_snapshot(
                project_root,
                &self.subject_resolution_authority,
                materialization,
            )
            .map(Arc::new)
            .map(Some)
            .map_err(|error| anyhow!("admit content-addressed request authority snapshot: {error}"))
    }

    pub fn resolution_materialization_binding(
        &self,
    ) -> Result<crate::resolution_cache::ResolutionMaterializationBinding> {
        let (active_project_root, materialization_lifeline, pinned_materialization) =
            match &self.materialization {
                // Projectless scratch is execution cwd authority, not an item
                // resolution root. It remains retained by this admitted
                // binding but must not leak into the resolution-cache key or
                // its materialization proof.
                AdmittedProjectMaterialization::Projectless { .. } => (None, None, None),
                AdmittedProjectMaterialization::Live {
                    workspace_lifeline, ..
                } => (
                    self.execution_workspace().map(Path::to_path_buf),
                    workspace_lifeline.clone(),
                    None,
                ),
                AdmittedProjectMaterialization::Pinned {
                    workspace_lifeline,
                    verified_materialization,
                    ..
                } => (
                    self.execution_workspace().map(Path::to_path_buf),
                    workspace_lifeline.clone(),
                    verified_materialization.clone(),
                ),
            };
        crate::resolution_cache::ResolutionMaterializationBinding::admitted(
            self.subject_resolution_authority.clone(),
            active_project_root,
            materialization_lifeline,
            pinned_materialization,
        )
    }

    fn materialization_lifeline(&self) -> Option<Arc<crate::temp_dir_guard::TempDirGuard>> {
        match &self.materialization {
            AdmittedProjectMaterialization::Projectless {
                workspace_lifeline, ..
            }
            | AdmittedProjectMaterialization::Live {
                workspace_lifeline, ..
            }
            | AdmittedProjectMaterialization::Pinned {
                workspace_lifeline, ..
            } => workspace_lifeline.clone(),
        }
    }

    fn validate_resolution_closure(
        &self,
        closure: &crate::resolution_cache::ResolvedClosure,
    ) -> Result<()> {
        // The execution materialization and the executable subject normally
        // share one authority. The sole deliberate split is a bundle-only
        // projectless subject (for example an augmentation runtime) executing
        // inside an already-admitted project workspace. Keep that split
        // explicit here so later admission validation does not collapse the
        // subject back into the execution binding.
        if closure.subject_authority()
            == &ryeos_engine::contracts::SubjectResolutionAuthority::Projectless
            && self.subject_resolution_authority
                != ryeos_engine::contracts::SubjectResolutionAuthority::Projectless
        {
            return self.validate_resolution_closure_for_subject_authority(
                closure,
                &ryeos_engine::contracts::SubjectResolutionAuthority::Projectless,
            );
        }
        self.validate_resolution_closure_for_subject_authority(
            closure,
            &self.subject_resolution_authority,
        )
    }

    fn validate_resolution_closure_for_subject_authority(
        &self,
        closure: &crate::resolution_cache::ResolvedClosure,
        subject_authority: &ryeos_engine::contracts::SubjectResolutionAuthority,
    ) -> Result<()> {
        if subject_authority == &ryeos_engine::contracts::SubjectResolutionAuthority::Projectless {
            if closure.subject_authority() != subject_authority {
                bail!("projectless subject authority has a non-projectless resolution closure");
            }
            if std::iter::once(&closure.output().root)
                .chain(closure.output().ancestors.iter())
                .chain(closure.output().referenced_items.iter())
                .any(|item| item.source_space != ItemSpace::Bundle)
            {
                bail!("projectless subject resolution closure contains project-space content");
            }
            return Ok(());
        }
        // A recovered COW program retains the generation under which its
        // bytes were admitted while the binding may advance its operational
        // generation. This is the only permitted sealed asymmetry: authority
        // family and original base remain exact.
        let authority_matches = if closure.is_sealed_program() {
            match (closure.subject_authority(), subject_authority) {
                (
                    ryeos_engine::contracts::SubjectResolutionAuthority::CowWorkspace {
                        base_snapshot_hash: closure_base,
                        ..
                    },
                    ryeos_engine::contracts::SubjectResolutionAuthority::CowWorkspace {
                        base_snapshot_hash: binding_base,
                        ..
                    },
                ) => closure_base == binding_base,
                (closure_authority, binding_authority) => closure_authority == binding_authority,
            }
        } else {
            closure.subject_authority() == subject_authority
        };
        if !authority_matches {
            bail!("resolved closure authority differs from the admitted execution transition");
        }
        if closure.is_sealed_program() {
            // Recovery already authenticated this program through the admitted
            // capsule and its closure digest. A same-base COW continuation may
            // legitimately advance from operational generation A to B; never
            // relocate or revalidate A's sealed program bytes against B's
            // current workspace tree.
            return Ok(());
        }
        if !closure.is_sealed_program()
            && !matches!(
                subject_authority,
                ryeos_engine::contracts::SubjectResolutionAuthority::Projectless
            )
            && closure.resolution_root() != self.execution_workspace()
        {
            bail!("resolved closure root differs from the admitted execution workspace");
        }
        if !self
            .resolution_materialization_binding()?
            .validates_closure(closure)?
        {
            bail!(
                "resolved closure positive/negative dependencies differ from admitted project authority"
            );
        }
        Ok(())
    }

    /// The exact filesystem workspace admitted for execution. This is distinct
    /// from the durable project root projected into the thread row: pinned
    /// generations execute from an owned materialization while retaining their
    /// original/display project root for audit.
    pub fn execution_workspace(&self) -> Option<&Path> {
        match &self.materialization {
            AdmittedProjectMaterialization::Projectless { effective_path, .. } => {
                effective_path.as_deref()
            }
            AdmittedProjectMaterialization::Live { canonical_root, .. } => {
                Some(canonical_root.as_path())
            }
            AdmittedProjectMaterialization::Pinned { effective_path, .. } => {
                effective_path.as_deref()
            }
        }
    }

    /// The project-definition root, distinct from a projectless execution's
    /// owned scratch directory. Scratch remains retained for execution but
    /// cannot contribute definitions, policy, or resolution-cache identity.
    fn resolution_workspace(&self) -> Option<&Path> {
        match self.subject_resolution_authority {
            ryeos_engine::contracts::SubjectResolutionAuthority::Projectless => None,
            _ => self.execution_workspace(),
        }
    }
}

/// In-memory half of [`CandidateEvaluationAuthority`].  The base binding owns
/// the exact read-only materialization and overlay engine from which evaluator
/// definitions are resolved.  The candidate execution binding remains on the
/// ordinary root admission; keeping the two bindings typed prevents a caller
/// from pairing a base digest with an unrelated filesystem path.
#[derive(Clone)]
pub struct CandidateEvaluationExecutionScope {
    authority: CandidateEvaluationAuthority,
    base_plan_context: PlanContext,
    base_project_binding: AdmittedProjectBinding,
}

impl std::fmt::Debug for CandidateEvaluationExecutionScope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CandidateEvaluationExecutionScope")
            .field("authority", &self.authority)
            .field("base_plan_context", &self.base_plan_context)
            .field("base_project_binding", &self.base_project_binding)
            .finish()
    }
}

impl CandidateEvaluationExecutionScope {
    pub fn admit(
        authority: CandidateEvaluationAuthority,
        base_plan_context: PlanContext,
        base_project_binding: AdmittedProjectBinding,
    ) -> Result<Self> {
        authority.validate()?;
        base_project_binding
            .validate_for(&base_project_binding.request_engine, &base_plan_context)?;
        let ryeos_state::objects::ExecutionProjectAuthority::PinnedGeneration {
            stable_project_identity,
            base_snapshot_hash,
            snapshot_hash,
            realization: ryeos_state::objects::PinnedProjectRealization::ReadOnly,
            environment: ryeos_state::objects::EnvironmentAuthority::None,
            ..
        } = base_project_binding.exact_authority()
        else {
            bail!(
                "candidate evaluator base must be a read-only pinned generation without environment authority"
            );
        };
        if base_snapshot_hash != &authority.base_snapshot_hash
            || snapshot_hash != &authority.base_snapshot_hash
            || base_project_binding.subject_resolution_authority()
                != &(ryeos_engine::contracts::SubjectResolutionAuthority::PinnedGeneration {
                    snapshot_hash: authority.base_snapshot_hash.clone(),
                })
            || plan_principal_identifier(&base_plan_context) != authority.owner_principal
        {
            bail!("candidate evaluator base binding contradicts its durable authority");
        }
        // Keep this read so the stable identity is part of construction-time
        // validation rather than an unchecked field carried to the rebind.
        if stable_project_identity.is_empty() {
            bail!("candidate evaluator base has no stable project identity");
        }
        Ok(Self {
            authority,
            base_plan_context,
            base_project_binding,
        })
    }

    pub fn authority(&self) -> &CandidateEvaluationAuthority {
        &self.authority
    }

    pub fn base_plan_context(&self) -> &PlanContext {
        &self.base_plan_context
    }

    pub fn resolution_plan_context_for(&self, execution: &PlanContext) -> Result<PlanContext> {
        if plan_principal_identifier(execution) != self.authority.owner_principal
            || execution.current_site_id != self.base_plan_context.current_site_id
            || execution.origin_site_id != self.base_plan_context.origin_site_id
        {
            bail!("candidate evaluator child changed owner or site authority");
        }
        let mut resolution = execution.clone();
        resolution.project_context = self.base_plan_context.project_context.clone();
        resolution.subject_resolution_authority =
            self.base_plan_context.subject_resolution_authority.clone();
        Ok(resolution)
    }

    pub fn base_project_binding(&self) -> &AdmittedProjectBinding {
        &self.base_project_binding
    }

    pub fn request_engine(&self) -> &Arc<Engine> {
        &self.base_project_binding.request_engine
    }

    fn validate_candidate_binding(
        &self,
        candidate_plan_context: &PlanContext,
        candidate_binding: &AdmittedProjectBinding,
    ) -> Result<()> {
        self.authority.validate()?;
        self.base_project_binding.validate_for(
            &self.base_project_binding.request_engine,
            &self.base_plan_context,
        )?;
        candidate_binding.validate_for(
            &self.base_project_binding.request_engine,
            candidate_plan_context,
        )?;
        if !Arc::ptr_eq(
            &self.base_project_binding.request_engine,
            &candidate_binding.request_engine,
        ) {
            bail!("candidate evaluator base and execution bindings use different admitted engines");
        }
        let (
            base_project_identity,
            base_snapshot,
            candidate_project_identity,
            candidate_base,
            candidate_snapshot,
            candidate_realization,
            candidate_environment,
            candidate_caps,
        ) = match (
            self.base_project_binding.exact_authority(),
            candidate_binding.exact_authority(),
        ) {
            (
                ryeos_state::objects::ExecutionProjectAuthority::PinnedGeneration {
                    stable_project_identity: base_project_identity,
                    snapshot_hash: base_snapshot,
                    ..
                },
                ryeos_state::objects::ExecutionProjectAuthority::PinnedGeneration {
                    stable_project_identity: candidate_project_identity,
                    base_snapshot_hash: candidate_base,
                    snapshot_hash: candidate_snapshot,
                    realization: candidate_realization,
                    environment: candidate_environment,
                    capability_ceiling: candidate_caps,
                    ..
                },
            ) => (
                base_project_identity,
                base_snapshot,
                candidate_project_identity,
                candidate_base,
                candidate_snapshot,
                candidate_realization,
                candidate_environment,
                candidate_caps,
            ),
            _ => bail!("candidate evaluator requires two pinned project generations"),
        };
        let execution_authority_matches = match &self.authority.purpose {
            CandidateOperationPurpose::Evaluate => {
                candidate_base == &self.authority.candidate_snapshot_hash
                    && matches!(
                        candidate_realization,
                        ryeos_state::objects::PinnedProjectRealization::ReadOnly
                            | ryeos_state::objects::PinnedProjectRealization::Cow {
                                terminal_publication:
                                    ryeos_state::objects::PinnedTerminalPublication::Discard
                            }
                    )
                    && !candidate_caps
                        .iter()
                        .any(|cap| cap == crate::execution_policy::LIVE_PROJECT_WRITE_CAPABILITY)
            }
            CandidateOperationPurpose::Integrate { .. } => {
                candidate_base == &self.authority.base_snapshot_hash
                    && matches!(
                        candidate_realization,
                        ryeos_state::objects::PinnedProjectRealization::Cow {
                            terminal_publication:
                                ryeos_state::objects::PinnedTerminalPublication::RetainCurrentHead {
                                    expected_hash,
                                    ..
                                }
                        } if expected_hash == &self.authority.base_snapshot_hash
                    )
                    && !candidate_caps
                        .iter()
                        .any(|cap| cap == crate::execution_policy::LIVE_PROJECT_WRITE_CAPABILITY)
            }
        };
        if base_project_identity != candidate_project_identity
            || base_snapshot != &self.authority.base_snapshot_hash
            || candidate_snapshot != &self.authority.candidate_snapshot_hash
            || plan_principal_identifier(candidate_plan_context) != self.authority.owner_principal
            || !matches!(
                candidate_environment,
                ryeos_state::objects::EnvironmentAuthority::None
            )
            || !execution_authority_matches
        {
            bail!("candidate operation execution binding contradicts its admitted purpose");
        }
        Ok(())
    }
}

/// Exact verified subject and destructive-history authority admitted for one
/// new execution root. The verified item is intentionally carried as data:
/// background dispatch must not turn an already-admitted canonical ref back
/// into a fresh mutable-filesystem policy lookup.
#[derive(Debug, Clone, Copy)]
pub enum RootExecutionRoute<'a> {
    /// Execute the verified root's declared executor chain.
    RootExecutorChain,
    /// Execute the verified root's declared bare binary through the native
    /// executor boundary.
    DirectNativeExecutor,
    /// Execute an admitted item through the exact signed runtime-registry
    /// entry whose `serves` contract names the item's kind.
    ManagedRuntimeForKind(&'a CanonicalRef),
    /// Execute an admitted runtime descriptor as its own independently
    /// threaded root.
    RuntimeDescriptorExecutor(&'a CanonicalRef),
}

/// Exact executor-route identity selected while the root is still inside the
/// synchronous admission boundary.
///
/// The value is serializable because restart recovery seals it into the
/// admitted invocation. Recovery validates these captured facts directly; it
/// must never turn the runtime ref back into a mutable registry lookup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "route", rename_all = "snake_case", deny_unknown_fields)]
enum AdmittedExecutorRoute {
    RootExecutorChain {
        executor_ref: String,
    },
    DirectNativeExecutor {
        declared_binary: String,
        executor_ref: String,
    },
    ManagedRuntimeForKind {
        runtime_ref: String,
        runtime_content_hash: String,
        runtime_signer_fingerprint: String,
        serves_kind: String,
        executor_ref: String,
    },
    RuntimeDescriptorExecutor {
        runtime_ref: String,
        runtime_content_hash: String,
        runtime_signer_fingerprint: String,
        executor_ref: String,
    },
}

impl AdmittedExecutorRoute {
    fn executor_ref(&self) -> &str {
        match self {
            Self::RootExecutorChain { executor_ref }
            | Self::DirectNativeExecutor { executor_ref, .. }
            | Self::ManagedRuntimeForKind { executor_ref, .. }
            | Self::RuntimeDescriptorExecutor { executor_ref, .. } => executor_ref,
        }
    }

    fn runtime_ref(&self) -> Option<&str> {
        match self {
            Self::ManagedRuntimeForKind { runtime_ref, .. }
            | Self::RuntimeDescriptorExecutor { runtime_ref, .. } => Some(runtime_ref),
            Self::RootExecutorChain { .. } | Self::DirectNativeExecutor { .. } => None,
        }
    }
}

fn validate_admitted_runtime_route_identity(
    engine: &Engine,
    runtime_ref: &str,
    runtime_content_hash: &str,
    runtime_signer_fingerprint: &str,
    executor_ref: &str,
) -> Result<()> {
    let canonical = CanonicalRef::parse(runtime_ref)
        .map_err(|error| anyhow!("invalid admitted runtime ref `{runtime_ref}`: {error}"))?;
    if canonical.kind != "runtime" || canonical.to_string() != runtime_ref {
        bail!("admitted runtime route ref is not canonical: `{runtime_ref}`");
    }
    let canonical_hash = |value: &str| {
        value.len() == 64
            && value
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    };
    if !canonical_hash(runtime_content_hash) {
        bail!("admitted runtime route content hash is not canonical");
    }
    if !canonical_hash(runtime_signer_fingerprint) {
        bail!("admitted runtime route signer fingerprint is not canonical");
    }
    if !engine
        .node_trust_store
        .is_trusted(runtime_signer_fingerprint)
    {
        bail!("admitted runtime route signer is no longer trusted: {runtime_signer_fingerprint}");
    }
    let Some(native_identity) = executor_ref.strip_prefix("native:") else {
        bail!("admitted runtime route executor is not a native executor ref");
    };
    if native_identity.is_empty()
        || native_identity.trim() != native_identity
        || native_identity.chars().any(char::is_control)
    {
        bail!("admitted runtime route executor identity is invalid");
    }
    Ok(())
}

/// Both fresh admission and retained replay preserve the daemon-derived
/// unqualified subject. Additional Root inputs are supported only in the
/// pinned lane; their exact declared coverage and proofs are checked by normal
/// product composition before finalization and bound into the sealed program.
fn validate_qualification_root_selections(
    purpose: &QualificationLaunchPurpose,
    selections: &ryeos_state::external_content::products::composition::ProductSelectionInputs,
    pinned_lane: bool,
) -> Result<()> {
    use ryeos_state::external_content::products::composition::{
        ProductSelectionTarget, validate_product_selection_inputs,
    };
    let (product_witness_hash, witness_source, _) = purpose.subject.captured_product()?;
    validate_product_selection_inputs(selections)?;
    if selections.is_empty() && !pinned_lane {
        return Ok(()); // Existing projectless fixed-pin lane.
    }
    if (!pinned_lane && selections.len() != 1)
        || selections
            .iter()
            .any(|input| !matches!(input.target, ProductSelectionTarget::Root {}))
    {
        bail!("qualification purpose has unsupported Root product selections");
    }
    let subject = selections
        .iter()
        .find(|input| input.selection.declaration_id == purpose.subject_declaration_id)
        .context("qualification purpose omits its exact unqualified subject selection")?;
    if subject.selection.witness_hash.as_str() != product_witness_hash
        || &subject.selection.witness_source != witness_source
        || subject.selection.qualification_hash.is_some()
    {
        bail!("qualification purpose differs from admitted unqualified subject selection");
    }
    Ok(())
}

#[derive(Debug, Clone)]
enum ContentQualificationAttachment {
    Fresh {
        purpose_digest: String,
    },
    Retained {
        purpose_digest: String,
        root_thread_id: String,
        capsule_hash: String,
    },
}

impl ContentQualificationAttachment {
    fn require_fresh(&self) -> Result<()> {
        anyhow::ensure!(
            matches!(self, Self::Fresh { .. }),
            "retained content qualification cannot authorize fresh sealing or birth"
        );
        Ok(())
    }

    fn purpose_digest(&self) -> &str {
        match self {
            Self::Fresh { purpose_digest } | Self::Retained { purpose_digest, .. } => {
                purpose_digest
            }
        }
    }
}

#[derive(Debug, Clone)]
pub struct RootExecutionAdmission {
    verified_subject: VerifiedItem,
    resolution_closure: Arc<crate::resolution_cache::ResolvedClosure>,
    plan_context: PlanContext,
    thread_profile: String,
    usage_subject: Option<UsageSubject>,
    usage_subject_asserted_by: Option<String>,
    /// See [`ResolvedExecutionRequest::run_owner`]; never serialized, set once
    /// by the route invoker after admission.
    run_owner: Option<ryeos_state::principal_id::PrincipalId>,
    ref_bindings: BTreeMap<String, String>,
    product_selections:
        ryeos_state::external_content::products::composition::ProductSelectionInputs,
    resolved_history_policy: ResolvedThreadHistoryPolicy,
    resolved_result_policy: ryeos_engine::history_policy::ResolvedThreadResultPolicy,
    captured_history_policy: ryeos_state::objects::CapturedThreadHistoryPolicy,
    project_binding: AdmittedProjectBinding,
    candidate_evaluation: Option<Arc<CandidateEvaluationExecutionScope>>,
    qualification: Option<QualificationLaunchPurpose>,
    // Fresh-admission witness only. Never serialized or reconstructed from a
    // retained purpose; binds the dedicated source check to the full intent.
    authenticated_content_qualification_digest: Option<ContentQualificationAttachment>,
    admitted_request_snapshot: Option<Arc<ryeos_engine::engine::AdmittedRequestAuthoritySnapshot>>,
    selected_executor_route: Option<AdmittedExecutorRoute>,
    /// The trust view this request froze at admission: its endorsement index
    /// never changes for the life of the request. Every signer list the
    /// request builds for a config loader (execution limits, method runtime
    /// config, context composition) and its runtime comes from this one view,
    /// so a revocation mid-request never gives two parts of it two trusts.
    request_trust: ryeos_engine::trust::TrustStore,
}

impl RootExecutionAdmission {
    /// The identity that owns the root this admission starts (a handler
    /// route's verified caller). Only the route invoker calls this, with the
    /// caller its authentication verified.
    #[must_use]
    pub fn with_run_owner(mut self, owner: Option<ryeos_state::principal_id::PrincipalId>) -> Self {
        self.run_owner = owner;
        self
    }

    /// The request's frozen trust view.
    pub fn request_trust(&self) -> &ryeos_engine::trust::TrustStore {
        &self.request_trust
    }

    fn require_fresh_qualification_attachment(&self) -> Result<()> {
        if let Some(attachment) = &self.authenticated_content_qualification_digest {
            attachment.require_fresh()?;
        }
        Ok(())
    }

    pub fn verified_subject(&self) -> &VerifiedItem {
        &self.verified_subject
    }

    /// Exact verified composition snapshot captured before root persistence.
    /// Fresh dispatch and launch consume this value instead of re-reading the
    /// mutable item source.
    pub fn resolution_output(&self) -> &ryeos_engine::resolution::ResolutionOutput {
        self.resolution_closure.output()
    }

    pub fn thread_profile(&self) -> &str {
        &self.thread_profile
    }

    pub fn resolved_history_policy(&self) -> &ResolvedThreadHistoryPolicy {
        &self.resolved_history_policy
    }

    pub fn captured_history_policy(&self) -> &ryeos_state::objects::CapturedThreadHistoryPolicy {
        &self.captured_history_policy
    }

    pub fn resolved_result_policy(
        &self,
    ) -> &ryeos_engine::history_policy::ResolvedThreadResultPolicy {
        &self.resolved_result_policy
    }

    pub fn ref_bindings(&self) -> &BTreeMap<String, String> {
        &self.ref_bindings
    }

    pub fn product_selections(
        &self,
    ) -> &ryeos_state::external_content::products::composition::ProductSelectionInputs {
        &self.product_selections
    }

    /// Exact planning authority captured during synchronous admission.
    /// Background launchers must reuse this value rather than reconstructing a
    /// project identity from the execution workspace (which is intentionally
    /// distinct for no-project scratch execution).
    pub fn plan_context(&self) -> &PlanContext {
        &self.plan_context
    }

    pub fn project_authority(&self) -> &ryeos_state::objects::ExecutionProjectAuthority {
        self.project_binding.exact_authority()
    }

    /// Exact engine instance used to verify and admit this root.
    ///
    /// Request-scoped overlay engines are part of the admission boundary.
    /// Background launch must carry this Arc rather than falling back to the
    /// daemon's startup engine.
    pub fn request_engine(&self) -> &Arc<Engine> {
        &self.project_binding.request_engine
    }

    pub fn candidate_evaluation_scope(&self) -> Option<&Arc<CandidateEvaluationExecutionScope>> {
        self.candidate_evaluation.as_ref()
    }

    pub fn qualification_purpose(&self) -> Option<&QualificationLaunchPurpose> {
        self.qualification.as_ref()
    }

    /// Attach only a daemon-derived, exact product-qualification purpose to a
    /// fresh root. Public execution has no path to manufacture this field.
    pub fn for_qualification(mut self, purpose: QualificationLaunchPurpose) -> Result<Self> {
        purpose.subject.captured_product()?;
        if self.qualification.is_some() {
            bail!("root admission already has product qualification purpose");
        }
        self.validate()?;
        purpose.validate()?;
        self.qualification = Some(purpose);
        self.validate()?;
        Ok(self)
    }

    pub fn for_content_qualification(
        mut self,
        state: &crate::state::AppState,
        context: &crate::handler_context::HandlerContext,
        acquisition_mode: crate::managed_external_content_operation::AcquisitionMode,
        prepared: &crate::external_content::content_qualification::PreparedContentQualificationSource,
        purpose: QualificationLaunchPurpose,
    ) -> Result<Self> {
        self.validate()?;
        anyhow::ensure!(
            self.qualification.is_none(),
            "root already has qualification purpose"
        );
        // The source adapter does not yet prepare authenticated worker-context
        // inputs. Structural context decoding must not promise consumer parity.
        anyhow::ensure!(
            purpose
                .policy_source
                .policy
                .consumer_execution_context
                .is_none()
                && purpose.consumer_content.is_none()
                && purpose.consumer_definitions.is_none(),
            "content qualification consumer context has no authenticated preparation"
        );
        anyhow::ensure!(
            context.fingerprint == purpose.owner_fingerprint,
            "content qualification owner differs from authenticated operator"
        );
        prepared.require_current(state, context, acquisition_mode)?;
        prepared.validate_purpose(&purpose)?;
        self.authenticated_content_qualification_digest =
            Some(ContentQualificationAttachment::Fresh {
                purpose_digest: ryeos_state::objects::canonical_value_digest(
                    &serde_json::to_value(&purpose)?,
                )?,
            });
        self.qualification = Some(purpose);
        self.validate()?;
        Ok(self)
    }

    fn resolution_project_binding(&self) -> &AdmittedProjectBinding {
        self.candidate_evaluation
            .as_deref()
            .map(CandidateEvaluationExecutionScope::base_project_binding)
            .unwrap_or(&self.project_binding)
    }

    pub fn resolution_plan_context(&self) -> &PlanContext {
        self.candidate_evaluation
            .as_deref()
            .map(CandidateEvaluationExecutionScope::base_plan_context)
            .unwrap_or(&self.plan_context)
    }

    pub fn admitted_request_snapshot(
        &self,
    ) -> Option<&Arc<ryeos_engine::engine::AdmittedRequestAuthoritySnapshot>> {
        self.admitted_request_snapshot.as_ref()
    }

    /// Admit the complete request authority current now for the project this
    /// admission resolves under.
    ///
    /// A restored admission carries no request snapshot, because recovery
    /// reuses its sealed closure and resolves nothing. A continuation that
    /// binds a different item must resolve it, and so needs the parser and
    /// trust view of the exact project materialization it holds. This issues
    /// that view through the same state-proof path a fresh content-addressed
    /// launch uses. Live and projectless bindings return `None`; their
    /// snapshot is read from the engine directly.
    pub fn admit_current_request_snapshot(
        &self,
    ) -> Result<Option<Arc<ryeos_engine::engine::AdmittedRequestAuthoritySnapshot>>> {
        let binding = self.resolution_project_binding();
        binding.admit_request_authority_snapshot(
            &binding.request_engine,
            self.resolution_plan_context(),
        )
    }

    /// Rebind this still-in-memory root admission to the exact output
    /// authority conditioned on its provenance before first capsule or row
    /// publication. The state constructor proves that workspace outputs are
    /// the only authority change; the already-verified subject, resolution
    /// closure, request snapshot, and materialization therefore remain exact.
    pub fn rebind_conditioned_workspace_outputs(
        mut self,
        provenance: &crate::execution_provenance::ExecutionProvenance,
    ) -> Result<Self> {
        self.validate()?;
        if self.candidate_evaluation.is_some()
            || provenance.is_borrowed_child()
            || provenance.candidate_evaluation_scope().is_some()
        {
            bail!("workspace output authority requires a fresh non-borrowed root admission");
        }
        if !Arc::ptr_eq(self.request_engine(), provenance.request_engine()) {
            bail!("conditioned workspace output provenance uses another request engine");
        }
        let conditioned_outputs = provenance
            .project_authority()
            .workspace_outputs()
            .ok_or_else(|| anyhow!("conditioned provenance has no workspace output authority"))?;
        let expected = self
            .project_authority()
            .condition_initial_workspace_outputs(conditioned_outputs.partition.clone())?;
        if &expected != provenance.project_authority() {
            bail!("conditioned provenance changed project authority beyond workspace outputs");
        }
        let rebound = AdmittedProjectBinding::from_provenance(
            self.request_engine(),
            &self.plan_context,
            provenance,
        )?;
        if rebound.execution_workspace() != self.project_binding.execution_workspace()
            || rebound.subject_resolution_authority()
                != self.project_binding.subject_resolution_authority()
            || rebound
                .pinned_materialization_proof()
                .map(|proof| proof.snapshot_hash())
                != self
                    .project_binding
                    .pinned_materialization_proof()
                    .map(|proof| proof.snapshot_hash())
        {
            bail!("conditioned workspace output authority changed admitted materialization");
        }
        self.project_binding = rebound;
        self.validate()?;
        self.ensure_matches_provenance(provenance)?;
        Ok(self)
    }

    /// Current trust-policy narrowing for recovery, without rebuilding parser,
    /// kind, runtime, or launch-preparer registries.
    pub fn current_policy_trust_store(&self) -> Result<ryeos_engine::trust::TrustStore> {
        let resolution_binding = self.resolution_project_binding();
        let subject_authority = resolution_binding.subject_resolution_authority();
        let project_root = (!matches!(
            subject_authority,
            ryeos_engine::contracts::SubjectResolutionAuthority::Projectless
        ))
        .then(|| {
            resolution_binding
                .execution_workspace()
                .ok_or_else(|| anyhow!("admitted project trust policy has no execution workspace"))
        })
        .transpose()?;
        self.request_engine()
            .effective_trust_store_for_current_policy(project_root, subject_authority)
            .map_err(anyhow::Error::new)
    }

    /// Prove that an execution handoff still carries the exact engine and
    /// project authority sealed by this admission.
    pub fn ensure_matches_provenance(
        &self,
        provenance: &crate::execution_provenance::ExecutionProvenance,
    ) -> Result<()> {
        self.validate()?;
        if !Arc::ptr_eq(self.request_engine(), provenance.request_engine()) {
            bail!("execution provenance engine differs from the sealed root admission");
        }
        if self.project_authority() != provenance.project_authority() {
            bail!("execution provenance project authority differs from the sealed root admission");
        }
        let rebound = AdmittedProjectBinding::from_provenance(
            self.request_engine(),
            &self.plan_context,
            provenance,
        )?;
        if self.project_binding.execution_workspace() != rebound.execution_workspace() {
            bail!("execution provenance workspace differs from the sealed root materialization");
        }
        if provenance
            .candidate_evaluation_scope()
            .map(|scope| scope.authority())
            != self
                .candidate_evaluation
                .as_deref()
                .map(CandidateEvaluationExecutionScope::authority)
        {
            bail!(
                "execution provenance candidate-evaluation scope differs from the sealed root admission"
            );
        }
        Ok(())
    }

    /// Prove that a post-admission dispatch still uses the exact request
    /// engine and planning authority sealed during root preflight. In-process
    /// and subprocess terminators share this check;
    /// neither may silently re-plan a supplied admission under the daemon's
    /// current request context.
    pub fn ensure_matches_plan_context(
        &self,
        engine: &Arc<Engine>,
        plan_context: &PlanContext,
    ) -> Result<()> {
        self.validate()?;
        if !Arc::ptr_eq(self.request_engine(), engine) {
            bail!("dispatch engine differs from the sealed root admission");
        }
        if !same_plan_context(&self.plan_context, plan_context) {
            let mismatches = plan_context_mismatches(&self.plan_context, plan_context);
            let project_context_detail = if mismatches.contains(&"project_context") {
                format!(
                    "; project_context admitted={}, dispatch={}",
                    project_context_kind(&self.plan_context.project_context),
                    project_context_kind(&plan_context.project_context)
                )
            } else {
                String::new()
            };
            bail!(
                "dispatch planning authority does not match the sealed root admission (mismatched fields: {}{})",
                mismatches.join(", "),
                project_context_detail
            );
        }
        Ok(())
    }

    /// Prove that usage attribution supplied at the final terminator boundary
    /// is the attribution sealed by synchronous admission.
    pub fn ensure_matches_usage_attribution(
        &self,
        usage_subject: Option<&UsageSubject>,
        usage_subject_asserted_by: Option<&str>,
    ) -> Result<()> {
        self.validate()?;
        if self.usage_subject.as_ref() != usage_subject
            || self.usage_subject_asserted_by.as_deref() != usage_subject_asserted_by
        {
            bail!("dispatch usage attribution does not match the sealed root admission");
        }
        Ok(())
    }

    pub fn project_root(&self) -> Option<&Path> {
        self.project_authority().project_root_projection()
    }

    pub fn execution_workspace(&self) -> Option<&Path> {
        self.project_binding.execution_workspace()
    }

    pub fn resolution_workspace(&self) -> Option<&Path> {
        self.resolution_project_binding().resolution_workspace()
    }

    pub fn resolution_subject_authority(
        &self,
    ) -> &ryeos_engine::contracts::SubjectResolutionAuthority {
        self.resolution_project_binding()
            .subject_resolution_authority()
    }

    pub fn resolution_materialization_binding(
        &self,
    ) -> Result<crate::resolution_cache::ResolutionMaterializationBinding> {
        self.resolution_project_binding()
            .resolution_materialization_binding()
    }

    /// Rebind a root admitted entirely from the immutable trusted base onto
    /// the separately materialized frozen candidate execution filesystem.
    /// This is the sole intentional project/project authority split; ordinary
    /// root admission continues to require one binding.
    pub fn for_candidate_evaluation(
        mut self,
        candidate_provenance: &crate::execution_provenance::ExecutionProvenance,
        scope: Arc<CandidateEvaluationExecutionScope>,
    ) -> Result<Self> {
        if self.candidate_evaluation.is_some() || self.qualification.is_some() {
            bail!("candidate evaluator admission is already rebound");
        }
        if candidate_provenance
            .candidate_evaluation_scope()
            .map(|candidate_scope| candidate_scope.authority())
            != Some(scope.authority())
        {
            bail!("candidate evaluator provenance does not carry the supplied execution scope");
        }
        let base = scope.base_project_binding();
        if !Arc::ptr_eq(self.request_engine(), scope.request_engine())
            || self.project_binding.exact_authority() != base.exact_authority()
            || self.project_binding.subject_resolution_authority()
                != base.subject_resolution_authority()
            || self.project_binding.execution_workspace() != base.execution_workspace()
        {
            bail!("candidate evaluator root was not admitted from its exact trusted base binding");
        }
        let candidate_project_context = ProjectContext::LocalPath {
            path: candidate_provenance.effective_path().to_path_buf(),
        };
        let mut candidate_plan_context = self.plan_context.clone();
        candidate_plan_context.project_context = candidate_project_context;
        candidate_plan_context.subject_resolution_authority =
            candidate_provenance.subject_resolution_authority();
        let candidate_binding = AdmittedProjectBinding::from_provenance(
            scope.request_engine(),
            &candidate_plan_context,
            candidate_provenance,
        )?;
        scope.validate_candidate_binding(&candidate_plan_context, &candidate_binding)?;
        self.plan_context = candidate_plan_context;
        self.project_binding = candidate_binding;
        self.candidate_evaluation = Some(scope);
        self.validate()?;
        Ok(self)
    }

    pub fn base_project_snapshot_hash(&self) -> Option<&str> {
        self.project_authority().operational_snapshot_projection()
    }

    /// Build the exact fresh-root request represented by this admission. Child
    /// launchers use this rather than reconstructing request authority from
    /// row fields or mutable item source.
    pub fn execution_request(
        &self,
        route: RootExecutionRoute<'_>,
        launch_mode: String,
        parameters: Value,
    ) -> Result<ResolvedExecutionRequest> {
        let routed_admission = self.with_executor_route(route)?;
        routed_admission.execution_request_for_selected_route(launch_mode, parameters)
    }

    pub fn with_executor_route(&self, route: RootExecutionRoute<'_>) -> Result<Self> {
        let mut routed = self.clone();
        routed.selected_executor_route = Some(self.resolve_executor_route(route)?);
        routed.validate()?;
        Ok(routed)
    }

    pub fn execution_request_for_selected_route(
        &self,
        launch_mode: String,
        parameters: Value,
    ) -> Result<ResolvedExecutionRequest> {
        validate_launch_mode(&launch_mode)?;
        self.validate()?;
        let resolved = &self.verified_subject.resolved;
        let executor_ref = match self.selected_executor_route.as_ref() {
            Some(AdmittedExecutorRoute::RootExecutorChain { executor_ref })
            | Some(AdmittedExecutorRoute::DirectNativeExecutor { executor_ref, .. })
            | Some(AdmittedExecutorRoute::ManagedRuntimeForKind { executor_ref, .. })
            | Some(AdmittedExecutorRoute::RuntimeDescriptorExecutor { executor_ref, .. }) => {
                executor_ref.clone()
            }
            None => {
                bail!(
                    "admitted root `{}` has no selected executor route",
                    resolved.canonical_ref
                )
            }
        };
        let request = ResolvedExecutionRequest {
            kind: self.thread_profile.clone(),
            item_ref: resolved.canonical_ref.to_string(),
            executor_ref,
            launch_mode,
            current_site_id: self.plan_context.current_site_id.clone(),
            origin_site_id: self.plan_context.origin_site_id.clone(),
            target_site_id: None,
            requested_by: Some(plan_principal_identifier(&self.plan_context).to_string()),
            usage_subject: self.usage_subject.clone(),
            usage_subject_asserted_by: self.usage_subject_asserted_by.clone(),
            run_owner: self.run_owner.clone(),
            parameters,
            ref_bindings: self.ref_bindings.clone(),
            product_selections: self.product_selections.clone(),
            root_raw_content_digest: resolved.raw_content_digest.clone(),
            resolved_item: resolved.clone(),
            plan_context: self.plan_context.clone(),
            root_admission: Some(self.clone()),
        };
        self.ensure_matches_request(&request)?;
        Ok(request)
    }

    fn resolve_executor_route(
        &self,
        route: RootExecutionRoute<'_>,
    ) -> Result<AdmittedExecutorRoute> {
        match route {
            RootExecutionRoute::RootExecutorChain => {
                let executor_ref = self
                    .verified_subject
                    .resolved
                    .metadata
                    .executor_id
                    .clone()
                    .ok_or_else(|| {
                        anyhow!(
                            "admitted root `{}` has no declared executor chain",
                            self.verified_subject.resolved.canonical_ref
                        )
                    })?;
                Ok(AdmittedExecutorRoute::RootExecutorChain { executor_ref })
            }
            RootExecutionRoute::DirectNativeExecutor => {
                let declared_binary = self
                    .verified_subject
                    .resolved
                    .metadata
                    .executor_id
                    .clone()
                    .ok_or_else(|| {
                        anyhow!(
                            "admitted root `{}` has no declared native binary",
                            self.verified_subject.resolved.canonical_ref
                        )
                    })?;
                if declared_binary.contains('/')
                    || declared_binary.contains('\\')
                    || declared_binary == "."
                    || declared_binary == ".."
                    || declared_binary.trim() != declared_binary
                    || declared_binary.is_empty()
                {
                    bail!(
                        "admitted root `{}` declares an invalid native binary identity",
                        self.verified_subject.resolved.canonical_ref
                    );
                }
                Ok(AdmittedExecutorRoute::DirectNativeExecutor {
                    executor_ref: format!("native:{declared_binary}"),
                    declared_binary,
                })
            }
            RootExecutionRoute::ManagedRuntimeForKind(runtime_ref)
            | RootExecutionRoute::RuntimeDescriptorExecutor(runtime_ref) => {
                let registered = self
                    .request_engine()
                    .runtimes
                    .lookup_by_ref(runtime_ref)
                    .ok_or_else(|| {
                        anyhow!(
                            "managed execution route `{}` is absent from the admitted engine registry",
                            runtime_ref
                        )
                    })?;
                let subject = &self.verified_subject.resolved;
                match route {
                    RootExecutionRoute::ManagedRuntimeForKind(_) => {
                        if registered.yaml.serves != subject.kind {
                            bail!(
                                "managed runtime `{}` serves kind `{}`, not admitted kind `{}`",
                                registered.canonical_ref,
                                registered.yaml.serves,
                                subject.kind
                            );
                        }
                    }
                    RootExecutionRoute::RuntimeDescriptorExecutor(_) => {
                        if subject.canonical_ref != registered.canonical_ref
                            || subject.raw_content_digest != registered.raw_content_digest
                        {
                            bail!(
                                "runtime descriptor executor `{}` does not identify admitted subject `{}`",
                                registered.canonical_ref,
                                subject.canonical_ref
                            );
                        }
                    }
                    RootExecutionRoute::RootExecutorChain
                    | RootExecutionRoute::DirectNativeExecutor => unreachable!(),
                }
                let executor_ref = registered.native_executor_ref()?;
                let fields = (
                    registered.canonical_ref.to_string(),
                    registered.raw_content_digest.clone(),
                    registered.signer_fingerprint.clone(),
                    executor_ref,
                );
                Ok(match route {
                    RootExecutionRoute::ManagedRuntimeForKind(_) => {
                        AdmittedExecutorRoute::ManagedRuntimeForKind {
                            runtime_ref: fields.0,
                            runtime_content_hash: fields.1,
                            runtime_signer_fingerprint: fields.2,
                            serves_kind: registered.yaml.serves.clone(),
                            executor_ref: fields.3,
                        }
                    }
                    RootExecutionRoute::RuntimeDescriptorExecutor(_) => {
                        AdmittedExecutorRoute::RuntimeDescriptorExecutor {
                            runtime_ref: fields.0,
                            runtime_content_hash: fields.1,
                            runtime_signer_fingerprint: fields.2,
                            executor_ref: fields.3,
                        }
                    }
                    RootExecutionRoute::RootExecutorChain
                    | RootExecutionRoute::DirectNativeExecutor => unreachable!(),
                })
            }
        }
    }

    fn validate_selected_executor_route(&self) -> Result<()> {
        let Some(route) = &self.selected_executor_route else {
            return Ok(());
        };
        match route {
            AdmittedExecutorRoute::RootExecutorChain { executor_ref } => {
                if self
                    .verified_subject
                    .resolved
                    .metadata
                    .executor_id
                    .as_deref()
                    != Some(executor_ref.as_str())
                {
                    bail!(
                        "selected root executor route differs from the admitted subject declaration"
                    );
                }
            }
            AdmittedExecutorRoute::DirectNativeExecutor {
                declared_binary,
                executor_ref,
            } => {
                if self
                    .verified_subject
                    .resolved
                    .metadata
                    .executor_id
                    .as_deref()
                    != Some(declared_binary.as_str())
                    || executor_ref != &format!("native:{declared_binary}")
                {
                    bail!(
                        "selected direct native executor differs from the admitted subject declaration"
                    );
                }
            }
            AdmittedExecutorRoute::ManagedRuntimeForKind {
                runtime_ref,
                runtime_content_hash,
                runtime_signer_fingerprint,
                serves_kind,
                executor_ref,
            } => {
                validate_admitted_runtime_route_identity(
                    self.request_engine(),
                    runtime_ref,
                    runtime_content_hash,
                    runtime_signer_fingerprint,
                    executor_ref,
                )?;
                if serves_kind != &self.verified_subject.resolved.kind {
                    bail!(
                        "selected managed runtime route serves kind `{serves_kind}`, not admitted kind `{}`",
                        self.verified_subject.resolved.kind
                    );
                }
            }
            AdmittedExecutorRoute::RuntimeDescriptorExecutor {
                runtime_ref,
                runtime_content_hash,
                runtime_signer_fingerprint,
                executor_ref,
            } => {
                validate_admitted_runtime_route_identity(
                    self.request_engine(),
                    runtime_ref,
                    runtime_content_hash,
                    runtime_signer_fingerprint,
                    executor_ref,
                )?;
                if self.verified_subject.resolved.canonical_ref.to_string() != *runtime_ref
                    || self.verified_subject.resolved.raw_content_digest != *runtime_content_hash
                    || verified_item_signer(&self.verified_subject)?
                        != Some(runtime_signer_fingerprint.clone())
                {
                    bail!(
                        "selected runtime descriptor executor contradicts the admitted runtime subject"
                    );
                }
            }
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        ryeos_state::external_content::products::composition::validate_product_selection_inputs(
            &self.product_selections,
        )?;
        if let Some(purpose) = &self.qualification {
            purpose.validate()?;
            let content_source = match &purpose.subject {
                ryeos_state::external_content::qualification_purpose::QualificationSubject::ActivatedContent { .. } => {
                    if let Some(ContentQualificationAttachment::Retained { root_thread_id, capsule_hash, .. }) = &self.authenticated_content_qualification_digest {
                        anyhow::ensure!(!root_thread_id.is_empty() && lillux::valid_hash(capsule_hash),
                            "retained qualification attachment lacks root/capsule coordinates");
                    }
                    anyhow::ensure!(self.authenticated_content_qualification_digest.as_ref().map(ContentQualificationAttachment::purpose_digest) == Some(
                        ryeos_state::objects::canonical_value_digest(&serde_json::to_value(purpose)?)?.as_str()
                    ), "content qualification lacks exact authenticated attachment");
                    true
                }
                _ => {
                    anyhow::ensure!(self.authenticated_content_qualification_digest.is_none(), "product qualification carries content attachment");
                    false
                }
            };
            let projectless_lane = matches!(
                (
                    &self.plan_context.project_context,
                    &self.plan_context.subject_resolution_authority,
                    self.project_authority(),
                ),
                (
                    ProjectContext::None,
                    SubjectResolutionAuthority::Projectless,
                    ryeos_state::objects::ExecutionProjectAuthority::Projectless { .. },
                )
            );
            let pinned_lane = matches!(
                (
                    &self.plan_context.project_context,
                    &self.plan_context.subject_resolution_authority,
                    self.project_authority(),
                ),
                (
                    ProjectContext::SnapshotHash { hash },
                    SubjectResolutionAuthority::PinnedGeneration {
                        snapshot_hash: resolution_hash,
                    },
                    ryeos_state::objects::ExecutionProjectAuthority::PinnedGeneration {
                        snapshot_hash: authority_hash,
                        realization: ryeos_state::objects::PinnedProjectRealization::ReadOnly,
                        workspace_outputs: None,
                        ..
                    },
                ) if hash == resolution_hash && hash == authority_hash
            );
            if self.candidate_evaluation.is_some()
                || self.plan_context.scheduled_fire.is_some()
                || !(projectless_lane || pinned_lane)
                || !self.ref_bindings.is_empty()
                || self.usage_subject.is_some()
                || self.usage_subject_asserted_by.is_some()
            {
                bail!("qualification verifier is not a fresh projectless or read-only pinned root");
            }
            let verified = &self.verified_subject;
            if verified.resolved.source_space != ItemSpace::Bundle
                || verified.trust_class != TrustClass::Trusted
                || self.resolution_output().effective_trust_class
                    != ResolutionTrustClass::TrustedBundle
                || verified.resolved.canonical_ref.to_string() != purpose.verifier_ref
                || self
                    .resolution_output()
                    .effective_definition_digest()?
                    .as_str()
                    != if matches!(
                        self.authenticated_content_qualification_digest,
                        Some(ContentQualificationAttachment::Retained { .. })
                    ) {
                        purpose.verifier_realized_definition_digest.as_str()
                    } else {
                        purpose.verifier_effective_definition_digest.as_str()
                    }
                || plan_principal_identifier(&self.plan_context) != purpose.owner_fingerprint
            {
                bail!("qualification purpose differs from admitted trusted verifier root");
            }
            if content_source {
                anyhow::ensure!(
                    projectless_lane && self.product_selections.is_empty(),
                    "activated content qualification requires exact fixed-pin projectless admission"
                );
            } else {
                validate_qualification_root_selections(
                    purpose,
                    &self.product_selections,
                    pinned_lane,
                )?;
            }
        } else if self.authenticated_content_qualification_digest.is_some() {
            bail!("content qualification attachment has no purpose");
        }
        if !self.product_selections.is_empty() {
            if self.plan_context.scheduled_fire.is_some() {
                bail!(
                    "scheduled execution cannot carry product selectors in the first composition lane"
                );
            }
            // Origin is authenticated provenance, not placement authority. An
            // operator on another site may initiate a target-local execution.
            // Product admission compares current_site_id with the serving
            // node and verifies that node's exact witness/owner authority;
            // actual forwarding and handoff reject selectors at their owners.
            if self.candidate_evaluation.is_some() {
                bail!(
                    "candidate execution cannot carry product selectors in the first composition lane"
                );
            }
        }
        validate_principal_identifier(
            "admitted root planning principal",
            plan_principal_identifier(&self.plan_context),
        )?;
        if let Some(scheduled_fire) = &self.plan_context.scheduled_fire {
            scheduled_fire
                .validate()
                .context("validate admitted scheduled fire context")?;
        }
        self.project_binding.validate_sealed(&self.plan_context)?;
        match self.candidate_evaluation.as_deref() {
            Some(scope) => {
                scope.validate_candidate_binding(&self.plan_context, &self.project_binding)?;
                let resolution_plan = scope.resolution_plan_context_for(&self.plan_context)?;
                scope
                    .base_project_binding()
                    .validate_for(scope.request_engine(), &resolution_plan)?;
                scope
                    .base_project_binding()
                    .validate_resolution_closure(&self.resolution_closure)?;
            }
            None => self
                .project_binding
                .validate_resolution_closure(&self.resolution_closure)?,
        }
        if self.verified_subject.resolved.subject_resolution_authority
            != *self.resolution_closure.subject_authority()
        {
            bail!("admitted root subject authority differs from its verified resolution closure");
        }
        self.validate_selected_executor_route()?;
        self.captured_history_policy.validate()?;
        if capture_thread_history_policy(&self.resolved_history_policy)?
            != self.captured_history_policy
        {
            bail!("admitted root resolved and captured history policies differ");
        }
        let result_policy = &self.resolved_result_policy;
        if result_policy.canonical_item_ref
            != self.verified_subject.resolved.canonical_ref.to_string()
            || result_policy.item_content_hash != self.verified_subject.resolved.content_hash
            || result_policy.kind_schema_content_hash
                != self.captured_history_policy.kind_schema_content_hash
            || result_policy.item_signer_fingerprint
                != self.captured_history_policy.item_signer_fingerprint
            || capture_item_trust_class(result_policy.item_trust_class)
                != self.captured_history_policy.item_trust_class
        {
            bail!("admitted root result policy identity differs from its verified subject");
        }
        if self.thread_profile.trim().is_empty()
            || self.thread_profile.trim() != self.thread_profile
        {
            bail!("admitted root thread profile must be non-empty and trimmed");
        }
        match (&self.usage_subject, &self.usage_subject_asserted_by) {
            (Some(subject), Some(asserted_by)) => {
                subject.validate()?;
                if asserted_by.trim().is_empty() || asserted_by.trim() != asserted_by {
                    bail!("admitted root usage authority must be non-empty and trimmed");
                }
                if asserted_by != plan_principal_identifier(&self.plan_context) {
                    bail!(
                        "admitted root usage authority does not match the sealed planning principal"
                    );
                }
            }
            (None, None) => {}
            _ => bail!(
                "admitted root usage subject and asserting authority must be supplied together"
            ),
        }
        let resolved = &self.verified_subject.resolved;
        let canonical = resolved.canonical_ref.to_string();
        if resolved.kind != resolved.canonical_ref.kind {
            bail!(
                "admitted root subject kind mismatch: resolved `{}` but canonical ref is `{}`",
                resolved.kind,
                resolved.canonical_ref.kind
            );
        }
        if self.captured_history_policy.canonical_item_ref != canonical {
            bail!(
                "admitted root history subject mismatch: policy names `{}` but verified subject is `{canonical}`",
                self.captured_history_policy.canonical_item_ref
            );
        }
        if self.captured_history_policy.item_content_hash != resolved.content_hash {
            bail!(
                "admitted root content mismatch for `{canonical}`: policy hash `{}` differs from verified hash `{}`",
                self.captured_history_policy.item_content_hash,
                resolved.content_hash
            );
        }
        if self.resolution_output().root.resolved_ref != canonical {
            bail!(
                "admitted root resolution subject mismatch: composed `{}` but verified `{canonical}`",
                self.resolution_output().root.resolved_ref
            );
        }
        if self.resolution_output().root.source_space != resolved.source_space {
            bail!(
                "admitted root resolution source space does not match the verified subject `{canonical}`"
            );
        }
        let resolution_digest =
            lillux::signature::content_hash(&self.resolution_output().root.raw_content);
        if self.resolution_output().root.raw_content_digest != resolution_digest {
            bail!("admitted root resolution digest is internally inconsistent for `{canonical}`");
        }
        let expected_resolution_digest = resolved
            .signature_header
            .as_ref()
            .map(|header| header.content_hash.as_str())
            .unwrap_or(resolved.content_hash.as_str());
        if resolution_digest != expected_resolution_digest {
            bail!("admitted root resolution bytes do not match the verified subject `{canonical}`");
        }
        let signer = verified_item_signer(&self.verified_subject)?;
        if self.resolution_output().root.signer_fingerprint != signer {
            bail!(
                "admitted root resolution signer does not match the verified subject `{canonical}`"
            );
        }
        for node in std::iter::once(&self.resolution_output().root)
            .chain(self.resolution_output().ancestors.iter())
            .chain(self.resolution_output().referenced_items.iter())
        {
            validate_resolution_signer_authority(node)?;
        }
        if self.captured_history_policy.item_signer_fingerprint != signer {
            bail!("admitted root signer mismatch for `{canonical}`");
        }
        let trust = capture_item_trust_class(self.verified_subject.trust_class);
        if self.captured_history_policy.item_trust_class != trust {
            bail!("admitted root trust-class mismatch for `{canonical}`");
        }
        Ok(())
    }

    /// Bind a dispatch leaf back to the admitted canonical/hash/signer/trust
    /// identity and verified kind schema. Mutable path and shadow diagnostics
    /// are deliberately not authority; the signed content identity is.
    pub fn ensure_matches_subject(
        &self,
        engine: &Engine,
        verified: &VerifiedItem,
        thread_profile: &str,
    ) -> Result<()> {
        self.validate()?;
        let expected = &self.verified_subject;
        let expected_resolved = &expected.resolved;
        let actual = &verified.resolved;
        let matches = expected_resolved.canonical_ref == actual.canonical_ref
            && expected_resolved.kind == actual.kind
            && expected_resolved.content_hash == actual.content_hash
            && expected.trust_class == verified.trust_class
            && verified_item_signer(expected)? == verified_item_signer(verified)?;
        if !matches {
            bail!(
                "dispatch subject `{}` does not match the exact subject admitted for `{}`",
                actual.canonical_ref,
                expected_resolved.canonical_ref
            );
        }
        if self.thread_profile != thread_profile {
            bail!(
                "dispatch thread profile `{thread_profile}` does not match admitted profile `{}` for `{}`",
                self.thread_profile,
                actual.canonical_ref
            );
        }
        let schema_hash = engine
            .kinds
            .schema_content_hash(&actual.kind)
            .ok_or_else(|| {
                anyhow!(
                    "admitted subject kind `{}` has no verified schema hash",
                    actual.kind
                )
            })?;
        if schema_hash != self.captured_history_policy.kind_schema_content_hash {
            bail!(
                "kind schema for admitted subject `{}` changed: admitted `{}`, current `{schema_hash}`",
                actual.canonical_ref,
                self.captured_history_policy.kind_schema_content_hash
            );
        }
        let declared_profile = engine
            .kinds
            .get(&actual.kind)
            .and_then(|schema| schema.execution())
            .and_then(|execution| execution.thread_profile.as_ref())
            .map(|profile| profile.name.as_str());
        if declared_profile != Some(self.thread_profile.as_str()) {
            bail!(
                "kind schema thread profile for admitted subject `{}` no longer matches `{}`",
                actual.canonical_ref,
                self.thread_profile
            );
        }
        Ok(())
    }

    pub fn ensure_matches_request(&self, request: &ResolvedExecutionRequest) -> Result<()> {
        self.validate()?;
        if let Some(purpose) = &self.qualification
            && (ryeos_state::objects::canonical_value_digest(&request.parameters)?
                != purpose.admitted_parameters_digest
                || request.target_site_id.is_some()
                || request.launch_mode != "wait")
        {
            bail!("qualification verifier request differs from its sealed purpose");
        }
        if !same_plan_context(&self.plan_context, &request.plan_context) {
            let mismatches = plan_context_mismatches(&self.plan_context, &request.plan_context);
            let project_context_detail = if mismatches.contains(&"project_context") {
                format!(
                    "; project_context admitted={}, request={}",
                    project_context_kind(&self.plan_context.project_context),
                    project_context_kind(&request.plan_context.project_context)
                )
            } else {
                String::new()
            };
            bail!(
                "resolved execution request planning authority does not match the sealed root admission (mismatched fields: {}{})",
                mismatches.join(", "),
                project_context_detail
            );
        }
        if request.usage_subject != self.usage_subject
            || request.usage_subject_asserted_by != self.usage_subject_asserted_by
        {
            bail!(
                "resolved execution request usage attribution does not match the sealed root admission"
            );
        }
        if request.ref_bindings != self.ref_bindings {
            bail!(
                "resolved execution request secondary identities do not match the sealed root admission"
            );
        }
        if request.product_selections != self.product_selections {
            bail!(
                "resolved execution request product selectors do not match the sealed root admission"
            );
        }
        if request.current_site_id != self.plan_context.current_site_id
            || request.origin_site_id != self.plan_context.origin_site_id
            || request.requested_by.as_deref()
                != Some(plan_principal_identifier(&self.plan_context))
        {
            bail!("resolved execution request row authority does not match its PlanContext");
        }
        let expected = &self.verified_subject.resolved;
        if request.item_ref != expected.canonical_ref.to_string()
            || request.resolved_item.canonical_ref != expected.canonical_ref
            || request.resolved_item.kind != expected.kind
            || request.resolved_item.content_hash != expected.content_hash
            || request.kind != self.thread_profile
        {
            bail!(
                "resolved execution request does not match admitted root subject `{}`",
                expected.canonical_ref
            );
        }
        if request.root_raw_content_digest != expected.raw_content_digest {
            bail!(
                "resolved execution request raw-content digest does not match admitted root `{}`",
                expected.canonical_ref
            );
        }
        let selected_executor_ref = match self.selected_executor_route.as_ref() {
            Some(AdmittedExecutorRoute::RootExecutorChain { executor_ref })
            | Some(AdmittedExecutorRoute::DirectNativeExecutor { executor_ref, .. })
            | Some(AdmittedExecutorRoute::ManagedRuntimeForKind { executor_ref, .. })
            | Some(AdmittedExecutorRoute::RuntimeDescriptorExecutor { executor_ref, .. }) => {
                executor_ref
            }
            None => {
                bail!(
                    "resolved execution request has no typed executor route admitted for `{}`",
                    expected.canonical_ref
                )
            }
        };
        if request.executor_ref != *selected_executor_ref {
            bail!(
                "resolved execution request executor `{}` differs from admitted route `{selected_executor_ref}`",
                request.executor_ref
            );
        }
        Ok(())
    }

    /// Validate the sealed admission at the final persistence boundary against
    /// the already-loaded verified kind registry. The mutable item source is
    /// deliberately not re-resolved or re-read after admission.
    fn validate_for_persistence(&self) -> Result<()> {
        self.validate()?;
        self.require_fresh_qualification_attachment()?;
        self.ensure_matches_subject(
            self.request_engine(),
            &self.verified_subject,
            &self.thread_profile,
        )
    }
}

/// Sealed persistence identity for one recorded in-process service root.
/// The handler endpoint is admitted once; every other durable row field is
/// projected from the root admission.
#[derive(Debug, Clone)]
pub struct RecordedServiceAdmission {
    root: RootExecutionAdmission,
    executor_ref: String,
    parameters_digest: String,
    lifecycle_authority: ryeos_state::objects::ExecutionLifecycleAuthority,
}

impl RecordedServiceAdmission {
    pub fn new(
        root: RootExecutionAdmission,
        executor_ref: String,
        parameters: &Value,
    ) -> Result<Self> {
        root.validate()?;
        let lifecycle_authority =
            ryeos_state::objects::ExecutionLifecycleAuthority::DAEMON_NON_RECOVERABLE;
        if executor_ref.is_empty()
            || executor_ref.trim() != executor_ref
            || executor_ref.chars().any(char::is_control)
        {
            bail!(
                "recorded service executor endpoint must be non-empty, trimmed, and control-free"
            );
        }
        let verified_endpoint = crate::service_registry::extract_endpoint(
            &root.verified_subject.resolved.metadata.extra,
        )
        .context("extract recorded service endpoint from verified metadata")?;
        if executor_ref != verified_endpoint {
            bail!(
                "recorded service executor endpoint `{executor_ref}` does not match verified endpoint `{verified_endpoint}`"
            );
        }
        let canonical = root.verified_subject.resolved.canonical_ref.to_string();
        if canonical.is_empty()
            || root.verified_subject.resolved.kind
                != root.verified_subject.resolved.canonical_ref.kind
            || root.thread_profile.trim().is_empty()
        {
            bail!("recorded service admission has inconsistent canonical subject/profile");
        }
        Ok(Self {
            root,
            executor_ref,
            parameters_digest: ryeos_state::objects::canonical_value_digest(parameters)?,
            lifecycle_authority,
        })
    }

    /// Create parameters for a recorded service thread born as its own chain
    /// root (a direct service invocation).
    fn thread_create_params(&self, thread_id: String) -> Result<ThreadCreateParams> {
        let chain_root_id = thread_id.clone();
        self.create_params_in_chain(thread_id, chain_root_id, None)
    }

    /// Create parameters for a recorded service thread born inside its inline
    /// callback parent's chain. An inline in-process child is a thread in its
    /// parent's chain with the parent as upstream, exactly like an inline tool
    /// leaf; only the chain placement differs from a direct invocation.
    fn child_thread_create_params(
        &self,
        thread_id: String,
        parent: &ThreadDetail,
    ) -> Result<ThreadCreateParams> {
        self.create_params_in_chain(
            thread_id,
            parent.chain_root_id.clone(),
            Some(parent.thread_id.clone()),
        )
    }

    fn create_params_in_chain(
        &self,
        thread_id: String,
        chain_root_id: String,
        upstream_thread_id: Option<String>,
    ) -> Result<ThreadCreateParams> {
        if thread_id.is_empty()
            || thread_id.trim() != thread_id
            || thread_id.chars().any(char::is_control)
        {
            bail!("recorded service thread id must be non-empty, trimmed, and control-free");
        }
        let authority = self.root.project_authority().clone();
        Ok(ThreadCreateParams {
            run_owner: None,
            chain_root_id,
            thread_id,
            kind: self.root.thread_profile.clone(),
            item_ref: self
                .root
                .verified_subject
                .resolved
                .canonical_ref
                .to_string(),
            executor_ref: self.executor_ref.clone(),
            launch_mode: "wait".to_string(),
            current_site_id: self.root.plan_context.current_site_id.clone(),
            origin_site_id: self.root.plan_context.origin_site_id.clone(),
            upstream_thread_id,
            requested_by: Some(plan_principal_identifier(&self.root.plan_context).to_string()),
            project_root: authority.project_root_projection().map(PathBuf::from),
            base_project_snapshot_hash: authority
                .operational_snapshot_projection()
                .map(str::to_owned),
            project_authority: authority,
            usage_subject: self.root.usage_subject.clone(),
            usage_subject_asserted_by: self.root.usage_subject_asserted_by.clone(),
            captured_history_policy: None,
        })
    }
}

fn same_plan_context(left: &PlanContext, right: &PlanContext) -> bool {
    plan_context_mismatches(left, right).is_empty()
}

fn plan_context_mismatches(left: &PlanContext, right: &PlanContext) -> Vec<&'static str> {
    let mut mismatches = Vec::new();
    if left.requested_by != right.requested_by {
        mismatches.push("requested_by");
    }
    if left.project_context != right.project_context {
        mismatches.push("project_context");
    }
    if left.subject_resolution_authority != right.subject_resolution_authority {
        mismatches.push("subject_resolution_authority");
    }
    if left.current_site_id != right.current_site_id {
        mismatches.push("current_site_id");
    }
    if left.origin_site_id != right.origin_site_id {
        mismatches.push("origin_site_id");
    }
    if left.execution_hints != right.execution_hints {
        mismatches.push("execution_hints");
    }
    if left.scheduled_fire != right.scheduled_fire {
        mismatches.push("scheduled_fire");
    }
    if left.validate_only != right.validate_only {
        mismatches.push("validate_only");
    }
    mismatches
}

fn project_context_kind(context: &ProjectContext) -> &'static str {
    match context {
        ProjectContext::None => "none",
        ProjectContext::LocalPath { .. } => "local_path",
        ProjectContext::SnapshotHash { .. } => "snapshot_hash",
        ProjectContext::ProjectRef { .. } => "project_ref",
    }
}

fn plan_principal_identifier(context: &PlanContext) -> &str {
    match &context.requested_by {
        EffectivePrincipal::Local(principal) => &principal.fingerprint,
        EffectivePrincipal::Delegated(delegated) => &delegated.caller_fingerprint,
    }
}

/// Validate a canonical in-memory principal identifier without assuming an
/// authentication scheme. Execution and non-execution roots may be owned by
/// verified node fingerprints, daemon-minted session principals, or another
/// canonical scheme; none becomes a filesystem key at this boundary.
fn validate_principal_identifier(label: &str, principal: &str) -> Result<()> {
    if principal.is_empty() || principal.trim() != principal {
        bail!("{label} must be non-empty and trimmed");
    }
    if principal.chars().any(char::is_control) {
        bail!("{label} must not contain control characters");
    }
    let (prefix, subject) = principal
        .split_once(':')
        .ok_or_else(|| anyhow!("{label} must use a structured `<prefix>:<subject>` identifier"))?;
    let mut prefix_bytes = prefix.bytes();
    if !prefix_bytes
        .next()
        .is_some_and(|byte| byte.is_ascii_lowercase())
        || !prefix_bytes.all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-' | b'.')
        })
    {
        bail!("{label} has a non-canonical structured prefix");
    }
    if subject.is_empty() {
        bail!("{label} must include a non-empty subject after its prefix");
    }
    Ok(())
}

/// Sealed authority for daemon-owned roots which do not execute a kind
/// profile (for example an operator seat). It binds the final row to the exact
/// verified subject and captured policy; callers cannot pair a policy resolved
/// from one item with another `item_ref`.
#[derive(Debug, Clone)]
pub struct NonExecutionRootAdmission {
    request_engine: Arc<Engine>,
    verified_subject: VerifiedItem,
    plan_context: PlanContext,
    project_authority: ryeos_state::objects::ExecutionProjectAuthority,
    project_binding: Option<AdmittedProjectBinding>,
    thread_profile: String,
    resolved_history_policy: ResolvedThreadHistoryPolicy,
    captured_history_policy: ryeos_state::objects::CapturedThreadHistoryPolicy,
}

impl NonExecutionRootAdmission {
    pub fn verified_subject(&self) -> &VerifiedItem {
        &self.verified_subject
    }

    pub fn captured_history_policy(&self) -> &ryeos_state::objects::CapturedThreadHistoryPolicy {
        &self.captured_history_policy
    }

    pub fn thread_profile(&self) -> &str {
        &self.thread_profile
    }

    pub fn project_root(&self) -> Option<&Path> {
        if self.project_binding.is_some() {
            return self.project_authority.project_root_projection();
        }
        match &self.plan_context.project_context {
            ProjectContext::LocalPath { path } => Some(path.as_path()),
            ProjectContext::None
            | ProjectContext::SnapshotHash { .. }
            | ProjectContext::ProjectRef { .. } => None,
        }
    }

    pub fn project_authority(&self) -> &ryeos_state::objects::ExecutionProjectAuthority {
        &self.project_authority
    }

    fn validate(&self) -> Result<()> {
        validate_principal_identifier(
            "non-execution root planning principal",
            plan_principal_identifier(&self.plan_context),
        )?;
        self.project_authority.validate()?;
        if self.project_binding.is_none()
            && self.project_authority.project_root_projection() != self.project_root()
        {
            bail!("non-execution root project authority does not match its planning context");
        }
        if self.thread_profile.trim().is_empty()
            || self.thread_profile.trim() != self.thread_profile
        {
            bail!("non-execution root protocol profile must be non-empty and trimmed");
        }
        self.captured_history_policy.validate()?;
        if capture_thread_history_policy(&self.resolved_history_policy)?
            != self.captured_history_policy
        {
            bail!("non-execution root resolved and captured history policies differ");
        }
        let resolved = &self.verified_subject.resolved;
        let canonical = resolved.canonical_ref.to_string();
        if resolved.kind != resolved.canonical_ref.kind
            || self.captured_history_policy.canonical_item_ref != canonical
            || self.captured_history_policy.item_content_hash != resolved.content_hash
            || self.captured_history_policy.item_signer_fingerprint
                != verified_item_signer(&self.verified_subject)?
            || self.captured_history_policy.item_trust_class
                != capture_item_trust_class(self.verified_subject.trust_class)
        {
            bail!("non-execution root admission does not bind its verified subject");
        }
        Ok(())
    }

    /// Validate the sealed admission at the final persistence boundary against
    /// the already-loaded verified kind registry. The mutable item source is
    /// deliberately not re-resolved or re-read after admission.
    fn validate_for_persistence(&self) -> Result<()> {
        self.validate()?;
        if let Some(binding) = &self.project_binding {
            binding.validate_for(&self.request_engine, &self.plan_context)?;
            if binding.exact_authority() != &self.project_authority {
                bail!("non-execution root binding differs from its project authority");
            }
        }
        let admitted = &self.verified_subject.resolved;
        let current_schema_hash = self
            .request_engine
            .kinds
            .schema_content_hash(&admitted.kind)
            .ok_or_else(|| {
                anyhow!(
                    "non-execution root kind `{}` has no verified schema hash",
                    admitted.kind
                )
            })?;
        if current_schema_hash != self.captured_history_policy.kind_schema_content_hash {
            bail!(
                "kind schema for non-execution root `{}` changed after admission",
                admitted.canonical_ref
            );
        }
        Ok(())
    }
}

fn validate_resolution_signer_authority(
    node: &ryeos_engine::resolution::ResolvedAncestor,
) -> Result<()> {
    use ryeos_engine::resolution::TrustClass as ResolutionTrustClass;

    match (node.source_space, node.trust_class) {
        (ItemSpace::Node, _) | (_, ResolutionTrustClass::TrustedNode) => {
            bail!(
                "admitted general resolution node `{}` uses config-only node authority",
                node.resolved_ref
            );
        }
        (ItemSpace::Bundle, ResolutionTrustClass::TrustedBundle)
        | (ItemSpace::Project, ResolutionTrustClass::TrustedProject)
        | (ItemSpace::Bundle | ItemSpace::Project, ResolutionTrustClass::UntrustedProject) => {
            let signer = node.signer_fingerprint.as_deref().ok_or_else(|| {
                anyhow!(
                    "signed admitted resolution node `{}` has no signer fingerprint",
                    node.resolved_ref
                )
            })?;
            if let Err(error) = lillux::crypto::Fingerprint::parse(signer) {
                bail!(
                    "admitted resolution node `{}` has a non-canonical signer fingerprint: {error}",
                    node.resolved_ref
                );
            }
        }
        (ItemSpace::Bundle | ItemSpace::Project, ResolutionTrustClass::Unsigned) => {
            if node.signer_fingerprint.is_some() {
                bail!(
                    "unsigned admitted resolution node `{}` carries a signer fingerprint",
                    node.resolved_ref
                );
            }
        }
        (ItemSpace::Project, ResolutionTrustClass::TrustedBundle)
        | (ItemSpace::Bundle, ResolutionTrustClass::TrustedProject) => {
            bail!(
                "admitted resolution node `{}` has a trust class inconsistent with its source space",
                node.resolved_ref
            );
        }
    }
    Ok(())
}

fn verified_item_signer(verified: &VerifiedItem) -> Result<Option<String>> {
    let canonical = &verified.resolved.canonical_ref;
    match verified.trust_class {
        TrustClass::Unsigned => {
            if verified.signer.is_some() || verified.resolved.signature_header.is_some() {
                bail!(
                    "unsigned admitted subject `{canonical}` unexpectedly carries signed provenance"
                );
            }
            Ok(None)
        }
        TrustClass::Trusted | TrustClass::Untrusted => {
            let signer = verified.signer.as_ref().ok_or_else(|| {
                anyhow!("signed admitted subject `{canonical}` has no verified signer")
            })?;
            let header = verified.resolved.signature_header.as_ref().ok_or_else(|| {
                anyhow!("signed admitted subject `{canonical}` has no signature header")
            })?;
            if signer.0 != header.signer_fingerprint {
                bail!(
                    "signed admitted subject `{canonical}` has conflicting verified and header signers"
                );
            }
            // The signature authenticates the signature-stripped body. The
            // resolved `content_hash` binds the complete source file,
            // including its signature envelope, so those two digests are
            // intentionally different for every signed item.
            if header.content_hash != verified.resolved.raw_content_digest {
                bail!(
                    "signed admitted subject `{canonical}` has conflicting verified and header content hashes: header={}, verified_raw={}",
                    header.content_hash,
                    verified.resolved.raw_content_digest,
                );
            }
            Ok(Some(signer.0.clone()))
        }
    }
}

fn capture_item_trust_class(trust: TrustClass) -> ryeos_state::objects::CapturedItemTrustClass {
    match trust {
        TrustClass::Trusted => ryeos_state::objects::CapturedItemTrustClass::Trusted,
        TrustClass::Untrusted => ryeos_state::objects::CapturedItemTrustClass::Untrusted,
        TrustClass::Unsigned => ryeos_state::objects::CapturedItemTrustClass::Unsigned,
    }
}

/// Convert the engine launch contract into authoritative state wire data at
/// the app boundary. State intentionally has no dependency on engine types.
pub fn capture_thread_history_policy(
    policy: &ResolvedThreadHistoryPolicy,
) -> Result<ryeos_state::objects::CapturedThreadHistoryPolicy> {
    let captured = ryeos_state::objects::CapturedThreadHistoryPolicy {
        retention: match &policy.retention {
            ryeos_engine::history_policy::ThreadHistoryRetention::Durable => {
                ryeos_state::objects::ThreadHistoryRetention::Durable
            }
            ryeos_engine::history_policy::ThreadHistoryRetention::TerminalFor { seconds } => {
                ryeos_state::objects::ThreadHistoryRetention::TerminalFor { seconds: *seconds }
            }
        },
        canonical_item_ref: policy.canonical_item_ref.clone(),
        item_content_hash: policy.item_content_hash.clone(),
        item_signer_fingerprint: policy.item_signer_fingerprint.clone(),
        item_trust_class: match policy.item_trust_class {
            TrustClass::Trusted => ryeos_state::objects::CapturedItemTrustClass::Trusted,
            TrustClass::Untrusted => ryeos_state::objects::CapturedItemTrustClass::Untrusted,
            TrustClass::Unsigned => ryeos_state::objects::CapturedItemTrustClass::Unsigned,
        },
        kind_schema_content_hash: policy.kind_schema_content_hash.clone(),
        resolved_from: capture_policy_provenance(&policy.source)?,
    };
    captured.validate()?;
    Ok(captured)
}

fn capture_item_space(space: ItemSpace) -> Result<ryeos_state::objects::CapturedItemSpace> {
    Ok(match space {
        ItemSpace::Project => ryeos_state::objects::CapturedItemSpace::Project,
        ItemSpace::Bundle => ryeos_state::objects::CapturedItemSpace::Bundle,
        ItemSpace::Node => ryeos_state::objects::CapturedItemSpace::Node,
    })
}

fn capture_node_policy_provenance(
    provenance: &NodeHistoryPolicyProvenance,
) -> Result<ryeos_state::objects::CapturedNodeHistoryPolicyProvenance> {
    if provenance.path != Path::new(ryeos_engine::history_policy::NODE_HISTORY_POLICY_CONFIG) {
        bail!(
            "node history provenance path must be exactly `{}`",
            ryeos_engine::history_policy::NODE_HISTORY_POLICY_CONFIG
        );
    }
    Ok(ryeos_state::objects::CapturedNodeHistoryPolicyProvenance {
        path: provenance.path.clone(),
        space: capture_item_space(provenance.space)?,
        content_hash: provenance.content_hash.clone(),
        signer_fingerprint: provenance.signer_fingerprint.clone(),
    })
}

fn capture_effective_trust_class(
    trust: ResolutionTrustClass,
) -> Result<ryeos_state::objects::CapturedEffectiveTrustClass> {
    Ok(match trust {
        ResolutionTrustClass::TrustedBundle => {
            ryeos_state::objects::CapturedEffectiveTrustClass::TrustedBundle
        }
        ResolutionTrustClass::TrustedProject => {
            ryeos_state::objects::CapturedEffectiveTrustClass::TrustedProject
        }
        ResolutionTrustClass::TrustedNode => {
            bail!("node-local config trust cannot be captured as general item provenance")
        }
        ResolutionTrustClass::UntrustedProject => {
            ryeos_state::objects::CapturedEffectiveTrustClass::UntrustedProject
        }
        ResolutionTrustClass::Unsigned => {
            ryeos_state::objects::CapturedEffectiveTrustClass::Unsigned
        }
    })
}

fn capture_policy_provenance(
    provenance: &PolicyProvenance,
) -> Result<ryeos_state::objects::CapturedPolicyProvenance> {
    match provenance {
        PolicyProvenance::NodeDefault { node_policy } => Ok(
            ryeos_state::objects::CapturedPolicyProvenance::NodeDefault {
                node_policy: capture_node_policy_provenance(node_policy)?,
            },
        ),
        PolicyProvenance::ItemAuthored {
            composed_path,
            requested_seconds,
            effective_trust_class,
            minimum_clamp,
            node_policy,
        } => Ok(
            ryeos_state::objects::CapturedPolicyProvenance::ItemAuthored {
                composed_path: composed_path.clone(),
                requested_seconds: *requested_seconds,
                effective_trust_class: capture_effective_trust_class(*effective_trust_class)?,
                minimum_clamp: minimum_clamp.as_ref().map(|clamp| {
                    ryeos_state::objects::CapturedThreadHistoryMinimumClamp {
                        requested_seconds: clamp.requested_seconds,
                        minimum_seconds: clamp.minimum_seconds,
                    }
                }),
                node_policy: capture_node_policy_provenance(node_policy)?,
            },
        ),
    }
}

impl ThreadLifecycleService {
    pub fn new(
        state_store: Arc<StateStore>,
        engine: Arc<Engine>,
        kind_profiles: Arc<KindProfileRegistry>,
        _events: Arc<EventStoreService>,
        event_hub: Arc<ThreadEventHub>,
        current_site_id: &str,
    ) -> anyhow::Result<Self> {
        ryeos_node_runtime::identity::validate_canonical_site_id(current_site_id)
            .context("node identity produced a non-canonical site id")?;

        Self::new_with_site_id(
            state_store,
            engine,
            kind_profiles,
            _events,
            event_hub,
            current_site_id.to_owned(),
        )
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn new_for_test_with_site_id(
        state_store: Arc<StateStore>,
        engine: Arc<Engine>,
        kind_profiles: Arc<KindProfileRegistry>,
        events: Arc<EventStoreService>,
        event_hub: Arc<ThreadEventHub>,
        current_site_id: &str,
    ) -> anyhow::Result<Self> {
        ryeos_node_runtime::identity::validate_canonical_site_id(current_site_id)?;
        Self::new_with_site_id(
            state_store,
            engine,
            kind_profiles,
            events,
            event_hub,
            current_site_id.to_string(),
        )
    }

    fn new_with_site_id(
        state_store: Arc<StateStore>,
        engine: Arc<Engine>,
        kind_profiles: Arc<KindProfileRegistry>,
        events: Arc<EventStoreService>,
        event_hub: Arc<ThreadEventHub>,
        current_site_id: String,
    ) -> anyhow::Result<Self> {
        state_store.install_fenced_chain_kinds(kind_profiles.fenced_chain_kinds()?)?;
        Ok(Self {
            state_store,
            engine,
            kind_profiles,
            _events: events,
            event_hub,
            current_site_id,
            scheduler: std::sync::RwLock::new(SchedulerParticipantSlot::Available),
            retention: crate::retention_exclusion::RetentionCoordinator::new(),
            fenced_retirement_after: std::sync::Mutex::new(None),
            live_input: std::sync::RwLock::new(None),
        })
    }

    /// Wire the shared operator live-input queue. Called once after
    /// construction with the same `Arc` held by `AppState`, so finalization can
    /// close a thread's entry. Installed during composition.
    pub fn set_live_input_queue(&self, queue: Arc<crate::live_input_queue::LiveInputQueue>) {
        *self.live_input.write().unwrap() = Some(queue);
    }

    /// Close a thread's live-input entry at terminal, if a queue is wired.
    /// Clears any queued inputs and rejects future enqueues. No-op when unset.
    fn close_live_input(&self, thread_id: &str) {
        if let Some(queue) = self.live_input.read().unwrap().as_ref() {
            queue.close(thread_id);
        }
        // Whatever was queued and not judged has lost its staging: each such
        // act gets its one outcome now. A failure here is repeated by the
        // sweep at the next start, so it never fails the finalization.
        match self.state_store.get_thread(thread_id) {
            Ok(Some(thread)) => {
                if let Err(error) = crate::queued_acts::close_unjudged(
                    &self.state_store,
                    &thread.chain_root_id,
                    thread_id,
                ) {
                    tracing::warn!(thread_id, %error, "could not close the queued acts of a finished thread");
                }
            }
            Ok(None) => {}
            Err(error) => {
                tracing::warn!(thread_id, %error, "could not read a finished thread to close its queued acts");
            }
        }
    }

    /// Publish persisted lifecycle records to live subscribers after the
    /// state-store write succeeded (persistence-first). Records are published
    /// in their original (`chain_seq`) order, each to its OWN thread's lane —
    /// a continuation touches both the source (`thread_continued`) and
    /// successor (`thread_created`) threads, and the firehose lane must see
    /// them in persisted order, so no per-thread regrouping. The whole slice
    /// publishes under one hub-lock acquire so a concurrent same-thread append
    /// cannot interleave a later `chain_seq` between two of these records.
    /// No-op when empty.
    fn publish_records(&self, records: &[PersistedEventRecord]) {
        self.event_hub.publish_ordered(records);
    }

    pub(crate) fn scheduler_participant(
        &self,
    ) -> Option<Arc<dyn crate::scheduler_boundary::SchedulerParticipant>> {
        match &*self
            .scheduler
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
        {
            SchedulerParticipantSlot::Installed(participant) => Some(Arc::clone(participant)),
            SchedulerParticipantSlot::Available | SchedulerParticipantSlot::Withdrawn => None,
        }
    }

    pub(crate) fn install_scheduler_participant(
        &self,
        participant: Arc<dyn crate::scheduler_boundary::SchedulerParticipant>,
    ) -> Result<()> {
        let mut slot = self
            .scheduler
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match &*slot {
            SchedulerParticipantSlot::Available => {
                // Registered with the slot write, so an installed scheduler is
                // always counted by retention.
                self.retention
                    .register(Arc::clone(&participant).pin_source())?;
                *slot = SchedulerParticipantSlot::Installed(participant);
                Ok(())
            }
            SchedulerParticipantSlot::Installed(_) => {
                anyhow::bail!("scheduler participant already installed")
            }
            SchedulerParticipantSlot::Withdrawn => {
                anyhow::bail!("scheduler participant was withdrawn for finalization")
            }
        }
    }

    /// Withdraw the selected participant only after daemon work and admitted
    /// scheduler operations have drained, so the composition can transfer its
    /// closed native DB into finalization custody.
    pub fn take_scheduler_participant_for_shutdown(
        &self,
    ) -> Option<Arc<dyn crate::scheduler_boundary::SchedulerParticipant>> {
        self.retention.withdraw();
        let mut slot = self
            .scheduler
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match std::mem::replace(&mut *slot, SchedulerParticipantSlot::Withdrawn) {
            SchedulerParticipantSlot::Installed(participant) => Some(participant),
            SchedulerParticipantSlot::Available | SchedulerParticipantSlot::Withdrawn => None,
        }
    }

    pub fn retention(&self) -> &crate::retention_exclusion::RetentionCoordinator {
        &self.retention
    }

    pub fn kind_profiles(&self) -> &KindProfileRegistry {
        &self.kind_profiles
    }

    pub fn site_id(&self) -> &str {
        &self.current_site_id
    }

    #[tracing::instrument(
        level = "debug",
        name = "thread:create_root",
        skip(self, request),
        fields(
            kind = %request.kind,
            launch_mode = %request.launch_mode,
            item_ref = %request.item_ref,
        )
    )]
    pub fn create_root_thread_with_id(
        &self,
        thread_id: &str,
        request: &ResolvedExecutionRequest,
        project_authority: ryeos_state::objects::ExecutionProjectAuthority,
    ) -> Result<ThreadDetail> {
        self.create_root_thread_with_captured_generation(thread_id, request, project_authority)
    }

    /// Publish an admitted root against the exact immutable project generation
    /// captured before birth. The request retains its stable logical project
    /// context; the snapshot hash is separate execution/recovery authority.
    pub fn create_root_thread_with_captured_generation(
        &self,
        thread_id: &str,
        request: &ResolvedExecutionRequest,
        project_authority: ryeos_state::objects::ExecutionProjectAuthority,
    ) -> Result<ThreadDetail> {
        validate_kind(&request.kind, self.kind_profiles())?;
        validate_thread_id_format(thread_id)?;
        let admission = request.root_admission.as_ref().ok_or_else(|| {
            anyhow!(
                "new root `{thread_id}` has no admitted execution contract; continuation/existing-row history cannot be used for root creation"
            )
        })?;
        admission.validate_for_persistence()?;
        admission.ensure_matches_request(request)?;
        if &project_authority != admission.project_authority() {
            bail!("fresh root project authority does not exactly match its sealed admission");
        }
        let project_authority = admission.project_authority().clone();
        let owner = crate::project_owner::admitting_owner_in(
            &self.engine.trust_store,
            request.requested_by.as_deref(),
        )?;
        let thread_record = NewThreadRecord {
            thread_id: thread_id.to_string(),
            chain_root_id: thread_id.to_string(),
            kind: request.kind.clone(),
            item_ref: request.item_ref.clone(),
            executor_ref: request.executor_ref.clone(),
            launch_mode: request.launch_mode.clone(),
            current_site_id: request.current_site_id.clone(),
            origin_site_id: request.origin_site_id.clone(),
            upstream_thread_id: None,
            requested_by: request.requested_by.clone(),
            backend_kind: None,
            project_root: project_authority
                .project_root_projection()
                .map(PathBuf::from),
            base_project_snapshot_hash: project_authority
                .operational_snapshot_projection()
                .map(str::to_owned),
            project_authority,
            usage_subject: request.usage_subject.clone(),
            usage_subject_asserted_by: request.usage_subject_asserted_by.clone(),
            captured_history_policy: Some(admission.captured_history_policy.clone()),
            owner,
        };

        let publication = self
            .state_store
            .create_admitted_root_thread(&thread_record)?;
        self.publish_records(&publication.persisted);
        Ok(publication.successor)
    }

    /// Managed-launch root creation with an authoritative initial event set.
    /// Publishes only after the root snapshot and all events commit together.
    pub fn create_root_thread_with_events(
        &self,
        thread_id: &str,
        request: &ResolvedExecutionRequest,
        project_authority: ryeos_state::objects::ExecutionProjectAuthority,
        initial_events: Vec<NewEventRecord>,
    ) -> Result<ThreadDetail> {
        self.create_root_thread_with_events_and_launch_metadata(
            thread_id,
            request,
            project_authority,
            initial_events,
            None,
        )
    }

    /// The record of a managed root, checked against its sealed admission.
    fn managed_root_record(
        &self,
        thread_id: &str,
        request: &ResolvedExecutionRequest,
        project_authority: ryeos_state::objects::ExecutionProjectAuthority,
        launch_metadata: Option<&crate::launch_metadata::RuntimeLaunchMetadata>,
    ) -> Result<NewThreadRecord> {
        validate_kind(&request.kind, self.kind_profiles())?;
        validate_thread_id_format(thread_id)?;
        let admission = request.root_admission.as_ref().ok_or_else(|| {
            anyhow!("managed root `{thread_id}` has no admitted execution contract")
        })?;
        admission.validate_for_persistence()?;
        admission.ensure_matches_request(request)?;
        if &project_authority != admission.project_authority() {
            bail!("managed root project authority does not exactly match its sealed admission");
        }
        let project_authority = admission.project_authority().clone();
        Ok(NewThreadRecord {
            thread_id: thread_id.to_string(),
            chain_root_id: thread_id.to_string(),
            kind: request.kind.clone(),
            item_ref: request.item_ref.clone(),
            executor_ref: request.executor_ref.clone(),
            launch_mode: request.launch_mode.clone(),
            current_site_id: request.current_site_id.clone(),
            origin_site_id: request.origin_site_id.clone(),
            upstream_thread_id: None,
            requested_by: request.requested_by.clone(),
            backend_kind: launch_metadata.and_then(|metadata| metadata.launch_driver),
            project_root: project_authority
                .project_root_projection()
                .map(PathBuf::from),
            base_project_snapshot_hash: project_authority
                .operational_snapshot_projection()
                .map(str::to_owned),
            project_authority,
            usage_subject: request.usage_subject.clone(),
            usage_subject_asserted_by: request.usage_subject_asserted_by.clone(),
            captured_history_policy: Some(admission.captured_history_policy.clone()),
            owner: match &request.run_owner {
                Some(owner) => Some(owner.clone()),
                None => self.root_owner(request.requested_by.as_deref())?,
            },
        })
    }

    /// Managed-launch root creation with its durable resume identity prepared
    /// before the authoritative root commit is published.
    pub fn create_root_thread_with_events_and_launch_metadata(
        &self,
        thread_id: &str,
        request: &ResolvedExecutionRequest,
        project_authority: ryeos_state::objects::ExecutionProjectAuthority,
        initial_events: Vec<NewEventRecord>,
        launch_metadata: Option<&crate::launch_metadata::RuntimeLaunchMetadata>,
    ) -> Result<ThreadDetail> {
        let thread_record =
            self.managed_root_record(thread_id, request, project_authority, launch_metadata)?;
        let publication = self
            .state_store
            .create_root_thread_with_events_and_launch_metadata(
                &thread_record,
                initial_events,
                launch_metadata,
            )?;
        self.publish_records(&publication.persisted);
        Ok(publication.successor)
    }

    /// Admit one cross-chain child of a running parent: its managed-root birth
    /// (when `birth` is given; absent on a re-drive whose row exists), its link
    /// and the parent's signed lineage event, in one store critical section.
    /// `None` means the parent could not admit a child and nothing was written.
    #[allow(clippy::too_many_arguments)]
    pub fn admit_child_with_lineage(
        &self,
        parent_chain_root_id: &str,
        parent_thread_id: &str,
        child_thread_id: &str,
        birth: Option<ManagedChildBirth<'_>>,
        relation: &str,
        cancel_on_parent_end: bool,
        lineage_payload: Value,
    ) -> Result<Option<AdmittedChild>> {
        self.admit_with_lineage(
            parent_chain_root_id,
            parent_thread_id,
            child_thread_id,
            birth,
            relation,
            cancel_on_parent_end,
            lineage_payload,
            None,
        )
    }

    /// Admit the child a runtime's `runtime.dispatch_action` callback reserved:
    /// its birth, its link and the lineage event, all under the operation's
    /// first caller read from the retained action intent. `None` means the first
    /// caller could not admit a child: nothing was written, and the
    /// reservation records [`PARENT_CANNOT_ADMIT_CHILD`] in the same store
    /// hold, so it is never born. A replay from a later thread of the chain
    /// meets this refusal: that thread exists only once the first caller has
    /// continued.
    pub fn admit_dispatch_child(
        &self,
        child_thread_id: &str,
        birth: ManagedChildBirth<'_>,
        cancel_on_parent_end: bool,
    ) -> Result<Option<AdmittedChild>> {
        let intent = self
            .state_store
            .get_runtime_action_intent_by_child(child_thread_id)?
            .ok_or_else(|| {
                anyhow!("dispatched child {child_thread_id} has no retained action intent")
            })?;
        let parent_thread_id = intent.first_caller_thread_id.as_str();
        // A child born here has no earlier link, so its relation is the one
        // this admission records.
        let mut payload = json!({
            "child_thread_id": child_thread_id,
            "item_id": birth.request.item_ref,
            "operation_id": intent.operation_id,
            "spawn_reason": "dispatch",
        });
        if cancel_on_parent_end {
            payload["cancel_on_parent_end"] = json!(true);
        }
        self.admit_with_lineage(
            &intent.chain_root_id,
            parent_thread_id,
            child_thread_id,
            Some(birth),
            "dispatch",
            cancel_on_parent_end,
            payload,
            Some((intent.operation_id.as_str(), PARENT_CANNOT_ADMIT_CHILD)),
        )
    }

    /// Admit a child the parent's callback declares a hook's own dispatch: its
    /// row and its link in one store critical section, after the same check
    /// that the parent can admit a child, and no lineage event, because no
    /// caller authors one for a hook. `None` means the parent could not admit
    /// a child and nothing was written. A parent that does not exist admits
    /// nothing.
    pub fn admit_hook_child(
        &self,
        parent_thread_id: &str,
        child_thread_id: &str,
        birth: ManagedChildBirth<'_>,
        cancel_on_parent_end: bool,
    ) -> Result<Option<AdmittedChild>> {
        let Some(parent) = self.state_store.get_thread(parent_thread_id)? else {
            return Ok(None);
        };
        let record = self.managed_root_record(
            child_thread_id,
            birth.request,
            birth.project_authority.clone(),
            birth.launch_metadata,
        )?;
        match self.state_store.admit_link_only_child(
            &parent.chain_root_id,
            parent_thread_id,
            child_thread_id,
            crate::state_store::ChildBirth {
                thread: &record,
                initial_events: birth.initial_events,
                launch_metadata: birth.launch_metadata,
            },
            "dispatch",
            cancel_on_parent_end,
        )? {
            crate::state_store::ChildAdmission::ParentSettled => Ok(None),
            crate::state_store::ChildAdmission::Admitted {
                birth,
                inherited_stop,
                lineage,
                ..
            } => {
                if let Some(birth) = &birth {
                    self.publish_records(&birth.persisted);
                }
                Ok(Some(AdmittedChild {
                    inherited_stop,
                    lineage,
                }))
            }
        }
    }

    /// Admit the child a runtime's `runtime.dispatch_action` callback
    /// reserved when it runs as a member of its parent's chain: its row, its
    /// link and the parent's lineage event, in one store critical section,
    /// under the operation's first caller read from the retained action
    /// intent. `None` means the parent could not admit a child and nothing was
    /// written. A child with no retained intent has no caller to author its
    /// event and is refused before anything is written.
    pub fn admit_dispatch_chain_child(
        &self,
        params: &ThreadCreateParams,
        cancel_on_parent_end: bool,
    ) -> Result<Option<AdmittedChild>> {
        if params.thread_id == params.chain_root_id {
            bail!(
                "chain child `{}` must not be its chain's root",
                params.thread_id
            );
        }
        if params.captured_history_policy.is_some() {
            bail!("non-root threads cannot carry a captured history policy");
        }
        let record = self.new_thread_record(params)?;
        let Some(intent) = self
            .state_store
            .get_runtime_action_intent_by_child(&params.thread_id)?
        else {
            bail!(
                "{CHILD_LINEAGE_UNRECORDABLE}: child {} has upstream {:?} but no runtime action intent, so no signed parent event can record it",
                params.thread_id,
                params.upstream_thread_id
            );
        };
        let parent_thread_id = intent.first_caller_thread_id.as_str();
        if params.upstream_thread_id.as_deref() != Some(parent_thread_id) {
            bail!(
                "child {} names upstream {:?}, not its operation's first caller {parent_thread_id}",
                params.thread_id,
                params.upstream_thread_id
            );
        }
        let mut payload = json!({
            "child_thread_id": params.thread_id,
            "item_id": params.item_ref,
            "operation_id": intent.operation_id,
            "spawn_reason": "dispatch",
        });
        if cancel_on_parent_end {
            payload["cancel_on_parent_end"] = json!(true);
        }
        match self.state_store.admit_chain_member_with_lineage(
            &record,
            parent_thread_id,
            "dispatch",
            cancel_on_parent_end,
            payload,
        )? {
            crate::state_store::ChildAdmission::ParentSettled => Ok(None),
            crate::state_store::ChildAdmission::Admitted {
                member_persisted,
                inherited_stop,
                lineage,
                persisted,
                ..
            } => {
                self.publish_records(&member_persisted);
                self.publish_records(&persisted);
                Ok(Some(AdmittedChild {
                    inherited_stop,
                    lineage,
                }))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn admit_with_lineage(
        &self,
        parent_chain_root_id: &str,
        parent_thread_id: &str,
        child_thread_id: &str,
        birth: Option<ManagedChildBirth<'_>>,
        relation: &str,
        cancel_on_parent_end: bool,
        lineage_payload: Value,
        birth_refusal: Option<(&str, &str)>,
    ) -> Result<Option<AdmittedChild>> {
        let record = match &birth {
            Some(birth) => Some(self.managed_root_record(
                child_thread_id,
                birth.request,
                birth.project_authority.clone(),
                birth.launch_metadata,
            )?),
            None => None,
        };
        let store_birth = match (birth, record.as_ref()) {
            (Some(birth), Some(thread)) => Some(crate::state_store::ChildBirth {
                thread,
                initial_events: birth.initial_events,
                launch_metadata: birth.launch_metadata,
            }),
            _ => None,
        };
        match self.state_store.admit_child_with_lineage(
            parent_chain_root_id,
            parent_thread_id,
            child_thread_id,
            store_birth,
            relation,
            cancel_on_parent_end,
            lineage_payload,
            birth_refusal,
        )? {
            crate::state_store::ChildAdmission::ParentSettled => Ok(None),
            crate::state_store::ChildAdmission::Admitted {
                birth,
                inherited_stop,
                lineage,
                persisted,
                ..
            } => {
                if let Some(birth) = &birth {
                    self.publish_records(&birth.persisted);
                }
                self.publish_records(&persisted);
                Ok(Some(AdmittedChild {
                    inherited_stop,
                    lineage,
                }))
            }
        }
    }

    /// Create a chain successor for `source_thread_id` with a pre-minted id and
    /// a launch-ready `request`, then return it. Mirrors
    /// `create_root_thread_with_id` but braids onto the source's chain: the
    /// successor inherits `chain_root_id` and links via `upstream_thread_id`,
    /// and the source records the handoff transactionally (a `thread_continued`
    /// event; the source is settled to `continued` only when it was still
    /// running). The operator follow-up path runs this so lineage is
    /// daemon-persisted at spawn, independent of whether the runtime rehydrates.
    #[tracing::instrument(
        level = "debug",
        name = "thread:create_continuation",
        skip(self, request),
        fields(
            thread_id = %successor_thread_id,
            source_thread_id = %source_thread_id,
            item_ref = %request.item_ref,
        )
    )]
    pub fn create_continuation_with_id(
        &self,
        successor_thread_id: &str,
        source_thread_id: &str,
        request: &ResolvedExecutionRequest,
        reason: Option<&str>,
        initial_events: Vec<NewEventRecord>,
    ) -> Result<ThreadDetail> {
        self.create_continuation_with_id_and_launch_metadata(
            successor_thread_id,
            source_thread_id,
            request,
            reason,
            initial_events,
            None,
        )
    }

    pub fn create_continuation_with_id_and_launch_metadata(
        &self,
        successor_thread_id: &str,
        source_thread_id: &str,
        request: &ResolvedExecutionRequest,
        reason: Option<&str>,
        initial_events: Vec<NewEventRecord>,
        launch_metadata: Option<&crate::launch_metadata::RuntimeLaunchMetadata>,
    ) -> Result<ThreadDetail> {
        validate_kind(&request.kind, self.kind_profiles())?;
        validate_thread_id_format(successor_thread_id)?;

        let source = self
            .get_thread(source_thread_id)?
            .ok_or_else(|| anyhow!("continuation source thread not found: {source_thread_id}"))?;

        let profile = self.kind_profiles().get(&source.kind);
        if !profile.is_some_and(|p| p.supports_continuation) {
            bail!("continuation is not supported for kind '{}'", source.kind);
        }
        let project_authority = launch_metadata
            .and_then(|metadata| metadata.resume_context.as_ref())
            .map(|resume| resume.project_authority.clone())
            .or_else(|| source.project_authority.clone())
            .ok_or_else(|| {
                anyhow!(
                    "continuation source {} has no sealed project authority",
                    source.thread_id
                )
            })?;

        let successor_record = NewThreadRecord {
            thread_id: successor_thread_id.to_string(),
            chain_root_id: source.chain_root_id.clone(),
            kind: request.kind.clone(),
            item_ref: request.item_ref.clone(),
            executor_ref: request.executor_ref.clone(),
            launch_mode: request.launch_mode.clone(),
            current_site_id: request.current_site_id.clone(),
            origin_site_id: request.origin_site_id.clone(),
            upstream_thread_id: Some(source.thread_id.clone()),
            requested_by: request.requested_by.clone(),
            backend_kind: launch_metadata.and_then(|metadata| metadata.launch_driver),
            project_root: project_authority
                .project_root_projection()
                .map(PathBuf::from),
            base_project_snapshot_hash: project_authority
                .operational_snapshot_projection()
                .map(str::to_owned),
            project_authority,
            usage_subject: request.usage_subject.clone(),
            usage_subject_asserted_by: request.usage_subject_asserted_by.clone(),
            captured_history_policy: None,
            owner: None,
        };

        let publication = self.state_store.create_continuation_admitted(
            &successor_record,
            &source.thread_id,
            &source.chain_root_id,
            reason,
            initial_events,
            launch_metadata,
        )?;
        self.publish_records(&publication.persisted);
        Ok(publication.successor)
    }

    /// Operator follow-up continuation, idempotent by request fingerprint.
    ///
    /// The lifecycle-layer wrapper over `StateStore::create_or_get_continuation_admitted`:
    /// it enforces the source-kind `supports_continuation` policy (which the raw
    /// state-store method cannot, having no kind registry), drives the chain root
    /// from the source (never trusting the caller), publishes the persisted events
    /// for a freshly created successor, and returns handler-friendly
    /// `ThreadDetail`s. Same-fingerprint double-submits return `Existing`; a
    /// different fingerprint onto an already-continued source is `Conflict`.
    ///
    /// `transition` is the operator transition the caller commits: a plain
    /// follow-up, or a rebind naming the ref bindings it replaces. The state
    /// boundary selects its capsule comparison from it.
    pub fn create_or_get_operator_continuation(
        &self,
        successor: &NewThreadRecord,
        source_thread_id: &str,
        reason: Option<&str>,
        request_fingerprint: &str,
        launch_metadata: &crate::launch_metadata::RuntimeLaunchMetadata,
        transition: crate::launch_metadata::ContinuationAuthorityTransitionKind,
        initial_events: Vec<NewEventRecord>,
    ) -> Result<OperatorContinuation> {
        validate_kind(&successor.kind, self.kind_profiles())?;

        let source = self
            .get_thread(source_thread_id)?
            .ok_or_else(|| anyhow!("continuation source thread not found: {source_thread_id}"))?;

        // OPERATOR follow-up gate: the source kind must accept operator input,
        // not merely support (machine) continuation. A graph self-continues by
        // machine only, so it is refused here even though it IS continuable.
        if !self.supports_operator_followup_for_thread(&source.kind, source_thread_id)? {
            bail!(
                "operator follow-up is not supported for kind '{}'",
                source.kind
            );
        }

        // An operator follow-up braids onto a SETTLED turn (completed/failed) and
        // PRESERVES that status. Reject any other source here so this wrapper
        // cannot mint an illegal operator continuation: on a running source the
        // store would settle it to `continued` with an operator fingerprint, which
        // reconcile would then misclassify as a machine continuation.
        if source.status != ryeos_state::objects::ThreadStatus::Completed.as_str()
            && source.status != ryeos_state::objects::ThreadStatus::Failed.as_str()
        {
            bail!(
                "operator continuation requires a completed or failed source; \
                 thread '{source_thread_id}' is '{}'",
                source.status
            );
        }

        // An operator successor MUST carry a launch context — without it the row is
        // unrelaunchable (a stranded `created` thread reconcile/resubmit cannot
        // recover). The wrapper requires it; the raw state-store method's `Option`
        // is for the machine/test paths that seed metadata elsewhere.
        let outcome = self.state_store.create_or_get_continuation_admitted(
            successor,
            &source.thread_id,
            &source.chain_root_id,
            reason,
            request_fingerprint,
            Some(launch_metadata),
            transition,
            initial_events,
        )?;

        match outcome {
            crate::state_store::ContinuationOutcome::Created {
                persisted,
                successor,
            } => {
                self.publish_records(&persisted);
                Ok(OperatorContinuation::Created(*successor))
            }
            crate::state_store::ContinuationOutcome::Existing {
                successor_thread_id,
            } => {
                let detail = self.get_thread(&successor_thread_id)?.ok_or_else(|| {
                    anyhow!("existing continuation successor missing: {successor_thread_id}")
                })?;
                Ok(OperatorContinuation::Existing(detail))
            }
            crate::state_store::ContinuationOutcome::Conflict {
                successor_thread_id,
            } => {
                let detail = self.get_thread(&successor_thread_id)?.ok_or_else(|| {
                    anyhow!("conflicting continuation successor missing: {successor_thread_id}")
                })?;
                Ok(OperatorContinuation::Conflict(detail))
            }
        }
    }

    #[tracing::instrument(
        level = "debug",
        name = "thread:create",
        skip(self, params),
        fields(
            thread_id = %params.thread_id,
            chain_root_id = %params.chain_root_id,
            kind = %params.kind,
            launch_mode = %params.launch_mode,
        )
    )]
    pub fn create_thread(&self, params: &ThreadCreateParams) -> Result<ThreadDetail> {
        if params.thread_id == params.chain_root_id {
            bail!(
                "root `{}` must be created through an admitted execution or explicit non-execution root boundary",
                params.thread_id
            );
        }
        if params.captured_history_policy.is_some() {
            bail!("non-root threads cannot carry a captured history policy");
        }
        self.persist_thread(params)
    }

    fn new_thread_record(&self, params: &ThreadCreateParams) -> Result<NewThreadRecord> {
        validate_kind(&params.kind, self.kind_profiles())?;
        validate_launch_mode(&params.launch_mode)?;

        Ok(NewThreadRecord {
            thread_id: params.thread_id.clone(),
            chain_root_id: params.chain_root_id.clone(),
            kind: params.kind.clone(),
            item_ref: params.item_ref.clone(),
            executor_ref: params.executor_ref.clone(),
            launch_mode: params.launch_mode.clone(),
            current_site_id: params.current_site_id.clone(),
            origin_site_id: params.origin_site_id.clone(),
            upstream_thread_id: params.upstream_thread_id.clone(),
            requested_by: params.requested_by.clone(),
            backend_kind: None,
            project_root: params.project_root.clone(),
            project_authority: params.project_authority.clone(),
            base_project_snapshot_hash: params.base_project_snapshot_hash.clone(),
            usage_subject: params.usage_subject.clone(),
            usage_subject_asserted_by: params.usage_subject_asserted_by.clone(),
            captured_history_policy: if params.thread_id == params.chain_root_id {
                params.captured_history_policy.clone()
            } else {
                None
            },
            // A root carries its owner; every other thread of the chain is
            // owned through its root.
            owner: if params.thread_id == params.chain_root_id {
                match &params.run_owner {
                    Some(owner) => Some(owner.clone()),
                    None => self.root_owner(params.requested_by.as_deref())?,
                }
            } else {
                None
            },
        })
    }

    /// The identity a new root is owned by: the one its requesting key acts
    /// for on this node. When the node cannot resolve owners at all
    /// (`owner_resolution_unavailable`) or its succession records are damaged
    /// (`owner_chain_corrupt`), the admission is refused with that typed 503
    /// and nothing is stored: a root is never saved ownerless because the
    /// lookup failed. A key the registry refuses for any other cause (not
    /// active, not a key) leaves the root unowned, and an unowned thread is
    /// read by no caller.
    fn root_owner(
        &self,
        requested_by: Option<&str>,
    ) -> Result<Option<ryeos_state::principal_id::PrincipalId>> {
        root_owner_in(&self.engine.trust_store, requested_by)
    }

    fn persist_thread(&self, params: &ThreadCreateParams) -> Result<ThreadDetail> {
        let thread_record = self.new_thread_record(params)?;

        if params.thread_id == params.chain_root_id {
            let publication = self
                .state_store
                .create_admitted_root_thread(&thread_record)?;
            self.publish_records(&publication.persisted);
            return Ok(publication.successor);
        }

        let persisted = self
            .state_store
            .create_child_thread_admitted(&thread_record)?;
        self.publish_records(&persisted);

        self.get_thread(&params.thread_id)?
            .ok_or_else(|| anyhow!("created thread missing from database: {}", params.thread_id))
    }

    fn validate_root_create_shape(&self, params: &ThreadCreateParams) -> Result<()> {
        if params.thread_id != params.chain_root_id {
            bail!(
                "root creation requires thread_id == chain_root_id ({} != {})",
                params.thread_id,
                params.chain_root_id
            );
        }
        if params.upstream_thread_id.is_some() {
            bail!("root creation cannot carry an upstream_thread_id");
        }
        Ok(())
    }

    /// Atomically publish a recorded in-process service root as running with
    /// its current launch driver installed before the authoritative chain
    /// becomes visible.
    pub fn create_recorded_service_root(
        &self,
        thread_id: &str,
        admission: &RecordedServiceAdmission,
        launch_metadata: &crate::launch_metadata::RuntimeLaunchMetadata,
        owner: &crate::state_store::InProcessHandlerControl,
    ) -> Result<()> {
        validate_recorded_service_launch(admission, launch_metadata)?;
        let params = admission.thread_create_params(thread_id.to_string())?;
        let admitted = self.admitted_root_create_params(&params, &admission.root)?;
        let persisted = self
            .state_store
            .create_in_process_root_with_events_and_launch_metadata(
                &NewThreadRecord {
                    owner: self.root_owner(admitted.requested_by.as_deref())?,
                    ..recorded_service_thread_record(&admitted, launch_metadata)
                },
                recorded_service_birth_events(admission, &admitted.item_ref),
                launch_metadata,
                owner,
            )?;
        self.publish_records(&persisted);
        Ok(())
    }

    /// Publish a recorded in-process service child of an inline callback
    /// parent. An inline in-process child is a thread in its parent's chain
    /// with the parent as upstream, exactly like an inline tool leaf: it is
    /// born running with the in-process launch driver installed, then linked
    /// to its parent with the `dispatch` relation so lineage readers and the
    /// stop cascade see it as an ordinary child. The returned stop intent is
    /// the parent's already-durable stop, inherited by the newborn child; the
    /// caller settles the child before any handler effect.
    pub fn create_recorded_service_child(
        &self,
        parent: &ThreadDetail,
        thread_id: &str,
        admission: &RecordedServiceAdmission,
        launch_metadata: &crate::launch_metadata::RuntimeLaunchMetadata,
        owner: &crate::state_store::InProcessHandlerControl,
    ) -> Result<Option<crate::state_store::StopIntent>> {
        validate_recorded_service_launch(admission, launch_metadata)?;
        let params = admission.child_thread_create_params(thread_id.to_string(), parent)?;
        let admitted =
            self.admitted_inline_child_create_params(&params, &admission.root, parent)?;
        let lineage =
            self.recorded_service_child_lineage(&parent.thread_id, thread_id, &admitted.item_ref)?;
        let (persisted, unspawned) = self.publish_recorded_service_child_birth(
            &recorded_service_thread_record(&admitted, launch_metadata),
            recorded_service_birth_events(admission, &admitted.item_ref),
            launch_metadata,
            owner,
            lineage,
        )?;
        self.publish_records(&persisted);
        self.state_store.link_unspawned_in_process_child(unspawned)
    }

    /// The parent's `child_thread_spawned` payload for an in-process child.
    /// The callback reserved this child's action intent before its birth and
    /// the birth writes the event from it in the same hold, so a child with no
    /// intent has no author for the event and is refused, as is one reserved
    /// by a thread other than its parent. Nothing is written either way.
    fn recorded_service_child_lineage(
        &self,
        parent_thread_id: &str,
        thread_id: &str,
        item_ref: &str,
    ) -> Result<Value> {
        let intent = self
            .state_store
            .get_runtime_action_intent_by_child(thread_id)?
            .ok_or_else(|| {
                anyhow!(
                    "{CHILD_LINEAGE_UNRECORDABLE}: in-process child {thread_id} has no retained \
                     action intent, so no signed parent event can record it"
                )
            })?;
        if intent.first_caller_thread_id != parent_thread_id {
            bail!(
                "in-process child {thread_id} was reserved by {}, not by its parent {parent_thread_id}",
                intent.first_caller_thread_id
            );
        }
        Ok(json!({
            "child_thread_id": thread_id,
            "item_id": item_ref,
            "operation_id": intent.operation_id,
            "spawn_reason": crate::state_store::DISPATCH_CHILD_RELATION,
        }))
    }

    /// The in-process child birth is one store commit: the child's
    /// `thread_created` and `thread_started` events appended to the parent's
    /// chain with the in-process launch driver reserved and the registered
    /// owner's birth proof marked, the same shape the root birth commits for
    /// a direct invocation.
    fn publish_recorded_service_child_birth(
        &self,
        thread_record: &NewThreadRecord,
        initial_events: Vec<NewEventRecord>,
        launch_metadata: &crate::launch_metadata::RuntimeLaunchMetadata,
        owner: &crate::state_store::InProcessHandlerControl,
        lineage: Value,
    ) -> Result<(
        Vec<PersistedEventRecord>,
        crate::state_store::UnspawnedInProcessChild,
    )> {
        if owner.has_committed_birth() {
            bail!(
                "in-process owner of `{}` already committed a birth",
                thread_record.thread_id
            );
        }
        self.state_store
            .create_in_process_child_with_events_and_launch_metadata(
                thread_record,
                initial_events,
                launch_metadata,
                owner,
                lineage,
            )
    }

    /// Read the canonical parameters digest committed atomically with a
    /// recorded in-process service thread. The thread's first two events are
    /// a closed birth record whether the thread is its own chain root or an
    /// inline child in its parent's chain, so this never scans a long-lived
    /// chain or exposes the admitted parameter values.
    pub fn recorded_service_parameters_digest(&self, thread_id: &str) -> Result<String> {
        let chain_root_id = self
            .state_store
            .in_process_handler_chain_root_id(thread_id)?;
        let page =
            self.state_store
                .replay_events(&chain_root_id, Some(thread_id), None, 2, 32 * 1024)?;
        if page.events.len() != 2
            || page.events[0].event_type != ryeos_state::event_types::THREAD_CREATED
            || page.events[1].event_type != ryeos_state::event_types::THREAD_STARTED
            || page.events[0].thread_seq != 1
            || page.events[1].thread_seq != 2
            || page.events[1].payload.as_object().map(|value| value.len()) != Some(2)
            || page.events[1].payload.get("schema").and_then(Value::as_u64)
                != Some(RECORDED_SERVICE_ADMISSION_SCHEMA)
        {
            bail!("recorded service thread has no exact current parameter testimony");
        }
        let digest = page.events[1]
            .payload
            .get(RECORDED_SERVICE_PARAMETERS_DIGEST_FIELD)
            .and_then(Value::as_str)
            .context("recorded service thread omitted admitted parameter digest")?;
        if !lillux::valid_hash(digest) {
            bail!("recorded service thread admitted parameter digest is invalid");
        }
        Ok(digest.to_owned())
    }

    fn admitted_root_create_params(
        &self,
        params: &ThreadCreateParams,
        admission: &RootExecutionAdmission,
    ) -> Result<ThreadCreateParams> {
        self.validate_root_create_shape(params)?;
        validate_admitted_execution_create_params(params, admission)?;
        let mut admitted = params.clone();
        admitted.captured_history_policy = Some(admission.captured_history_policy.clone());
        Ok(admitted)
    }

    /// Admit create parameters for an inline in-process child: the same sealed
    /// admission equalities as a root, placed in the parent's chain with the
    /// parent as upstream. Chain members carry no captured history policy; the
    /// chain root's policy governs the whole chain.
    fn admitted_inline_child_create_params(
        &self,
        params: &ThreadCreateParams,
        admission: &RootExecutionAdmission,
        parent: &ThreadDetail,
    ) -> Result<ThreadCreateParams> {
        if params.thread_id == params.chain_root_id
            || params.chain_root_id != parent.chain_root_id
            || params.upstream_thread_id.as_deref() != Some(parent.thread_id.as_str())
        {
            bail!(
                "inline in-process child `{}` must be placed in parent `{}` chain `{}`",
                params.thread_id,
                parent.thread_id,
                parent.chain_root_id
            );
        }
        if params.thread_id == parent.thread_id {
            bail!("inline in-process child cannot reuse its parent's thread id");
        }
        validate_admitted_execution_create_params(params, admission)?;
        Ok(params.clone())
    }
}

/// The sealed admission equalities every admitted execution thread satisfies
/// at persistence, whether it is born as a chain root or as an inline child.
fn validate_admitted_execution_create_params(
    params: &ThreadCreateParams,
    admission: &RootExecutionAdmission,
) -> Result<()> {
    admission.validate_for_persistence()?;
    let admitted_ref = admission
        .verified_subject
        .resolved
        .canonical_ref
        .to_string();
    if params.item_ref != admitted_ref {
        bail!(
            "admitted thread item_ref `{}` does not match admitted subject `{admitted_ref}`",
            params.item_ref
        );
    }
    if params.kind != admission.thread_profile {
        bail!(
            "admitted thread profile `{}` does not match admitted profile `{}` for `{admitted_ref}`",
            params.kind,
            admission.thread_profile
        );
    }
    if params.current_site_id != admission.plan_context.current_site_id
        || params.origin_site_id != admission.plan_context.origin_site_id
    {
        bail!("admitted thread site identity does not match the sealed planning authority");
    }
    if params.requested_by.as_deref() != Some(plan_principal_identifier(&admission.plan_context)) {
        bail!("admitted thread principal does not match the sealed planning authority");
    }
    if &params.project_authority != admission.project_authority() {
        bail!(
            "admitted thread project authority does not exactly match the sealed admission authority"
        );
    }
    if params.project_root.as_deref() != admission.project_root() {
        bail!("admitted thread project path is not the exact admitted authority projection");
    }
    if params.base_project_snapshot_hash.as_deref() != admission.base_project_snapshot_hash() {
        bail!("admitted thread base snapshot is not the exact admitted authority projection");
    }
    if params.usage_subject != admission.usage_subject
        || params.usage_subject_asserted_by != admission.usage_subject_asserted_by
    {
        bail!("admitted thread usage attribution does not match the sealed admission authority");
    }
    if params.captured_history_policy.is_some() {
        bail!("captured history policy is supplied only by sealed admission authority");
    }
    Ok(())
}

fn validate_recorded_service_launch(
    admission: &RecordedServiceAdmission,
    launch_metadata: &crate::launch_metadata::RuntimeLaunchMetadata,
) -> Result<()> {
    launch_metadata.validate()?;
    if launch_metadata.launch_driver
        != Some(ryeos_state::objects::ExecutionLaunchDriver::InProcessHandler)
    {
        bail!("recorded service thread requires the in-process handler launch driver");
    }
    if launch_metadata.in_process_lifecycle_authority != Some(admission.lifecycle_authority) {
        bail!("recorded service launch lifecycle authority differs from its sealed admission");
    }
    Ok(())
}

fn recorded_service_thread_record(
    admitted: &ThreadCreateParams,
    launch_metadata: &crate::launch_metadata::RuntimeLaunchMetadata,
) -> NewThreadRecord {
    NewThreadRecord {
        thread_id: admitted.thread_id.clone(),
        chain_root_id: admitted.chain_root_id.clone(),
        kind: admitted.kind.clone(),
        item_ref: admitted.item_ref.clone(),
        executor_ref: admitted.executor_ref.clone(),
        launch_mode: admitted.launch_mode.clone(),
        current_site_id: admitted.current_site_id.clone(),
        origin_site_id: admitted.origin_site_id.clone(),
        upstream_thread_id: admitted.upstream_thread_id.clone(),
        requested_by: admitted.requested_by.clone(),
        backend_kind: launch_metadata.launch_driver,
        project_root: admitted.project_root.clone(),
        project_authority: admitted.project_authority.clone(),
        base_project_snapshot_hash: admitted.base_project_snapshot_hash.clone(),
        usage_subject: admitted.usage_subject.clone(),
        usage_subject_asserted_by: admitted.usage_subject_asserted_by.clone(),
        captured_history_policy: admitted.captured_history_policy.clone(),
        owner: None,
    }
}

/// The `thread_started` successor committed with a recorded service birth,
/// carrying the admitted parameter digest as the thread's birth testimony.
fn recorded_service_birth_events(
    admission: &RecordedServiceAdmission,
    item_ref: &str,
) -> Vec<NewEventRecord> {
    // The audit thread carries a title derived from its service, as every
    // other launch path gives its thread.
    let titled = NewEventRecord::thread_facet_set_events(&facets_with_default_title(
        &BTreeMap::new(),
        item_ref,
    ));
    let mut events = vec![NewEventRecord {
        event_type: ryeos_state::event_types::THREAD_STARTED.to_string(),
        storage_class: "indexed".to_string(),
        payload: json!({
            "schema": RECORDED_SERVICE_ADMISSION_SCHEMA,
            (RECORDED_SERVICE_PARAMETERS_DIGEST_FIELD): admission.parameters_digest,
        }),
    }];
    events.extend(titled);
    events
}

impl ThreadLifecycleService {
    /// Persist a daemon-owned non-execution root (for example an operator seat)
    /// after its generic verified history policy has been captured. Executable
    /// executable roots must use the resolved-request-specific creation paths.
    pub fn create_non_execution_root_thread(
        &self,
        params: &ThreadCreateParams,
        admission: &NonExecutionRootAdmission,
    ) -> Result<ThreadDetail> {
        self.validate_root_create_shape(params)?;
        if !Arc::ptr_eq(&self.engine, &admission.request_engine) {
            bail!("non-execution root admission belongs to a different engine generation");
        }
        admission.validate_for_persistence()?;
        let admitted_ref = admission
            .verified_subject
            .resolved
            .canonical_ref
            .to_string();
        if params.item_ref != admitted_ref {
            bail!(
                "non-execution root item_ref `{}` does not match admitted subject `{admitted_ref}`",
                params.item_ref
            );
        }
        if params.kind != admission.thread_profile {
            bail!(
                "non-execution root profile `{}` does not match admitted protocol profile `{}`",
                params.kind,
                admission.thread_profile
            );
        }
        if params.current_site_id != admission.plan_context.current_site_id
            || params.origin_site_id != admission.plan_context.origin_site_id
            || params.requested_by.as_deref()
                != Some(plan_principal_identifier(&admission.plan_context))
        {
            bail!("non-execution root row authority does not match its sealed PlanContext");
        }
        if params.project_root.as_deref() != admission.project_root() {
            bail!("non-execution root project path does not match its sealed PlanContext");
        }
        if &params.project_authority != admission.project_authority() {
            bail!("non-execution root project authority does not match its sealed admission");
        }
        if params.captured_history_policy.is_some() {
            bail!("root captured history policy is supplied only by sealed admission authority");
        }
        let mut admitted = params.clone();
        admitted.captured_history_policy = Some(admission.captured_history_policy.clone());
        self.persist_thread(&admitted)
    }

    /// Lifecycle fixture for tests below the engine-admission boundary. This
    /// API is not compiled into production and requires the fixture itself to
    /// carry a valid captured policy for roots.
    #[cfg(any(test, feature = "test-support"))]
    pub fn create_thread_for_test(&self, params: &ThreadCreateParams) -> Result<ThreadDetail> {
        if params.thread_id == params.chain_root_id && params.captured_history_policy.is_none() {
            bail!("test root fixture requires a captured history policy");
        }
        self.persist_thread(params)
    }

    /// Lifecycle fixture for a root whose admitted launch capsule must be
    /// authoritative from birth. Tests exercising continuation/recovery
    /// invariants must not seed launch metadata after the root commit because
    /// that cannot retroactively root the capsule in the thread's CAS history.
    #[cfg(any(test, feature = "test-support"))]
    pub fn create_managed_root_for_test(
        &self,
        params: &ThreadCreateParams,
        launch_metadata: &crate::launch_metadata::RuntimeLaunchMetadata,
    ) -> Result<ThreadDetail> {
        if params.thread_id != params.chain_root_id {
            bail!("managed root test fixture requires thread_id == chain_root_id");
        }
        if params.captured_history_policy.is_none() {
            bail!("managed root test fixture requires a captured history policy");
        }
        validate_kind(&params.kind, self.kind_profiles())?;
        validate_launch_mode(&params.launch_mode)?;
        launch_metadata.validate()?;
        let thread_record = NewThreadRecord {
            thread_id: params.thread_id.clone(),
            chain_root_id: params.chain_root_id.clone(),
            kind: params.kind.clone(),
            item_ref: params.item_ref.clone(),
            executor_ref: params.executor_ref.clone(),
            launch_mode: params.launch_mode.clone(),
            current_site_id: params.current_site_id.clone(),
            origin_site_id: params.origin_site_id.clone(),
            upstream_thread_id: params.upstream_thread_id.clone(),
            requested_by: params.requested_by.clone(),
            backend_kind: launch_metadata.launch_driver,
            project_root: params.project_root.clone(),
            project_authority: params.project_authority.clone(),
            base_project_snapshot_hash: params.base_project_snapshot_hash.clone(),
            usage_subject: params.usage_subject.clone(),
            usage_subject_asserted_by: params.usage_subject_asserted_by.clone(),
            captured_history_policy: params.captured_history_policy.clone(),
            owner: params.run_owner.clone(),
        };
        let publication = self
            .state_store
            .create_root_thread_with_events_and_launch_metadata(
                &thread_record,
                Vec::new(),
                Some(launch_metadata),
            )?;
        self.publish_records(&publication.persisted);
        Ok(publication.successor)
    }

    #[tracing::instrument(
        level = "debug",
        name = "thread:mark_running",
        skip_all,
        fields(thread_id = %thread_id)
    )]
    pub fn mark_running(&self, thread_id: &str) -> Result<ThreadDetail> {
        let persisted = self.state_store.mark_thread_running(thread_id, None)?;
        self.publish_records(&persisted);
        self.get_thread(thread_id)?
            .ok_or_else(|| anyhow!("thread not found after mark_running: {thread_id}"))
    }

    /// Persist a daemon-prepared launch audit in the same commit that makes a
    /// deferred successor runnable. Runtime `mark_running` remains idempotent.
    pub fn mark_running_with_events(
        &self,
        thread_id: &str,
        initial_events: Vec<NewEventRecord>,
    ) -> Result<ThreadDetail> {
        let persisted =
            self.state_store
                .mark_thread_running_with_events(thread_id, None, initial_events)?;
        self.publish_records(&persisted);
        self.get_thread(thread_id)?
            .ok_or_else(|| anyhow!("thread not found after mark_running_with_events: {thread_id}"))
    }

    #[tracing::instrument(
        level = "debug",
        name = "thread:attach_process",
        skip(self, params),
        fields(
            thread_id = %params.thread_id,
            pid = params.pid,
            pgid = params.pgid,
        )
    )]
    pub fn attach_process(&self, params: &ThreadAttachProcessParams) -> Result<ThreadDetail> {
        self.attach_process_with_owner(params, None)
    }

    pub fn attach_process_owned(
        &self,
        params: &ThreadAttachProcessParams,
        launch_owner: &str,
    ) -> Result<ThreadDetail> {
        self.attach_process_with_owner(params, Some(launch_owner))
    }

    /// Persist a daemon-held identity before its one-shot release. Exact
    /// repeats are rejected because target code cannot legitimately have
    /// self-attached while still awaiting release.
    pub fn attach_new_process(&self, params: &ThreadAttachProcessParams) -> Result<ThreadDetail> {
        self.attach_new_process_with_owner(params, None, false)
    }

    pub fn attach_new_process_owned(
        &self,
        params: &ThreadAttachProcessParams,
        launch_owner: &str,
    ) -> Result<ThreadDetail> {
        self.attach_new_process_with_owner(params, Some(launch_owner), false)
    }

    pub fn attach_new_process_owned_rearming_resume_budget(
        &self,
        params: &ThreadAttachProcessParams,
        launch_owner: &str,
    ) -> Result<ThreadDetail> {
        self.attach_new_process_with_owner(params, Some(launch_owner), true)
    }

    fn attach_process_with_owner(
        &self,
        params: &ThreadAttachProcessParams,
        launch_owner: Option<&str>,
    ) -> Result<ThreadDetail> {
        let process_identity = params.process_identity.as_ref().ok_or_else(|| {
            anyhow!(
                "refusing to attach process {}/{} without a durable process identity",
                params.pid,
                params.pgid
            )
        })?;
        self.state_store.attach_thread_process(
            &params.thread_id,
            params.pid,
            params.pgid,
            process_identity,
            &params.launch_metadata,
            launch_owner,
        )?;
        self.get_thread(&params.thread_id)?.ok_or_else(|| {
            anyhow!(
                "thread not found after attach_process: {}",
                params.thread_id
            )
        })
    }

    fn attach_new_process_with_owner(
        &self,
        params: &ThreadAttachProcessParams,
        launch_owner: Option<&str>,
        rearm_resume_budget: bool,
    ) -> Result<ThreadDetail> {
        let process_identity = params.process_identity.as_ref().ok_or_else(|| {
            anyhow!(
                "refusing to attach process {}/{} without a durable process identity",
                params.pid,
                params.pgid
            )
        })?;
        if rearm_resume_budget {
            self.state_store
                .attach_new_thread_process_rearming_resume_budget(
                    &params.thread_id,
                    params.pid,
                    params.pgid,
                    process_identity,
                    &params.launch_metadata,
                    launch_owner,
                )?;
        } else {
            self.state_store.attach_new_thread_process(
                &params.thread_id,
                params.pid,
                params.pgid,
                process_identity,
                &params.launch_metadata,
                launch_owner,
            )?;
        }
        self.get_thread(&params.thread_id)?.ok_or_else(|| {
            anyhow!(
                "thread not found after pre-release process attachment: {}",
                params.thread_id
            )
        })
    }

    pub fn authorize_process_release(
        &self,
        thread_id: &str,
        process_identity: &crate::process::ExecutionProcessIdentity,
    ) -> Result<()> {
        self.state_store
            .authorize_attached_process_release(thread_id, process_identity, None)
    }

    pub fn authorize_process_release_owned(
        &self,
        thread_id: &str,
        process_identity: &crate::process::ExecutionProcessIdentity,
        launch_owner: &str,
    ) -> Result<()> {
        self.state_store.authorize_attached_process_release(
            thread_id,
            process_identity,
            Some(launch_owner),
        )
    }

    #[tracing::instrument(
        level = "debug",
        name = "thread:finalize_from_completion",
        skip_all,
        fields(thread_id = %thread_id)
    )]
    pub fn finalize_from_completion(
        &self,
        thread_id: &str,
        completion: &ExecutionCompletion,
        managed_envelope: Option<Value>,
    ) -> Result<ThreadDetail> {
        self.finalize_from_completion_inner(thread_id, completion, managed_envelope, None, None)
    }

    pub fn finalize_from_completion_with_project_snapshot(
        &self,
        thread_id: &str,
        completion: &ExecutionCompletion,
        managed_envelope: Option<Value>,
        result_project_snapshot_hash: &str,
    ) -> Result<ThreadDetail> {
        let generation = ryeos_state::objects::WorkspaceGenerationPair {
            snapshot_hash: result_project_snapshot_hash.to_owned(),
            output_capture_hash: None,
        };
        self.finalize_from_completion_inner(
            thread_id,
            completion,
            managed_envelope,
            Some(&generation),
            None,
        )
    }

    pub fn finalize_from_completion_owned(
        &self,
        thread_id: &str,
        launch_owner: &str,
        completion: &ExecutionCompletion,
        result_generation: Option<&ryeos_state::objects::WorkspaceGenerationPair>,
    ) -> Result<ThreadDetail> {
        self.finalize_from_completion_inner(
            thread_id,
            completion,
            None,
            result_generation,
            Some(launch_owner),
        )
    }

    /// Runtime-reported completion fenced by its exact launch owner and the
    /// project generation sealed while the callback is still a synchronous
    /// execution barrier. A retained generation must join the terminal state
    /// transition; attaching it after terminal commit would make the durable
    /// result depend on a best-effort cleanup phase.
    pub fn finalize_from_runtime_completion_owned(
        &self,
        thread_id: &str,
        launch_owner: &str,
        completion: &ExecutionCompletion,
        managed_envelope: Option<Value>,
        result_generation: Option<&ryeos_state::objects::WorkspaceGenerationPair>,
    ) -> Result<ThreadDetail> {
        self.finalize_from_completion_inner(
            thread_id,
            completion,
            managed_envelope,
            result_generation,
            Some(launch_owner),
        )
    }

    fn finalize_from_completion_inner(
        &self,
        thread_id: &str,
        completion: &ExecutionCompletion,
        managed_envelope: Option<Value>,
        result_generation: Option<&ryeos_state::objects::WorkspaceGenerationPair>,
        launch_owner: Option<&str>,
    ) -> Result<ThreadDetail> {
        let reported_status = completion.status.as_str();
        let reported_outcome_code = completion.outcome_code.clone().or_else(|| {
            Some(if completion.status == ThreadTerminalStatus::Completed {
                "success".to_string()
            } else {
                reported_status.to_string()
            })
        });
        let requested = FinalizeThreadRecord {
            status: reported_status.to_string(),
            outcome_code: reported_outcome_code,
            result_json: completion.result.clone(),
            error_json: completion.error.clone(),
            artifacts: completion
                .artifacts
                .iter()
                .map(artifact_to_record)
                .collect(),
            final_cost: completion.final_cost.clone(),
            managed_envelope: managed_envelope.clone(),
            result_project_snapshot_hash: result_generation.map(|pair| pair.snapshot_hash.clone()),
            result_workspace_output_capture_hash: result_generation
                .and_then(|pair| pair.output_capture_hash.clone()),
        };
        let (persisted, effective) = if let Some(launch_owner) = launch_owner {
            self.state_store
                .finalize_thread_effective_owned(thread_id, launch_owner, &requested)?
        } else {
            self.state_store
                .finalize_thread_effective(thread_id, &requested)?
        };
        let terminal_status = effective.status.as_str();
        let outcome_code = effective.outcome_code.as_deref();
        self.publish_records(&persisted);
        // Terminal: no queued operator input may survive, and a late enqueue
        // racing this finalize must be refused. Close after the terminal state
        // write (above), so the queue `closed` tombstone and the persist-path
        // running-guard together bound the race from either ordering.
        self.close_live_input(thread_id);

        // Settle any commands still open for this now-terminal thread and wake
        // blocked `commands.wait` callers. This is the primary cooperative path —
        // a runtime self-finalizing over its callback (e.g. a directive cancelled
        // by signal, which never drains its own command) reaches finalization
        // HERE, not through `finalize_thread_inner`.
        self.settle_open_commands(thread_id, terminal_status);
        self.nudge_parent_end_stop(thread_id, terminal_status);

        // Failure-gated stderr surfacing. A subprocess tool's real error
        // (traceback, `logger.error(...)`) rides in `error.stderr`; on the
        // scheduled path the only live signal operators see is the daemon's
        // tracing stream (deploy logs), so emit it there at ERROR level when
        // the run failed. Healthy runs stay silent — no stderr in `error`.
        if matches!(
            ThreadStatus::from_str_lossy(terminal_status),
            Some(ThreadStatus::Failed | ThreadStatus::Killed)
        ) && let Some(stderr_tail) = effective
            .error_json
            .as_ref()
            .and_then(|e| e.get("stderr"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let exit_code = effective
                .error_json
                .as_ref()
                .and_then(|e| e.get("exit_code"))
                .and_then(Value::as_i64);
            let soft_failure = effective
                .error_json
                .as_ref()
                .and_then(|e| e.get("soft_failure"))
                .and_then(Value::as_bool)
                .unwrap_or(false);
            tracing::error!(
                thread_id,
                outcome_code = outcome_code.unwrap_or(""),
                exit_code,
                soft_failure,
                stderr_tail = %stderr_tail,
                "thread failed; tool stderr tail follows"
            );
        }

        self.update_scheduler_fire_on_thread_terminal(
            thread_id,
            terminal_status,
            outcome_code,
            effective.result_json.as_ref(),
        );

        let finalized = self
            .get_thread(thread_id)?
            .ok_or_else(|| anyhow!("thread not found after finalize: {thread_id}"))?;

        // A continuation is a *cut-off* handoff from a RUNNING source (the live
        // `request_continuation` UDS handler), never a terminal-completion edge:
        // a thread that completes — with or without a question — takes the
        // operator follow-up path. So finalize does NOT spawn a successor here.

        // The StateStore strips a runtime envelope when durable stop intent
        // changes its terminal meaning. Feed follow settlement from that same
        // effective record rather than from the superseded process claim.
        let managed_envelope = (effective.status == reported_status)
            .then_some(effective.managed_envelope.clone())
            .flatten();
        self.record_follow_child_terminal(
            &finalized.chain_root_id,
            thread_id,
            terminal_status,
            effective.result_json.as_ref(),
            effective.error_json.as_ref(),
            effective.final_cost.as_ref(),
            managed_envelope,
        );

        Ok(finalized)
    }

    #[tracing::instrument(
        level = "debug",
        name = "thread:finalize",
        skip(self, params),
        fields(
            thread_id = %params.thread_id,
            status = %params.status,
        )
    )]
    pub fn finalize_thread(&self, params: &ThreadFinalizeParams) -> Result<ThreadDetail> {
        // No canonical envelope on the generic path (cancel / reconcile / pre-run
        // failure). A follow child that finalizes here degrades to a visible
        // failure envelope; the normal follow terminal carries its envelope via
        // the callback or `finalize_thread_with_managed_envelope`.
        self.finalize_thread_inner(params, None, None, None)
    }

    pub fn finalize_thread_owned(
        &self,
        params: &ThreadFinalizeParams,
        launch_owner: &str,
    ) -> Result<ThreadDetail> {
        self.finalize_thread_inner(params, None, None, Some(launch_owner))
    }

    /// Unowned recovery counterpart of
    /// [`Self::finalize_thread_owned_retaining_generation`].
    pub fn finalize_thread_retaining_generation(
        &self,
        params: &ThreadFinalizeParams,
        result_generation: &ryeos_state::objects::WorkspaceGenerationPair,
    ) -> Result<ThreadDetail> {
        self.finalize_thread_inner(params, None, Some(result_generation), None)
    }

    /// [`Self::finalize_thread_owned`] for a failed execution whose frozen
    /// generation is retained as its result even though it was not
    /// published (a refused HEAD advance). Committing the generation with the
    /// terminal keeps it reachable from thread history once the workspace
    /// journal closes.
    pub fn finalize_thread_owned_retaining_generation(
        &self,
        params: &ThreadFinalizeParams,
        launch_owner: &str,
        result_generation: &ryeos_state::objects::WorkspaceGenerationPair,
    ) -> Result<ThreadDetail> {
        self.finalize_thread_inner(params, None, Some(result_generation), Some(launch_owner))
    }

    /// Like [`Self::finalize_thread`], but carries the runtime's canonical managed
    /// envelope (outputs / warnings / raw cost). The executor-supervised fallback
    /// finalization uses this so a followed child's structured return survives even
    /// when the runtime exited without self-finalizing over the callback.
    pub fn finalize_thread_with_managed_envelope(
        &self,
        params: &ThreadFinalizeParams,
        managed_envelope: Value,
    ) -> Result<ThreadDetail> {
        self.finalize_thread_inner(params, Some(managed_envelope), None, None)
    }

    /// Supervisor fallback settlement for a managed runtime that exited
    /// before self-finalizing. The exact launch owner and any post-exit sealed
    /// result generation join the same terminal transition.
    pub fn finalize_thread_with_managed_envelope_owned(
        &self,
        params: &ThreadFinalizeParams,
        managed_envelope: Value,
        launch_owner: &str,
        result_generation: Option<&ryeos_state::objects::WorkspaceGenerationPair>,
    ) -> Result<ThreadDetail> {
        self.finalize_thread_inner(
            params,
            Some(managed_envelope),
            result_generation,
            Some(launch_owner),
        )
    }

    /// Settle a link-failure row only if it is atomically proven to remain a
    /// never-launched child. This is the lifecycle wrapper around the StateStore
    /// conditional transition, so successful cleanup still publishes the terminal
    /// event and performs scheduler/command/follow bookkeeping.
    pub fn finalize_created_unattached_if_current(
        &self,
        params: &ThreadFinalizeParams,
    ) -> Result<FinalizeCreatedUnattachedOutcome> {
        let reported_status = normalize_terminal_status(&params.status)?;
        let requested = FinalizeThreadRecord {
            status: reported_status.to_string(),
            outcome_code: params.outcome_code.clone(),
            result_json: params.result.clone(),
            error_json: params.error.clone(),
            artifacts: params.artifacts.iter().map(artifact_to_record).collect(),
            final_cost: params.final_cost.clone(),
            managed_envelope: None,
            result_project_snapshot_hash: None,
            result_workspace_output_capture_hash: None,
        };
        match self
            .state_store
            .finalize_created_unattached_if_current(&params.thread_id, &requested)?
        {
            StoreFinalizeCreatedUnattachedOutcome::Finalized {
                persisted,
                effective,
            } => self
                .finish_generic_finalization(params, reported_status, persisted, *effective)
                .map(FinalizeCreatedUnattachedOutcome::Finalized),
            StoreFinalizeCreatedUnattachedOutcome::AlreadyTerminal => self
                .get_thread(&params.thread_id)?
                .ok_or_else(|| {
                    anyhow!(
                        "terminal thread missing after conditional finalize: {}",
                        params.thread_id
                    )
                })
                .map(FinalizeCreatedUnattachedOutcome::AlreadyTerminal),
            StoreFinalizeCreatedUnattachedOutcome::NotCurrent {
                process_attached,
                launch_claimed,
                ..
            } => self
                .get_thread(&params.thread_id)?
                .ok_or_else(|| {
                    anyhow!(
                        "thread missing after refused conditional finalize: {}",
                        params.thread_id
                    )
                })
                .map(|thread| FinalizeCreatedUnattachedOutcome::NotCurrent {
                    thread,
                    process_attached,
                    launch_claimed,
                }),
        }
    }

    /// Atomically finalize only if the row remains nonterminal. This is the
    /// fallback-finalizer entry point for runtimes that may concurrently win
    /// through their callback: the StateStore performs the terminal check and
    /// write under one lock, while this layer retains publication and all
    /// terminal postcommit bookkeeping for the winning write.
    pub fn finalize_if_nonterminal(
        &self,
        params: &ThreadFinalizeParams,
    ) -> Result<FinalizeIfNonterminalOutcome> {
        let reported_status = normalize_terminal_status(&params.status)?;
        let requested = FinalizeThreadRecord {
            status: reported_status.to_string(),
            outcome_code: params.outcome_code.clone(),
            result_json: params.result.clone(),
            error_json: params.error.clone(),
            artifacts: params.artifacts.iter().map(artifact_to_record).collect(),
            final_cost: params.final_cost.clone(),
            managed_envelope: None,
            result_project_snapshot_hash: None,
            result_workspace_output_capture_hash: None,
        };
        match self
            .state_store
            .finalize_if_nonterminal(&params.thread_id, &requested)?
        {
            StoreFinalizeIfNonterminalOutcome::Finalized {
                persisted,
                effective,
            } => self
                .finish_generic_finalization(params, reported_status, persisted, *effective)
                .map(|thread| FinalizeIfNonterminalOutcome::Finalized(Box::new(thread))),
            StoreFinalizeIfNonterminalOutcome::AlreadyTerminal { status } => {
                Ok(FinalizeIfNonterminalOutcome::AlreadyTerminal { status })
            }
            StoreFinalizeIfNonterminalOutcome::PreservedForShutdown => {
                Ok(FinalizeIfNonterminalOutcome::PreservedForShutdown)
            }
        }
    }

    /// No-replay recovery finalizer for a recorded in-process service whose
    /// volatile owner is absent. StateStore selects the transition from
    /// authoritative CAS rather than the replaceable thread projection.
    pub fn finalize_ownerless_recorded_service_if_nonterminal(
        &self,
        params: &ThreadFinalizeParams,
    ) -> Result<Option<FinalizeIfNonterminalOutcome>> {
        let reported_status = normalize_terminal_status(&params.status)?;
        let requested = FinalizeThreadRecord {
            status: reported_status.to_string(),
            outcome_code: params.outcome_code.clone(),
            result_json: params.result.clone(),
            error_json: params.error.clone(),
            artifacts: params.artifacts.iter().map(artifact_to_record).collect(),
            final_cost: params.final_cost.clone(),
            managed_envelope: None,
            result_project_snapshot_hash: None,
            result_workspace_output_capture_hash: None,
        };
        match self
            .state_store
            .finalize_ownerless_in_process_handler_if_nonterminal(&params.thread_id, &requested)?
        {
            Some(StoreFinalizeIfNonterminalOutcome::Finalized {
                persisted,
                effective,
            }) => self
                .finish_generic_finalization(params, reported_status, persisted, *effective)
                .map(|thread| Some(FinalizeIfNonterminalOutcome::Finalized(Box::new(thread)))),
            Some(StoreFinalizeIfNonterminalOutcome::AlreadyTerminal { status }) => {
                Ok(Some(FinalizeIfNonterminalOutcome::AlreadyTerminal {
                    status,
                }))
            }
            Some(StoreFinalizeIfNonterminalOutcome::PreservedForShutdown) => {
                Ok(Some(FinalizeIfNonterminalOutcome::PreservedForShutdown))
            }
            None => Ok(None),
        }
    }

    pub fn finalize_if_nonterminal_owned(
        &self,
        params: &ThreadFinalizeParams,
        launch_owner: &str,
    ) -> Result<FinalizeIfNonterminalOutcome> {
        let reported_status = normalize_terminal_status(&params.status)?;
        let requested = FinalizeThreadRecord {
            status: reported_status.to_string(),
            outcome_code: params.outcome_code.clone(),
            result_json: params.result.clone(),
            error_json: params.error.clone(),
            artifacts: params.artifacts.iter().map(artifact_to_record).collect(),
            final_cost: params.final_cost.clone(),
            managed_envelope: None,
            result_project_snapshot_hash: None,
            result_workspace_output_capture_hash: None,
        };
        match self.state_store.finalize_if_nonterminal_owned(
            &params.thread_id,
            launch_owner,
            &requested,
        )? {
            StoreFinalizeIfNonterminalOutcome::Finalized {
                persisted,
                effective,
            } => self
                .finish_generic_finalization(params, reported_status, persisted, *effective)
                .map(|thread| FinalizeIfNonterminalOutcome::Finalized(Box::new(thread))),
            StoreFinalizeIfNonterminalOutcome::AlreadyTerminal { status } => {
                Ok(FinalizeIfNonterminalOutcome::AlreadyTerminal { status })
            }
            StoreFinalizeIfNonterminalOutcome::PreservedForShutdown => {
                Ok(FinalizeIfNonterminalOutcome::PreservedForShutdown)
            }
        }
    }

    pub fn finalize_recorded_service_owned(
        &self,
        params: &ThreadFinalizeParams,
        owner: &crate::state_store::InProcessHandlerControl,
    ) -> Result<FinalizeIfNonterminalOutcome> {
        let reported_status = normalize_terminal_status(&params.status)?;
        let requested = FinalizeThreadRecord {
            status: reported_status.to_string(),
            outcome_code: params.outcome_code.clone(),
            result_json: params.result.clone(),
            error_json: params.error.clone(),
            artifacts: params.artifacts.iter().map(artifact_to_record).collect(),
            final_cost: params.final_cost.clone(),
            managed_envelope: None,
            result_project_snapshot_hash: None,
            result_workspace_output_capture_hash: None,
        };
        match self.state_store.finalize_in_process_handler_owned(
            &params.thread_id,
            owner,
            &requested,
        )? {
            StoreFinalizeIfNonterminalOutcome::Finalized {
                persisted,
                effective,
            } => self
                .finish_generic_finalization(params, reported_status, persisted, *effective)
                .map(|thread| FinalizeIfNonterminalOutcome::Finalized(Box::new(thread))),
            StoreFinalizeIfNonterminalOutcome::AlreadyTerminal { status } => {
                Ok(FinalizeIfNonterminalOutcome::AlreadyTerminal { status })
            }
            StoreFinalizeIfNonterminalOutcome::PreservedForShutdown => {
                bail!("recorded service owner finalization was unexpectedly shutdown-fenced")
            }
        }
    }

    /// Replay the idempotent post-commit work for an exactly confirmed
    /// recorded-service terminal.
    ///
    /// A CAS append may commit and then return an error while publishing the
    /// event or performing scheduler/command/follow bookkeeping. The next
    /// finalize attempt observes `AlreadyTerminal`; it must not treat exact
    /// readback alone as completion because a followed parent could otherwise
    /// remain asleep forever. This method reloads the persisted terminal event
    /// and runs the same post-commit path without writing another terminal.
    pub fn repair_recorded_service_terminal_postcommit(
        &self,
        params: &ThreadFinalizeParams,
    ) -> Result<()> {
        let reported_status = normalize_terminal_status(&params.status)?;
        // The chain comes from the handler's runtime row, never from the
        // rebuildable projection row this repair may be restoring: a direct
        // invocation is its own chain root, an inline in-process child lives
        // in its parent's chain.
        let chain_root_id = self
            .state_store
            .in_process_handler_chain_root_id(&params.thread_id)?;
        let (authoritative, terminal, _chain_head_hash) = self
            .state_store
            .get_authoritative_thread_snapshot_with_last_event(&chain_root_id, &params.thread_id)?
            .ok_or_else(|| {
                anyhow!(
                    "recorded-service terminal snapshot is missing for {}",
                    params.thread_id
                )
            })?;
        if authoritative.status.as_str() != reported_status
            || authoritative.outcome_code != params.outcome_code
            || !recorded_service_terminal_json_equal(
                authoritative.result.as_ref(),
                params.result.as_ref(),
            )?
            || !recorded_service_terminal_json_equal(
                authoritative.error.as_ref(),
                params.error.as_ref(),
            )?
            || authoritative.result_project_snapshot_hash.is_some()
            || authoritative.budget.is_some()
            || !authoritative.artifacts.is_empty()
        {
            bail!(
                "recorded-service terminal postcommit repair requires an exact authoritative terminal"
            );
        }
        let expected_event_type = match reported_status {
            "completed" => ryeos_state::event_types::THREAD_COMPLETED,
            "failed" => ryeos_state::event_types::THREAD_FAILED,
            "cancelled" => ryeos_state::event_types::THREAD_CANCELLED,
            "killed" => ryeos_state::event_types::THREAD_KILLED,
            "timed_out" => ryeos_state::event_types::THREAD_TIMED_OUT,
            "continued" => ryeos_state::event_types::THREAD_CONTINUED,
            other => bail!("invalid recorded-service terminal status: {other}"),
        };
        let terminal = terminal.ok_or_else(|| {
            anyhow!(
                "recorded-service terminal event is missing for {}",
                params.thread_id
            )
        })?;
        if terminal.event_type != expected_event_type {
            bail!(
                "latest event for recorded service {} is `{}` instead of `{expected_event_type}`",
                params.thread_id,
                terminal.event_type
            );
        }
        let effective = FinalizeThreadRecord {
            status: reported_status.to_string(),
            outcome_code: params.outcome_code.clone(),
            result_json: params.result.clone(),
            error_json: params.error.clone(),
            artifacts: Vec::new(),
            final_cost: None,
            managed_envelope: None,
            result_project_snapshot_hash: None,
            result_workspace_output_capture_hash: None,
        };
        self.publish_records(&[terminal]);
        self.close_live_input(&params.thread_id);
        self.update_scheduler_fire_on_thread_terminal(
            &params.thread_id,
            effective.status.as_str(),
            effective.outcome_code.as_deref(),
            effective.result_json.as_ref(),
        );
        self.settle_open_commands(&params.thread_id, effective.status.as_str());
        self.record_follow_child_terminal(
            &authoritative.chain_root_id,
            &params.thread_id,
            effective.status.as_str(),
            effective.result_json.as_ref(),
            effective.error_json.as_ref(),
            effective.final_cost.as_ref(),
            (effective.status == reported_status)
                .then_some(effective.managed_envelope)
                .flatten(),
        );
        Ok(())
    }

    fn finalize_thread_inner(
        &self,
        params: &ThreadFinalizeParams,
        managed_envelope: Option<Value>,
        result_generation: Option<&ryeos_state::objects::WorkspaceGenerationPair>,
        launch_owner: Option<&str>,
    ) -> Result<ThreadDetail> {
        let reported_status = normalize_terminal_status(&params.status)?;
        let requested = FinalizeThreadRecord {
            status: reported_status.to_string(),
            outcome_code: params.outcome_code.clone(),
            result_json: params.result.clone(),
            error_json: params.error.clone(),
            artifacts: params.artifacts.iter().map(artifact_to_record).collect(),
            final_cost: params.final_cost.clone(),
            managed_envelope: managed_envelope.clone(),
            result_project_snapshot_hash: result_generation.map(|pair| pair.snapshot_hash.clone()),
            result_workspace_output_capture_hash: result_generation
                .and_then(|pair| pair.output_capture_hash.clone()),
        };
        let (persisted, effective) = if let Some(launch_owner) = launch_owner {
            self.state_store.finalize_thread_effective_owned(
                &params.thread_id,
                launch_owner,
                &requested,
            )?
        } else {
            self.state_store
                .finalize_thread_effective(&params.thread_id, &requested)?
        };
        self.finish_generic_finalization(params, reported_status, persisted, effective)
    }

    fn finish_generic_finalization(
        &self,
        params: &ThreadFinalizeParams,
        reported_status: &str,
        persisted: Vec<PersistedEventRecord>,
        effective: FinalizeThreadRecord,
    ) -> Result<ThreadDetail> {
        self.publish_records(&persisted);
        // Terminal: close the live-input entry after the terminal state write
        // (see `finalize_from_completion` for the race rationale).
        self.close_live_input(&params.thread_id);

        let terminal_status = effective.status.as_str();
        self.update_scheduler_fire_on_thread_terminal(
            &params.thread_id,
            terminal_status,
            effective.outcome_code.as_deref(),
            effective.result_json.as_ref(),
        );

        // Settle any commands still open for this now-terminal thread. It will
        // never cooperatively handle them (a force-stopped directive, or a run
        // that finished with a queued cancel), so reject them and wake any
        // `commands.wait` blocked on them — otherwise the await rides to its
        // timeout. Best-effort: a failure here must not fail finalization.
        self.settle_open_commands(&params.thread_id, terminal_status);
        self.nudge_parent_end_stop(&params.thread_id, terminal_status);

        let finalized = self
            .get_thread(&params.thread_id)?
            .ok_or_else(|| anyhow!("thread not found after finalize: {}", params.thread_id))?;

        self.record_follow_child_terminal(
            &finalized.chain_root_id,
            &params.thread_id,
            terminal_status,
            effective.result_json.as_ref(),
            effective.error_json.as_ref(),
            effective.final_cost.as_ref(),
            (effective.status == reported_status)
                .then_some(effective.managed_envelope.clone())
                .flatten(),
        );

        Ok(finalized)
    }

    /// After a thread's terminal commit: when it has flagged detached children
    /// still live, wake the daemon's recovery pass, whose sweep stops them (see
    /// `cascade::stop_flagged_children_of_ended_parents`). The stop runs in that
    /// pass, never here, so a finalizing session never waits on its own
    /// children, on its own hosted-operation gate, or on a grace period. A
    /// continued segment is not an end. Best-effort: a failure here is logged
    /// and never fails finalization; the periodic sweep finds the same
    /// children.
    fn nudge_parent_end_stop(&self, thread_id: &str, terminal_status: &str) {
        if terminal_status == ThreadStatus::Continued.as_str() {
            return;
        }
        // The session ends with its tail: a chain that has not ended, or one
        // with no flagged child in any segment, has nothing to wake.
        match crate::cascade::session_chain_has_ended(&self.state_store, thread_id) {
            Ok(true) => {}
            Ok(false) => return,
            Err(error) => {
                tracing::warn!(
                    thread_id,
                    error = %error,
                    "failed to resolve the ended session's chain; the periodic sweep retries"
                );
                return;
            }
        }
        let children = match crate::cascade::session_flagged_dispatch_children(
            &self.state_store,
            thread_id,
        ) {
            Ok(children) => children,
            Err(error) => {
                tracing::warn!(
                    thread_id,
                    error = %error,
                    "failed to list the ended session's flagged children; the periodic sweep retries"
                );
                return;
            }
        };
        for child in children {
            let live = match self.state_store.get_thread(&child) {
                Ok(Some(thread)) => !crate::state_store::is_terminal_status(&thread.status),
                Ok(None) => false,
                Err(_) => true,
            };
            if live {
                crate::recovery_nudge::nudge();
                return;
            }
        }
    }

    /// Reject any commands still open for a finalized thread and wake blocked
    /// `commands.wait` callers via the settlement hub. Best-effort — logged, not
    /// raised, so a settlement failure never fails finalization.
    fn settle_open_commands(&self, thread_id: &str, terminal_status: &str) {
        match self
            .state_store
            .settle_open_commands(thread_id, terminal_status)
        {
            Ok(settled) => {
                for record in &settled {
                    crate::command_hub::global().publish(record);
                }
                if !settled.is_empty() {
                    tracing::debug!(
                        thread_id,
                        count = settled.len(),
                        "settled open commands on thread finalize"
                    );
                }
            }
            Err(e) => tracing::warn!(
                thread_id,
                error = %e,
                "failed to settle open commands on thread finalize"
            ),
        }
    }

    /// After a thread finalizes, record its result on any follow waiter awaiting
    /// this child chain. A `continued` finalize is an intermediate link in the
    /// child's OWN continuation chain, not the terminal tail the parent awaits, so
    /// it is skipped. This only stores the canonical envelope and flips the waiter
    /// to `ready`; kicking the parent resume is the follow-resume path's job.
    /// A no-op when no waiter awaits this chain (the common case).
    fn record_follow_child_terminal(
        &self,
        chain_root_id: &str,
        thread_id: &str,
        terminal_status: &str,
        result: Option<&Value>,
        error: Option<&Value>,
        final_cost: Option<&ryeos_engine::contracts::FinalCost>,
        managed_envelope: Option<Value>,
    ) {
        if terminal_status == ryeos_state::objects::ThreadStatus::Continued.as_str() {
            return;
        }
        let has_local_waiter = match self
            .state_store
            .get_follow_waiter_by_child_chain(chain_root_id)
        {
            Ok(None) => false,
            Ok(Some(_)) => true,
            Err(e) => {
                tracing::warn!(
                    thread_id,
                    chain_root_id,
                    error = %e,
                    "failed to look up follow waiter for terminal recording",
                );
                return;
            }
        };
        // Only the followed child itself — or a continuation successor of it —
        // settles the follow. The child's chain also carries AUXILIARY runs
        // (launch-time knowledge composition, nested dispatches); the first of
        // those completes in milliseconds, and recording it would resume the
        // parent with the auxiliary's envelope while the child is still
        // launching.
        match self.chain_continuation_lineage_contains(chain_root_id, thread_id) {
            Ok(true) => {}
            Ok(false) => {
                tracing::debug!(
                    thread_id,
                    chain_root_id,
                    "terminal thread in a followed chain is not in the followed child's \
                     continuation lineage (auxiliary run); waiter untouched",
                );
                return;
            }
            Err(e) => {
                tracing::warn!(
                    thread_id,
                    chain_root_id,
                    error = %e,
                    "follow lineage check failed; leaving waiter untouched",
                );
                return;
            }
        }
        let has_remote_waiter = if has_local_waiter {
            false
        } else {
            match self
                .state_store
                .has_remote_follow_delivery_reservation(chain_root_id)
            {
                Ok(value) => value,
                Err(e) => {
                    tracing::warn!(
                        thread_id,
                        chain_root_id,
                        error = %e,
                        "failed to look up remote follow reservation; terminal delivery deferred",
                    );
                    return;
                }
            }
        };
        if !has_local_waiter && !has_remote_waiter {
            return;
        }
        // Prefer the canonical envelope carried through finalization (preserves
        // outputs/warnings/raw cost). When none is present, this is a cancel /
        // reconcile / pre-run finalize or an old runtime — the stored result
        // must be a visible in-band FAILURE (not a silently-empty success) so
        // the parent resumes into on_error.
        let envelope = match managed_envelope {
            Some(env) => env,
            None => {
                tracing::warn!(
                    thread_id,
                    chain_root_id,
                    "follow child finalized without a canonical envelope; storing a \
                     DEGRADED FAILURE envelope (outputs/warnings unavailable)",
                );
                degraded_follow_envelope(thread_id, terminal_status, result, error, final_cost)
            }
        };
        if has_remote_waiter {
            match self.state_store.reserve_remote_follow_terminal_delivery(
                chain_root_id,
                thread_id,
                terminal_status,
                &envelope,
            ) {
                Ok(Some(job_id)) => tracing::info!(
                    thread_id,
                    chain_root_id,
                    job_id,
                    "retained remote follow terminal delivery"
                ),
                Ok(None) => {}
                Err(e) => tracing::warn!(
                    thread_id,
                    chain_root_id,
                    error = %e,
                    "failed to retain remote follow terminal delivery",
                ),
            }
            return;
        }
        match self.state_store.mark_follow_child_terminal(
            chain_root_id,
            thread_id,
            terminal_status,
            &envelope,
        ) {
            Ok(_) => self.record_child_thread_settled(chain_root_id),
            Err(e) => tracing::warn!(
                thread_id,
                chain_root_id,
                error = %e,
                "failed to record follow child terminal result",
            ),
        }
    }

    /// Best-effort: tell the following parent that one of its children
    /// settled. The follow settlement itself is already durable; a failure
    /// here is logged and never changes follow semantics.
    fn record_child_thread_settled(&self, child_chain_root_id: &str) {
        if let Err(error) = self.try_record_child_thread_settled(child_chain_root_id) {
            tracing::warn!(
                child_chain_root_id,
                error = %error,
                "failed to record child_thread_settled on the following parent",
            );
        }
    }

    fn try_record_child_thread_settled(&self, child_chain_root_id: &str) -> Result<()> {
        let Some(waiter) = self
            .state_store
            .get_follow_waiter_by_child_chain(child_chain_root_id)?
        else {
            return Ok(());
        };
        let Some(child) = waiter
            .children
            .iter()
            .find(|child| child.child_chain_root_id == child_chain_root_id)
        else {
            return Ok(());
        };
        let Some(envelope) = child.terminal_envelope.as_ref() else {
            return Ok(());
        };
        let payload = child_thread_settled_payload(&waiter, child, envelope)?;
        let operation_id = child_thread_settled_operation_id(&waiter.follow_key, child)?;
        crate::authoritative_root_fact::append_once_to_settled_thread(
            &self.state_store,
            &waiter.parent_thread_id,
            ryeos_state::event_types::CHILD_THREAD_SETTLED,
            &operation_id,
            payload,
        )?;
        Ok(())
    }

    /// Whether `thread_id` lies on the chain's continuation lineage: the chain
    /// root, then `successor_thread_id` links from each `continued` handoff.
    /// A chain also carries auxiliary threads (launch-time knowledge
    /// composition, nested dispatches) — in the chain, but NOT the lineage.
    fn chain_continuation_lineage_contains(
        &self,
        chain_root_id: &str,
        thread_id: &str,
    ) -> Result<bool> {
        let mut cursor = chain_root_id.to_string();
        for _ in 0..1024 {
            if cursor == thread_id {
                return Ok(true);
            }
            match self.get_thread(&cursor)? {
                Some(t) => match t.successor_thread_id {
                    Some(next) => cursor = next,
                    None => return Ok(false),
                },
                None => return Ok(false),
            }
        }
        Ok(false)
    }

    /// Return the authoritative continuation lineage, from the chain root to
    /// its current head. Auxiliary threads may share `chain_root_id`, but are
    /// deliberately absent because only persisted successor links advance the
    /// logical execution placement.
    pub fn continuation_lineage(&self, chain_root_id: &str) -> Result<Vec<ThreadView>> {
        let mut lineage = Vec::new();
        let mut cursor = chain_root_id.to_string();
        let mut visited = std::collections::BTreeSet::new();
        for _ in 0..1024 {
            if !visited.insert(cursor.clone()) {
                bail!("continuation lineage for {chain_root_id} contains a cycle at {cursor}");
            }
            let thread = self.get_thread(&cursor)?.ok_or_else(|| {
                anyhow!("continuation lineage for {chain_root_id} is missing thread {cursor}")
            })?;
            let successor = thread.successor_thread_id.clone();
            lineage.push(self.decorate_thread(thread)?);
            let Some(next) = successor else {
                return Ok(lineage);
            };
            cursor = next;
        }
        bail!("continuation lineage for {chain_root_id} exceeds the 1024-placement bound")
    }

    /// Recover a `waiting` follow waiter whose child chain already reached a
    /// non-continued terminal but was never recorded: the window between
    /// persisting the child's terminal and `record_follow_child_terminal`, open
    /// after a crash and, under load, to the periodic follow reconcile.
    /// `reconcile` proper cannot catch it (it skips terminal threads), so without
    /// this the parent hangs forever. Stores the canonical envelope persisted
    /// with the terminal, or a DEGRADED FAILURE envelope when the terminal was
    /// persisted without one, and flips the waiter to `ready`. Returns the `follow_key` if it
    /// flipped, so the caller can drive the parent resume; `None` if the chain is not
    /// yet terminal or no `waiting` waiter awaits it.
    pub fn recover_terminal_follow_child(
        &self,
        child_chain_root_id: &str,
    ) -> Result<Option<String>> {
        let waiter = match self
            .state_store
            .get_follow_waiter_by_child_chain(child_chain_root_id)?
        {
            Some(w) if w.phase == crate::runtime_db::follow_phase::WAITING => w,
            _ => return Ok(None),
        };
        // The chain tail the parent awaits: walk the continuation lineage from
        // the chain root (the followed child) via successor links to its tip.
        // The chain also carries AUXILIARY threads (launch-time knowledge
        // composition, nested dispatches) whose terminals must never satisfy
        // the recovery — only the child's own lineage settles the follow.
        let mut cursor = child_chain_root_id.to_string();
        let mut tip = None;
        for _ in 0..1024 {
            let Some(t) = self.get_thread(&cursor)? else {
                break;
            };
            if t.status == ryeos_state::objects::ThreadStatus::Continued.as_str() {
                match t.successor_thread_id {
                    Some(next) => {
                        cursor = next;
                        continue;
                    }
                    // A handoff in flight (no successor recorded yet) — not an end.
                    None => break,
                }
            }
            if ryeos_state::objects::ThreadStatus::from_str_lossy(&t.status)
                .is_some_and(|s| s.is_terminal())
            {
                tip = Some(t);
            }
            break;
        }
        let terminal = match tip {
            Some(t) => t,
            // Chain not yet terminal — reconcile's native resume / the finalize kick
            // still own it; nothing to recover here.
            None => return Ok(None),
        };
        // The canonical envelope is persisted with the terminal itself, so the
        // recovery hands the parent the same envelope the finalize callback
        // would have, whichever of the two reaches the waiter first. Only a
        // terminal persisted without one is degraded.
        let authority = self
            .state_store
            .get_thread_terminal_authority(&terminal.thread_id)?
            .ok_or_else(|| {
                anyhow!(
                    "follow recovery lost the terminal authority of {}",
                    terminal.thread_id
                )
            })?;
        let envelope = authority.managed_envelope.unwrap_or_else(|| {
            degraded_follow_envelope(
                &terminal.thread_id,
                &terminal.status,
                authority.result.as_ref(),
                authority.error.as_ref(),
                authority.final_cost.as_ref(),
            )
        });
        let flipped = self.state_store.mark_follow_child_terminal(
            child_chain_root_id,
            &terminal.thread_id,
            &terminal.status,
            &envelope,
        )?;
        self.record_child_thread_settled(child_chain_root_id);
        Ok(flipped.then_some(waiter.follow_key))
    }

    /// Rebuild target-owned remote follow delivery jobs after a crash between
    /// the signed terminal commit and the ordinary post-finalize callback.
    /// This complete projection scan is intentionally startup-only.
    pub fn reconcile_remote_follow_terminal_deliveries(&self) -> Result<usize> {
        let candidates = self
            .state_store
            .remote_follow_terminal_recovery_candidates()?;
        let mut retained = 0usize;
        for (chain_root_id, thread_id, terminal_status) in candidates {
            let terminal = self
                .state_store
                .get_thread_terminal_authority(&thread_id)?
                .ok_or_else(|| anyhow!("remote follow terminal recovery lost its authority"))?;
            if terminal.status.as_str() != terminal_status {
                bail!("remote follow terminal recovery status changed");
            }
            let envelope = terminal.managed_envelope.unwrap_or_else(|| {
                degraded_follow_envelope(
                    &thread_id,
                    &terminal_status,
                    terminal.result.as_ref(),
                    terminal.error.as_ref(),
                    terminal.final_cost.as_ref(),
                )
            });
            if self
                .state_store
                .reserve_remote_follow_terminal_delivery(
                    &chain_root_id,
                    &thread_id,
                    &terminal_status,
                    &envelope,
                )?
                .is_some()
            {
                retained += 1;
            }
        }
        Ok(retained)
    }

    fn update_scheduler_fire_on_thread_terminal(
        &self,
        thread_id: &str,
        terminal_status: &str,
        outcome_code: Option<&str>,
        result: Option<&Value>,
    ) {
        let Some(participant) = self.scheduler_participant() else {
            return;
        };
        // All callers have completed their durable write and released the
        // StateStore inner mutex before issuing this borrowed observation.
        let observation = DurableThreadTerminal {
            thread_id,
            terminal_status,
            outcome_code,
            result,
            state_store: &self.state_store,
        };
        if let Err(error) = participant.observe_terminal(&observation) {
            // Durable terminal history is the repair source; scheduler failure
            // cannot roll back the completed lifecycle write.
            tracing::warn!(thread_id = %thread_id, %error,
                "scheduler terminal observation deferred for repair");
        }
    }

    pub fn get_thread(&self, thread_id: &str) -> Result<Option<ThreadDetail>> {
        self.state_store.get_thread(thread_id)
    }

    /// Daemon-authored continuation authority for a thread kind: whether the
    /// kind can chain-fold a continuation successor. This is the SAME policy
    /// the lifecycle creation paths enforce (`create_continuation_with_id`,
    /// `request_continuation`, …) — surfaced read-only so a client can gate the
    /// continuation affordance up front instead of submitting and eating a
    /// refusal. Unknown kinds fail closed.
    pub fn supports_continuation_for_kind(&self, kind: &str) -> bool {
        self.kind_profiles()
            .get(kind)
            .is_some_and(|p| p.supports_continuation)
    }

    /// Whether this thread takes an operator follow-up: continuation, and then
    /// either the kind's own fact or, for a kind that reads its acts from the
    /// item, the follow-up mode its launch sealed. A thread that sealed none
    /// takes none. Unknown kinds fail closed.
    pub fn supports_operator_followup_for_thread(
        &self,
        kind: &str,
        thread_id: &str,
    ) -> Result<bool> {
        Ok(self
            .execution_for_thread(kind, thread_id)?
            .0
            .supports_operator_followup)
    }

    /// The refusal for an operator follow-up on a thread of a kind that reads
    /// its acts from the item and whose sealed acts do not take it: mode `none`
    /// when the item signed it so, `not_sealed` when the launch sealed none.
    /// `None` when the kind does not read its acts from the item (its own facts
    /// decide) or the thread takes the follow-up.
    pub fn follow_up_refusal_for_thread(
        &self,
        kind: &str,
        thread_id: &str,
    ) -> Result<Option<crate::thread_acts::ThreadActNotSupported>> {
        if !self
            .kind_profiles()
            .get(kind)
            .is_some_and(|profile| profile.acts_from_item)
        {
            return Ok(None);
        }
        let mode = match self.sealed_acts_of(kind, thread_id)? {
            Some(acts) if acts.takes_followup() => return Ok(None),
            Some(_) => "none",
            None => "not_sealed",
        };
        Ok(Some(crate::thread_acts::ThreadActNotSupported {
            act: "follow_up".to_string(),
            thread_id: thread_id.to_string(),
            mode,
        }))
    }

    /// The acts sealed with a thread's launch, for a kind whose profile reads
    /// them per item; `None` for any other kind and for a thread that sealed
    /// none.
    fn sealed_acts_of(
        &self,
        kind: &str,
        thread_id: &str,
    ) -> Result<Option<crate::thread_acts::SealedThreadActs>> {
        if !self
            .kind_profiles()
            .get(kind)
            .is_some_and(|profile| profile.acts_from_item)
        {
            return Ok(None);
        }
        let Some(capsule) = self.state_store.admitted_launch_capsule(thread_id)? else {
            return Ok(None);
        };
        crate::thread_acts::SealedThreadActs::from_capsule(&capsule)
            .with_context(|| format!("read the acts sealed for thread {thread_id}"))
    }

    /// The execution facts of one thread, with the acts its launch sealed
    /// (read once). Continuation is a fact of the kind. The operator follow-up
    /// is the kind's own fact, or, for a kind that reads its acts from the item,
    /// the follow-up mode the launch sealed; a thread that sealed none takes
    /// none. There is no kind-level answer for follow-up, so a worker thread
    /// cannot get one that its sealed acts contradict. Unknown kinds fail closed.
    pub fn execution_for_thread(
        &self,
        kind: &str,
        thread_id: &str,
    ) -> Result<(ExecutionFacts, Option<crate::thread_acts::SealedThreadActs>)> {
        let acts = self.sealed_acts_of(kind, thread_id)?;
        let profile = self.kind_profiles().get(kind);
        let facts = ExecutionFacts {
            supports_continuation: profile.is_some_and(|p| p.supports_continuation),
            supports_operator_followup: profile
                .is_some_and(|p| followup_fact(p.supports_continuation, p, acts.as_ref())),
        };
        Ok((facts, acts))
    }

    /// The execution facts of one thread (see [`Self::execution_for_thread`]).
    pub fn execution_facts_for_thread(
        &self,
        kind: &str,
        thread_id: &str,
    ) -> Result<ExecutionFacts> {
        Ok(self.execution_for_thread(kind, thread_id)?.0)
    }

    /// The execution facts of one list row. A row whose sealed acts cannot be
    /// read keeps its place: the read failure is that row's `error`, its
    /// follow-up is `false` with that error beside it, and the other rows
    /// are unaffected.
    fn list_row_execution(
        &self,
        kind: &str,
        thread_id: &str,
    ) -> (
        ExecutionFacts,
        Option<crate::thread_acts::SealedThreadActs>,
        Option<String>,
    ) {
        list_row_facts(
            self.supports_continuation_for_kind(kind),
            thread_id,
            self.execution_for_thread(kind, thread_id),
        )
    }

    /// The count of operator inputs staged (not yet folded) for a thread, read
    /// from the shared live-input queue. `0` when the queue is unwired (tests) or
    /// the thread has no staged input.
    fn pending_input(&self, thread_id: &str) -> usize {
        self.live_input
            .read()
            .unwrap()
            .as_ref()
            .map(|q| q.pending_len(thread_id))
            .unwrap_or(0)
    }

    /// Compute a thread's follow-lineage fact from a single-thread lookup: the
    /// live waiter (suspended parent / resume successor) first, then — for a
    /// resume successor whose waiter was already cleared — the projected
    /// `graph_follow_resume` continuation edge. Returns `None` for a non-follow
    /// thread. Not used on the list hot path (see `decorate_list_items`, which
    /// batches the waiter read).
    fn follow_fact_for(
        &self,
        thread_id: &str,
        status: &str,
        upstream_thread_id: Option<&str>,
    ) -> Result<Option<FollowFact>> {
        if status == ThreadStatus::Continued.as_str()
            && let Some(w) = self
                .state_store
                .get_follow_waiter_by_parent_thread(thread_id)?
        {
            return Ok(Some(FollowFact::suspended_parent(&w)));
        }
        if let Some(w) = self.state_store.get_follow_waiter_by_successor(thread_id)? {
            return Ok(Some(FollowFact::resume_successor_live(&w)));
        }
        if let Some(upstream) = upstream_thread_id
            && self
                .state_store
                .is_follow_resume_successor(upstream, thread_id)?
        {
            return Ok(Some(FollowFact::resume_successor_durable(thread_id)));
        }
        Ok(None)
    }

    /// Decorate a state-store thread projection with daemon-authored execution
    /// facts, follow lineage, and staged-input depth. Kept here (not in
    /// `StateStore`) because kind policy and follow lineage are daemon concerns,
    /// not state-store row data. Single-thread path: for the top-level list use
    /// `decorate_list_items`, which batches the follow-waiter read.
    fn decorate_thread(&self, thread: ThreadDetail) -> Result<ThreadView> {
        let (execution, acts) = self.execution_for_thread(&thread.kind, &thread.thread_id)?;
        let follow = self.follow_fact_for(
            &thread.thread_id,
            &thread.status,
            thread.upstream_thread_id.as_deref(),
        )?;
        let project = thread
            .project_root
            .as_deref()
            .map(Path::new)
            .map(project_summary);
        let pending = self.pending_input(&thread.thread_id);
        Ok(ThreadView {
            thread,
            execution,
            acts,
            follow,
            project,
            pending,
        })
    }

    /// Decorate a page of list rows. Batches the follow lineage into one
    /// page-scoped, envelope-free waiter projection, so the list path never
    /// issues a per-row runtime_db query. The durable
    /// (waiter-cleared) resume-successor derivation is deliberately NOT done here
    /// — it is a per-row projection query reserved for single-thread inspect;
    /// once the waiter is gone the successor is an ordinary recoverable thread and
    /// its lineage shows in inspect, not the list.
    fn decorate_list_items(&self, items: Vec<ThreadListItem>) -> Result<Vec<ThreadListView>> {
        let thread_ids = items
            .iter()
            .map(|item| item.thread_id.clone())
            .collect::<Vec<_>>();
        let enrichment = self.state_store.thread_list_enrichment(&thread_ids)?;
        Ok(self.decorate_list_items_with_enrichment(items, enrichment))
    }

    /// Minimal display decoration for a caller that has already verified each
    /// candidate against its exact signed subject. This deliberately avoids
    /// follow-parent expansion and projection/runtime enrichment: those lanes
    /// must be authorized independently before they are disclosed.
    pub fn display_verified_thread_list_items(
        &self,
        items: Vec<ThreadListItem>,
    ) -> Vec<ThreadListView> {
        items
            .into_iter()
            .map(|item| {
                let (execution, acts, error) = self.list_row_execution(&item.kind, &item.thread_id);
                ThreadListView {
                    execution,
                    acts,
                    item,
                    follow: None,
                    project: None,
                    pending: 0,
                    facets: Default::default(),
                    title: None,
                    current_node: None,
                    error,
                }
            })
            .collect()
    }

    fn decorate_list_items_with_enrichment(
        &self,
        items: Vec<ThreadListItem>,
        enrichment: crate::state_store::ThreadListEnrichment,
    ) -> Vec<ThreadListView> {
        let crate::state_store::ThreadListEnrichment {
            follow_waiters: waiters,
            mut facets,
            mut current_graph_nodes,
            mut terminal_error_previews,
        } = enrichment;
        let mut by_parent: std::collections::HashMap<
            &str,
            &crate::runtime_db::FollowWaiterSummary,
        > = std::collections::HashMap::new();
        let mut by_successor: std::collections::HashMap<
            &str,
            &crate::runtime_db::FollowWaiterSummary,
        > = std::collections::HashMap::new();
        for w in &waiters {
            by_parent.insert(w.parent_thread_id.as_str(), w);
            if let Some(succ) = &w.parent_successor_thread_id {
                by_successor.insert(succ.as_str(), w);
            }
        }
        items
            .into_iter()
            .map(|item| {
                let (execution, acts, acts_error) =
                    self.list_row_execution(&item.kind, &item.thread_id);
                let follow = if item.status == ThreadStatus::Continued.as_str() {
                    by_parent
                        .get(item.thread_id.as_str())
                        .map(|w| FollowFact::suspended_parent_summary(w))
                } else {
                    None
                }
                .or_else(|| {
                    by_successor
                        .get(item.thread_id.as_str())
                        .map(|w| FollowFact::resume_successor_live_summary(w))
                });
                let project = item
                    .project_root
                    .as_deref()
                    .map(Path::new)
                    .map(project_summary);
                let pending = self.pending_input(&item.thread_id);
                let facets: std::collections::BTreeMap<String, String> = facets
                    .remove(&item.thread_id)
                    .unwrap_or_default()
                    .into_iter()
                    .collect();
                let title = facets.get(TITLE_FACET_KEY).cloned();
                let current_node = current_graph_nodes
                    .remove(&item.thread_id)
                    .map(|(node, step)| CurrentNode { node, step });
                // Both causes stay: a failed thread's terminal summary and an
                // unreadable seal.
                let terminal = terminal_error_previews
                    .remove(&item.thread_id)
                    .and_then(|raw| terminal_error_summary(&raw));
                let error = combine_row_errors(terminal, acts_error);
                ThreadListView {
                    item,
                    execution,
                    acts,
                    follow,
                    project,
                    pending,
                    facets,
                    title,
                    current_node,
                    error,
                }
            })
            .collect()
    }

    fn thread_list_item_matches_filter(
        item: &ThreadListItem,
        filter: &ryeos_state::queries::ThreadListFilter,
        facets: &std::collections::HashMap<String, Vec<(String, String)>>,
    ) -> bool {
        if let Some(principal) = &filter.principal
            && item.requested_by.as_deref() != Some(principal.as_str())
        {
            return false;
        }
        if let Some(status) = &filter.status
            && !item.status.contains(status)
        {
            return false;
        }
        if let Some(kind) = &filter.kind
            && !item.kind.contains(kind)
        {
            return false;
        }
        if let Some(requested_by) = &filter.requested_by
            && !item
                .requested_by
                .as_deref()
                .is_some_and(|value| value.contains(requested_by))
        {
            return false;
        }
        if filter
            .exclude_item_prefixes
            .iter()
            .any(|prefix| item.item_ref.starts_with(prefix))
        {
            return false;
        }
        if filter.exclude_kinds.contains(&item.kind) {
            return false;
        }
        if let Some(project_roots) = &filter.project_roots
            && !item
                .project_root
                .as_deref()
                .is_some_and(|root| project_roots.iter().any(|scope| Path::new(root) == scope))
        {
            return false;
        }
        if let Some((key, value)) = &filter.facet {
            let has_facet = facets
                .get(&item.thread_id)
                .is_some_and(|rows| rows.iter().any(|(k, v)| k == key && v == value));
            if !has_facet {
                return false;
            }
        }
        true
    }

    /// `get_thread` for client-facing callers: the projection plus its
    /// daemon-authored execution facts, follow lineage, and staged-input depth.
    pub fn get_thread_view(&self, thread_id: &str) -> Result<Option<ThreadView>> {
        self.get_thread(thread_id)?
            .map(|t| self.decorate_thread(t))
            .transpose()
    }

    pub fn get_thread_result(&self, thread_id: &str) -> Result<Option<ThreadResultRecord>> {
        self.state_store.get_thread_result(thread_id)
    }

    pub fn get_thread_terminal_authority(
        &self,
        thread_id: &str,
    ) -> Result<Option<crate::state_store::ThreadTerminalAuthority>> {
        self.state_store.get_thread_terminal_authority(thread_id)
    }

    pub fn list_thread_artifacts(&self, thread_id: &str) -> Result<Vec<ThreadArtifactRecord>> {
        self.state_store.list_thread_artifacts(thread_id)
    }

    pub fn build_execute_result(&self, thread_id: &str) -> Result<Option<ExecuteResponseResult>> {
        let result = self.state_store.get_thread_result(thread_id)?;
        let artifacts = self.state_store.list_thread_artifacts(thread_id)?;
        Ok(result.map(|result| ExecuteResponseResult {
            outcome_code: result.outcome_code,
            result: result.result,
            error: result.error,
            artifacts,
        }))
    }

    #[tracing::instrument(
        level = "debug",
        name = "thread:request_continuation",
        skip(self, params),
        fields(thread_id = %params.thread_id)
    )]
    pub fn request_continuation_with_events(
        &self,
        params: &ThreadContinuationParams,
        successor_thread_id: &str,
        expected_resume_context: &crate::launch_metadata::ResumeContext,
        successor_launch_metadata: &crate::launch_metadata::RuntimeLaunchMetadata,
        initial_events: Vec<NewEventRecord>,
    ) -> Result<ThreadContinuationResult> {
        validate_thread_id_format(successor_thread_id)?;
        let source = self
            .get_thread(&params.thread_id)?
            .ok_or_else(|| anyhow!("source thread not found: {}", params.thread_id))?;

        // Kind policy (a daemon concern, not state-store): only a
        // `supports_continuation` kind can chain-fold. The running-source and
        // captured-`ResumeContext` invariants are enforced authoritatively under
        // the write permit + lock by `create_machine_continuation`.
        let profile = self.kind_profiles().get(&source.kind);
        if !profile.is_some_and(|p| p.supports_continuation) {
            bail!("continuation is not supported for kind '{}'", source.kind);
        }

        // Create successor thread in the same chain
        let successor_record = NewThreadRecord {
            thread_id: successor_thread_id.to_string(),
            chain_root_id: source.chain_root_id.clone(),
            kind: source.kind.clone(),
            item_ref: source.item_ref.clone(),
            executor_ref: source.executor_ref.clone(),
            launch_mode: source.launch_mode.clone(),
            current_site_id: source.current_site_id.clone(),
            origin_site_id: source.origin_site_id.clone(),
            upstream_thread_id: Some(source.thread_id.clone()),
            requested_by: source.requested_by.clone(),
            backend_kind: successor_launch_metadata.launch_driver,
            project_root: source.project_root.as_ref().map(PathBuf::from),
            base_project_snapshot_hash: expected_resume_context
                .project_authority
                .operational_snapshot_projection()
                .map(str::to_owned),
            project_authority: expected_resume_context.project_authority.clone(),
            usage_subject: None,
            usage_subject_asserted_by: None,
            captured_history_policy: None,
            owner: None,
        };

        // One atomic op under the state store's write permit + lock: re-verify the
        // source is still `running`, require its captured `ResumeContext`, create
        // the successor, seed the successor's launch identity (runtime-db writes
        // first), then settle the source `continued`. A race or seed failure
        // aborts with the source still running — never `continued` behind an
        // unlaunchable successor.
        let (persisted, successor) = self.state_store.create_machine_continuation_with_events(
            &successor_record,
            &source.thread_id,
            &source.chain_root_id,
            params.reason.as_deref(),
            expected_resume_context,
            successor_launch_metadata,
            initial_events,
        )?;
        self.publish_records(&persisted);

        Ok(ThreadContinuationResult {
            source_thread_id: source.thread_id,
            successor_thread_id: successor.thread_id.clone(),
            chain_root_id: source.chain_root_id,
            successor,
        })
    }

    pub fn request_continuation_with_project_generation(
        &self,
        params: &ThreadContinuationParams,
        successor_thread_id: &str,
        expected_resume_context: &crate::launch_metadata::ResumeContext,
        successor_launch_metadata: &crate::launch_metadata::RuntimeLaunchMetadata,
        source_result_snapshot_hash: Option<&str>,
        initial_events: Vec<NewEventRecord>,
    ) -> Result<ThreadContinuationResult> {
        validate_thread_id_format(successor_thread_id)?;
        validate_continued_completion(&params.completion)?;
        let source = self
            .get_thread(&params.thread_id)?
            .ok_or_else(|| anyhow!("source thread not found: {}", params.thread_id))?;
        let profile = self.kind_profiles().get(&source.kind);
        if !profile.is_some_and(|profile| profile.supports_continuation) {
            bail!("continuation is not supported for kind '{}'", source.kind);
        }
        let successor_record = NewThreadRecord {
            thread_id: successor_thread_id.to_string(),
            chain_root_id: source.chain_root_id.clone(),
            kind: source.kind.clone(),
            item_ref: source.item_ref.clone(),
            executor_ref: source.executor_ref.clone(),
            launch_mode: source.launch_mode.clone(),
            current_site_id: source.current_site_id.clone(),
            origin_site_id: source.origin_site_id.clone(),
            upstream_thread_id: Some(source.thread_id.clone()),
            requested_by: source.requested_by.clone(),
            backend_kind: successor_launch_metadata.launch_driver,
            project_root: source.project_root.as_ref().map(PathBuf::from),
            base_project_snapshot_hash: expected_resume_context
                .project_authority
                .operational_snapshot_projection()
                .map(str::to_owned),
            project_authority: expected_resume_context.project_authority.clone(),
            usage_subject: None,
            usage_subject_asserted_by: None,
            captured_history_policy: None,
            owner: None,
        };
        let (persisted, successor) = self
            .state_store
            .create_machine_continuation_with_project_generation(
                &successor_record,
                &source.thread_id,
                &source.chain_root_id,
                params.reason.as_deref(),
                expected_resume_context,
                successor_launch_metadata,
                source_result_snapshot_hash,
                initial_events,
            )?;
        self.publish_records(&persisted);
        Ok(ThreadContinuationResult {
            source_thread_id: source.thread_id,
            successor_thread_id: successor.thread_id.clone(),
            chain_root_id: source.chain_root_id,
            successor,
        })
    }

    /// Create a parent's follow-resume successor (created, NOT launched) and
    /// settle the parent `continued` in one atomic op, then publish the resulting
    /// events. The daemon follow keystone calls this to suspend the parent; the
    /// successor is launched later, on child-terminal, by the follow-resume path.
    /// Wraps the raw state-store op so event publishing stays a lifecycle concern.
    pub fn create_follow_resume_successor(
        &self,
        successor: &NewThreadRecord,
        source_thread_id: &str,
        chain_root_id: &str,
        completion: &ryeos_runtime::TerminalCompletion,
        successor_launch_metadata: &crate::launch_metadata::RuntimeLaunchMetadata,
        result_generation: Option<&ryeos_state::objects::WorkspaceGenerationPair>,
    ) -> Result<()> {
        validate_continued_completion(completion)?;
        let persisted = self
            .state_store
            .create_follow_resume_successor_with_launch_metadata(
                successor,
                source_thread_id,
                chain_root_id,
                successor_launch_metadata,
                result_generation,
            )?;
        self.publish_records(&persisted);
        Ok(())
    }

    #[tracing::instrument(
        level = "debug",
        name = "artifact:publish",
        skip(self, params),
        fields(
            thread_id = %params.thread_id,
            artifact_type = %params.artifact_type,
        )
    )]
    pub fn publish_artifact(&self, params: &ArtifactPublishParams) -> Result<ThreadArtifactRecord> {
        let (artifact, persisted) = self.state_store.publish_artifact(
            &params.thread_id,
            &NewArtifactRecord {
                artifact_type: params.artifact_type.clone(),
                uri: params.uri.clone(),
                content_hash: params.content_hash.clone(),
                metadata: params.metadata.clone(),
            },
        )?;
        self.publish_records(std::slice::from_ref(&persisted));
        Ok(artifact)
    }

    /// Materialize one opaque restore closure and append its conforming anchor
    /// milestone under a single state mutation guard. The runtime cannot forge
    /// this event through the ordinary append lane.
    pub fn publish_state_anchor(
        &self,
        params: &StateAnchorPublishParams,
    ) -> Result<StateAnchorPublication> {
        let publication = self.state_store.publish_state_anchor(params)?;
        self.publish_records(std::slice::from_ref(&publication.event));
        Ok(publication)
    }

    pub fn publish_project_observation(
        &self,
        params: &ryeos_runtime::ProjectObservationPublishParams,
        source_definition_ref: &str,
        source_effective_definition_digest: &str,
    ) -> Result<crate::state_store::ProjectObservationPublication> {
        let publication = self.state_store.publish_project_observation(
            params,
            source_definition_ref,
            source_effective_definition_digest,
        )?;
        if publication.inserted {
            self.publish_records(std::slice::from_ref(&publication.event));
        }
        Ok(publication)
    }

    pub fn publish_provider_call_observation(
        &self,
        thread_id: &str,
        draft: &ryeos_state::ProviderCallObservationDraft,
    ) -> Result<crate::state_store::ProviderCallObservationPublication> {
        let publication = self
            .state_store
            .publish_provider_call_observation(thread_id, draft)?;
        if publication.inserted {
            self.publish_records(std::slice::from_ref(&publication.event));
        }
        Ok(publication)
    }

    /// Append caller-supplied events to a running thread, then publish the
    /// persisted records live (persist-then-publish, same invariant as the
    /// lifecycle paths). Returns `None` when the thread is no longer running,
    /// so callers keep their own running-state error message. Routes seat
    /// braids and any other direct-append surface through one publish site.
    pub fn append_thread_events(
        &self,
        chain_root_id: &str,
        thread_id: &str,
        events: &[NewEventRecord],
    ) -> Result<Option<Vec<PersistedEventRecord>>> {
        let persisted =
            self.state_store
                .append_events_if_thread_running(chain_root_id, thread_id, events)?;
        if let Some(records) = &persisted {
            self.publish_records(records);
        }
        Ok(persisted)
    }

    pub fn append_thread_events_owned(
        &self,
        chain_root_id: &str,
        thread_id: &str,
        launch_owner: &str,
        events: &[NewEventRecord],
    ) -> Result<Option<Vec<PersistedEventRecord>>> {
        let persisted = self.state_store.append_events_if_thread_running_owned(
            chain_root_id,
            thread_id,
            events,
            launch_owner,
        )?;
        if let Some(records) = &persisted {
            self.publish_records(records);
        }
        Ok(persisted)
    }

    /// Persist and publish the daemon-authored authority audit for one claimed
    /// managed-runtime launch attempt. This is intentionally distinct from
    /// [`Self::append_thread_events`]: a continuation successor may still be
    /// `created` here, while runtime-authored events remain restricted to an
    /// already-`running` process.
    pub fn append_launch_attempt_audit(
        &self,
        chain_root_id: &str,
        thread_id: &str,
        events: &[NewEventRecord],
    ) -> Result<()> {
        let persisted =
            self.state_store
                .append_launch_attempt_audit(chain_root_id, thread_id, events)?;
        self.publish_records(&persisted);
        Ok(())
    }

    /// Persist and publish which root kind this claimed launch attempt's
    /// process inputs were laid out in (`process_input_root_selected`). Same
    /// fence as [`Self::append_launch_attempt_audit`]; names no path.
    pub fn record_process_input_root_selected(
        &self,
        thread_id: &str,
        root: ryeos_engine::execution_contract::ProcessInputRootKind,
    ) -> Result<()> {
        let thread = self
            .state_store
            .get_thread(thread_id)?
            .ok_or_else(|| anyhow!("process input root thread not found: {thread_id}"))?;
        let persisted = self.state_store.append_process_input_root_selected(
            &thread.chain_root_id,
            thread_id,
            root,
        )?;
        self.publish_records(&persisted);
        Ok(())
    }

    /// Record, on a resumed live-root run, that its recorded directory
    /// identity was not compared with the re-admitted directory
    /// (`live_root_identity_unchecked`), and publish it. `reason` is the
    /// closed name of why the numbers were not comparable.
    pub fn record_live_root_identity_unchecked(&self, thread_id: &str, reason: &str) -> Result<()> {
        let thread = self
            .state_store
            .get_thread(thread_id)?
            .ok_or_else(|| anyhow!("resumed thread not found: {thread_id}"))?;
        let event_type = ryeos_runtime::RuntimeEventType::LiveRootIdentityUnchecked;
        let persisted = self.state_store.append_events(
            &thread.chain_root_id,
            thread_id,
            &[NewEventRecord {
                event_type: event_type.as_str().to_owned(),
                storage_class: event_type.storage_class().as_str().to_owned(),
                payload: json!({ "reason": reason }),
            }],
        )?;
        self.publish_records(&persisted);
        Ok(())
    }

    /// Persist and publish the read-declaring tools of this launch attempt's
    /// inventory (`launch_tool_reads`). Same fence as
    /// [`Self::append_launch_attempt_audit`].
    pub fn record_launch_tool_reads(
        &self,
        thread_id: &str,
        payload: &ryeos_engine::execution_contract::LaunchToolReadsPayload,
    ) -> Result<()> {
        let thread = self
            .state_store
            .get_thread(thread_id)?
            .ok_or_else(|| anyhow!("launch tool reads thread not found: {thread_id}"))?;
        let persisted =
            self.state_store
                .append_launch_tool_reads(&thread.chain_root_id, thread_id, payload)?;
        self.publish_records(&persisted);
        Ok(())
    }

    /// Record one portable cross-chain parent→child edge exactly once and
    /// publish it only after the signed authoritative append succeeds.
    pub fn append_child_thread_spawned_once(
        &self,
        chain_root_id: &str,
        parent_thread_id: &str,
        child_thread_id: &str,
        payload: Value,
    ) -> Result<ChildLineageAppendOutcome> {
        let result = self.state_store.append_child_thread_spawned_once(
            chain_root_id,
            parent_thread_id,
            child_thread_id,
            payload,
        )?;
        if result.outcome == ChildLineageAppendOutcome::Appended {
            self.publish_records(&result.persisted);
        }
        Ok(result.outcome)
    }

    pub fn list_threads(&self, limit: usize) -> Result<Value> {
        let threads = self.decorate_list_items(self.state_store.list_threads(limit)?)?;
        Ok(json!({ "threads": threads, "next_cursor": null }))
    }

    /// List threads with optional principal filtering, each decorated with
    /// daemon-authored execution facts. Typed counterpart to
    /// [`Self::list_threads_filtered`] for callers that consume the rows
    /// directly rather than the `threads.list` service envelope.
    ///
    /// When `filter_principal` is `Some(fp)`, only threads with
    /// `requested_by = fp` are returned. `None` returns all threads
    /// (internal callers that intentionally request an unfiltered view).
    pub fn list_thread_views_filtered(
        &self,
        limit: usize,
        filter_principal: Option<&str>,
    ) -> Result<Vec<ThreadListView>> {
        self.decorate_list_items(
            self.state_store
                .list_threads_filtered(limit, filter_principal)?,
        )
    }

    /// As [`Self::list_thread_views_filtered`] but with an explicit sort — the
    /// watch console requests [`ryeos_state::queries::ThreadSort::Watch`]
    /// (active-first, newest) while the default list/CLI order is unchanged.
    pub fn list_thread_views_sorted(
        &self,
        limit: usize,
        filter_principal: Option<&str>,
        sort: ryeos_state::queries::ThreadSort,
    ) -> Result<Vec<ThreadListView>> {
        self.decorate_list_items(self.state_store.list_threads_sorted(
            limit,
            filter_principal,
            sort,
        )?)
    }

    /// As [`Self::list_thread_views_sorted`] but with the full optional filter
    /// set (status / kind / requested_by) the operator dashboard narrows by.
    pub fn list_thread_views_query(
        &self,
        limit: usize,
        filter: &ryeos_state::queries::ThreadListFilter,
        sort: ryeos_state::queries::ThreadSort,
    ) -> Result<Vec<ThreadListView>> {
        let mut items = self.state_store.list_threads_query(limit, filter, sort)?;
        if filter.active_only || filter.project_roots.is_some() {
            let crate::state_store::FollowParentListSnapshot { waiters, parents } =
                self.state_store.follow_parent_list_snapshot()?;
            let mut enrichment_ids = items
                .iter()
                .map(|item| item.thread_id.clone())
                .collect::<Vec<_>>();
            enrichment_ids.extend(parents.iter().map(|item| item.thread_id.clone()));
            enrichment_ids.sort();
            enrichment_ids.dedup();
            let enrichment = self
                .state_store
                .thread_list_enrichment_with_waiters(&enrichment_ids, waiters)?;
            let mut seen = items
                .iter()
                .map(|item| item.thread_id.clone())
                .collect::<std::collections::BTreeSet<_>>();
            let mut suspended = std::collections::BTreeSet::new();
            for item in parents {
                if item.status != ThreadStatus::Continued.as_str()
                    || !Self::thread_list_item_matches_filter(&item, filter, &enrichment.facets)
                {
                    continue;
                }
                // A matching continued parent may already be in the SQL page,
                // but the live waiter still makes it effectively active for
                // Watch ordering.
                suspended.insert(item.thread_id.clone());
                if seen.insert(item.thread_id.clone()) {
                    items.push(item);
                }
            }
            if sort == ryeos_state::queries::ThreadSort::Watch {
                items.sort_by(|a, b| {
                    let a_terminal = ryeos_state::objects::ThreadStatus::from_str_lossy(&a.status)
                        .is_some_and(|status| status.is_terminal())
                        && !suspended.contains(&a.thread_id);
                    let b_terminal = ryeos_state::objects::ThreadStatus::from_str_lossy(&b.status)
                        .is_some_and(|status| status.is_terminal())
                        && !suspended.contains(&b.thread_id);
                    a_terminal
                        .cmp(&b_terminal)
                        .then_with(|| b.created_at.cmp(&a.created_at))
                });
            } else {
                sort_thread_list_items(&mut items, sort);
            }
            items.truncate(limit);
            return Ok(self.decorate_list_items_with_enrichment(items, enrichment));
        }
        self.decorate_list_items(items)
    }

    /// Resolve any selected thread into its bounded execution tree, decorating
    /// every structural row through the same batched follow/current-node path
    /// as the history dashboard.
    pub fn execution_tree(
        &self,
        selected_thread_id: &str,
        max_depth: usize,
        max_nodes: usize,
    ) -> Result<ExecutionTreeResult> {
        let page = self
            .state_store
            .execution_tree(selected_thread_id, max_depth, max_nodes)?;
        // A DAG fan-in emits one structural row per path. Decorate each thread
        // exactly once, then reuse that page-scoped live snapshot for every
        // path. Decorating duplicate rows independently can observe different
        // facets/current-node/pending state within one response, and the field
        // projection must never receive divergent facts for one thread id.
        let mut seen = std::collections::BTreeSet::new();
        let mut items = Vec::new();
        let mut paths = Vec::with_capacity(page.items.len());
        for item in page.items {
            let thread_id = item.item.thread_id.clone();
            paths.push((
                thread_id.clone(),
                ExecutionTreePosition {
                    parent_thread_id: item.tree_parent_thread_id,
                    relation: item.relation,
                    depth: item.depth,
                    has_children: item.has_children,
                },
            ));
            if seen.insert(thread_id) {
                items.push(item.item);
            }
        }
        let decorated = self.decorate_list_items(items)?;
        let threads = expand_execution_tree_paths(decorated, paths)?;
        let root_thread_id = threads.first().map(|row| row.thread.item.thread_id.clone());
        Ok(ExecutionTreeResult {
            root_thread_id,
            threads,
            truncated: page.truncated,
        })
    }

    /// `threads.list` service envelope: the decorated rows plus a cursor.
    pub fn list_threads_filtered(
        &self,
        limit: usize,
        filter_principal: Option<&str>,
    ) -> Result<Value> {
        let threads = self.list_thread_views_filtered(limit, filter_principal)?;
        Ok(json!({ "threads": threads, "next_cursor": null }))
    }

    /// As [`Self::list_threads_filtered`] but with an explicit sort — the
    /// public `threads.list` exposes `newest` ("what just ran"; the limit
    /// truncates, so oldest-first + limit returns the OLDEST rows) and
    /// `watch` alongside the default oldest-first order.
    pub fn list_threads_filtered_sorted(
        &self,
        limit: usize,
        filter_principal: Option<&str>,
        sort: ryeos_state::queries::ThreadSort,
    ) -> Result<Value> {
        let threads = self.list_thread_views_sorted(limit, filter_principal, sort)?;
        Ok(json!({ "threads": threads, "next_cursor": null }))
    }

    /// As [`Self::list_threads_filtered_sorted`] but also narrows to a cohort
    /// facet (`key == value`, e.g. `fleet=<run id>`) when one is given — the
    /// fleet-membership query, on top of the owner-scope principal.
    pub fn list_threads_filtered_sorted_facet(
        &self,
        limit: usize,
        filter_principal: Option<&str>,
        facet: Option<(String, String)>,
        sort: ryeos_state::queries::ThreadSort,
    ) -> Result<Value> {
        let filter = ryeos_state::queries::ThreadListFilter {
            principal: filter_principal.map(str::to_string),
            facet,
            ..Default::default()
        };
        let threads = self.list_thread_views_query(limit, &filter, sort)?;
        Ok(json!({ "threads": threads, "next_cursor": null }))
    }

    pub fn list_children(&self, thread_id: &str) -> Result<Vec<ThreadView>> {
        self.state_store
            .list_thread_children(thread_id)?
            .into_iter()
            .map(|thread| self.decorate_thread(thread))
            .collect()
    }

    pub fn get_chain(&self, thread_id: &str) -> Result<Option<ThreadChainResult>> {
        let Some(thread) = self.get_thread(thread_id)? else {
            return Ok(None);
        };

        let threads = self
            .state_store
            .list_chain_threads(&thread.chain_root_id)?
            .into_iter()
            .map(|thread| self.decorate_thread(thread))
            .collect::<Result<Vec<_>>>()?;
        Ok(Some(ThreadChainResult {
            threads,
            edges: self.state_store.list_chain_edges(&thread.chain_root_id)?,
        }))
    }
}

/// Build the managed follow-terminal envelope shape
/// (`{success, child_thread_id, status, result, outputs, warnings, cost}`) from
/// a runtime's RAW terminal fields. `raw_cost` is the runtime's own cost object
/// (not the lossy re-serialized `FinalCost`). A failure carries its cause in
/// `result` because the managed envelope has no separate error field.
pub fn managed_runtime_envelope(
    child_thread_id: &str,
    status: &str,
    result: Option<&Value>,
    error: Option<&Value>,
    raw_cost: Option<&Value>,
    outputs: &Value,
    warnings: &[String],
) -> Value {
    let success = status == ryeos_state::objects::ThreadStatus::Completed.as_str();
    let payload = result.or(error).cloned().unwrap_or(Value::Null);
    json!({
        "success": success,
        "child_thread_id": child_thread_id,
        "status": status,
        "result": payload,
        "outputs": outputs,
        "warnings": warnings,
        "cost": raw_cost.cloned(),
    })
}

/// Longest result text a `child_thread_settled` event carries.
const CHILD_THREAD_SETTLED_SUMMARY_BYTES: usize = 2 * 1024;

/// The idempotence key of one child's settlement event: the follow and the
/// child thread the parent's `child_thread_spawned` named.
fn child_thread_settled_operation_id(
    follow_key: &str,
    child: &crate::runtime_db::FollowWaiterChild,
) -> Result<String> {
    ryeos_state::objects::canonical_value_digest(&json!({
        "schema": "ryeos.child_thread_settled.v1",
        "follow_key": follow_key,
        "child_thread_id": child.child_thread_id,
    }))
}

/// Cut `text` to at most `limit` bytes on a UTF-8 boundary, reporting whether
/// anything was removed.
fn cut_on_char_boundary(text: &str, limit: usize) -> (&str, bool) {
    if text.len() <= limit {
        return (text, false);
    }
    let mut end = limit;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    (&text[..end], true)
}

/// The `child_thread_settled` payload for one followed child, built from the
/// compact terminal envelope stored on its follow waiter. `child_thread_id` is
/// the id the follow's `child_thread_spawned` named. `outcome_kind` is always
/// present: a worker child reports its own closed kind, any other child the
/// kind its terminal status implies. `result_summary` is the leading part of
/// the worker's result text, bounded at 2 KiB; `truncated` is set when the
/// worker already truncated its text or this summary cut it.
fn child_thread_settled_payload(
    waiter: &crate::runtime_db::FollowWaiter,
    child: &crate::runtime_db::FollowWaiterChild,
    envelope: &Value,
) -> Result<Value> {
    let decoded = ryeos_runtime::envelope::decode_follow_terminal_envelope(envelope)
        .map_err(anyhow::Error::msg)?;
    let outcome_kind = decoded
        .result
        .get("outcome_kind")
        .and_then(Value::as_str)
        .unwrap_or_else(|| ryeos_runtime::envelope::status_outcome_kind(decoded.status));
    let worker_result = decoded.result.get("result");
    let text = worker_result
        .and_then(|result| result.pointer("/result/text"))
        .and_then(Value::as_str);
    let worker_truncated = worker_result
        .and_then(|result| result.pointer("/result/truncated"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let (summary, cut) = match text {
        Some(text) => {
            let (summary, cut) = cut_on_char_boundary(text, CHILD_THREAD_SETTLED_SUMMARY_BYTES);
            (Value::String(summary.to_owned()), cut)
        }
        None => (Value::Null, false),
    };
    Ok(json!({
        "child_thread_id": child.child_thread_id,
        "follow_key": waiter.follow_key,
        "node": waiter.follow_node,
        "cohort_index": child.item_index,
        "status": decoded.status.as_str(),
        "outcome_kind": outcome_kind,
        "result_summary": summary,
        "truncated": worker_truncated || cut,
        "cost": decoded.cost,
    }))
}

/// Marker code stored in a degraded follow envelope's result + warnings so the
/// loss of the canonical envelope is visible in-band, not just in logs.
pub const DEGRADED_FOLLOW_ENVELOPE_CODE: &str = "degraded_follow_child_terminal_envelope";

/// Build a DEGRADED FAILURE envelope for a follow child that finalized without a
/// canonical runtime envelope (outputs/warnings unavailable — e.g. a cancel /
/// reconcile / pre-run finalize, or an old runtime). Deliberately `success:false`
/// so the parent's resume takes its child-failure / on_error path rather than
/// resuming with silently-missing outputs. Used ONLY when a real waiter would
/// otherwise consume an unmarked result.
fn degraded_follow_envelope(
    child_thread_id: &str,
    child_status: &str,
    child_result: Option<&Value>,
    child_error: Option<&Value>,
    final_cost: Option<&ryeos_engine::contracts::FinalCost>,
) -> Value {
    let status = ryeos_runtime::envelope::RuntimeResultStatus::Failed;
    let raw_cost = final_cost.map(|c| {
        json!({
            "input_tokens": c.input_tokens,
            "output_tokens": c.output_tokens,
            "total_usd": c.spend,
        })
    });
    // A child whose terminal error is already a valid runtime failure that
    // names this child (a refused launch records one) is reported as that
    // failure, so a follower reads its code and origin. Anything else keeps the
    // marked wrapper.
    let typed_failure = child_error
        .and_then(|error| {
            serde_json::from_value::<ryeos_runtime::RuntimeFailure>(error.clone()).ok()
        })
        .filter(|failure| {
            failure.validate().is_ok() && failure.diagnostic_locator.thread_id == child_thread_id
        });
    let result_value = match typed_failure {
        Some(failure) => serde_json::to_value(failure).expect("runtime failure serializes"),
        None => json!({
            "code": DEGRADED_FOLLOW_ENVELOPE_CODE,
            "message": "follow child finalized without a canonical runtime envelope; \
                        outputs/warnings unavailable",
            "child_status": child_status,
            "child_result": child_result.or(child_error).cloned().unwrap_or(Value::Null),
        }),
    };
    json!({
        "success": false,
        "child_thread_id": child_thread_id,
        "status": status,
        "result": result_value,
        "outputs": Value::Null,
        "warnings": [DEGRADED_FOLLOW_ENVELOPE_CODE],
        "cost": raw_cost,
    })
}

fn artifact_to_record(artifact: &ExecutionArtifact) -> NewArtifactRecord {
    NewArtifactRecord {
        artifact_type: artifact.artifact_type.clone(),
        uri: artifact.uri.clone(),
        content_hash: artifact.content_hash.clone(),
        metadata: artifact.metadata.clone(),
    }
}

/// Mints a fresh `T-{uuid}` thread id. 16 random bytes from `OsRng`.
/// Collision probability is operationally negligible; `state_store`
/// has `thread_id TEXT PRIMARY KEY` so an unlikely duplicate fails loudly.
pub fn new_thread_id() -> String {
    let mut bytes = [0u8; 16];
    OsRng.fill_bytes(&mut bytes);
    format!(
        "T-{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15]
    )
}

/// Resolve a canonical item ref through the engine.
pub struct ResolveRootExecutionParams<'a> {
    pub engine: &'a Arc<Engine>,
    pub plan_context: PlanContext,
    pub project_binding: AdmittedProjectBinding,
    pub node_history_policy: &'a ResolvedNodeThreadHistoryPolicy,
    pub item_ref: &'a str,
    pub ref_bindings: BTreeMap<String, String>,
    pub product_selections:
        ryeos_state::external_content::products::composition::ProductSelectionInputs,
    pub launch_mode: &'a str,
    pub parameters: Value,
    pub usage_subject: Option<UsageSubject>,
    pub usage_subject_asserted_by: Option<String>,
    /// True only when the caller will mint a new chain root. Continuations and
    /// existing-row relaunches inherit captured root policy and must not
    /// reinterpret current authored history content.
    pub creates_chain_root: bool,
}

fn resolve_root_attestation(
    engine: &Arc<Engine>,
    plan_context: &PlanContext,
    project_binding: &AdmittedProjectBinding,
    canonical_ref: &CanonicalRef,
) -> Result<(
    ryeos_engine::engine::VerifiedArtifactAttestation,
    Option<Arc<ryeos_engine::engine::AdmittedRequestAuthoritySnapshot>>,
)> {
    let admitted_request_snapshot =
        project_binding.admit_request_authority_snapshot(engine, plan_context)?;
    let attestation = match admitted_request_snapshot.as_ref() {
        Some(authority) => {
            let project_root = project_binding.execution_workspace().ok_or_else(|| {
                anyhow!("content-addressed root resolution has no execution workspace")
            })?;
            engine
                .resolve_attested_under_admitted_authority(
                    plan_context,
                    canonical_ref,
                    project_root,
                    authority,
                )
                .map_err(|error| {
                    anyhow!("content-addressed root resolution/verification failed: {error}")
                })?
        }
        None => {
            let resolved = engine
                .resolve(plan_context, canonical_ref)
                .map_err(|error| anyhow!("resolution failed: {error}"))?;
            engine
                .verify_attested(plan_context, resolved)
                .map_err(|error| anyhow!("verification failed: {error}"))?
        }
    };
    Ok((attestation, admitted_request_snapshot))
}

pub fn resolve_root_execution(
    params: ResolveRootExecutionParams<'_>,
) -> Result<ResolvedExecutionRequest> {
    let ResolveRootExecutionParams {
        engine,
        plan_context,
        project_binding,
        node_history_policy,
        item_ref,
        ref_bindings,
        product_selections,
        launch_mode,
        parameters,
        usage_subject,
        usage_subject_asserted_by,
        creates_chain_root,
    } = params;
    let plan_ctx = plan_context;
    project_binding.validate_for(engine, &plan_ctx)?;
    let requested_by = plan_principal_identifier(&plan_ctx).to_string();
    validate_principal_identifier("root execution acting principal", &requested_by)?;

    let canonical_ref =
        CanonicalRef::parse(item_ref).map_err(|e| anyhow!("invalid item ref: {e}"))?;

    validate_launch_mode(launch_mode)?;

    if !creates_chain_root
        && project_binding
            .subject_resolution_authority()
            .operational_generation()
            .is_some()
    {
        bail!(
            "content-addressed continuation has no sealed root admission; current project paths cannot reconstruct it"
        );
    }
    let (verified_attestation, admitted_request_snapshot) =
        resolve_root_attestation(engine, &plan_ctx, &project_binding, &canonical_ref)?;
    let resolved = verified_attestation.verified_subject().resolved.clone();

    let thread_kind = engine
        .kinds
        .get(&resolved.kind)
        .and_then(|schema| schema.execution())
        .and_then(|execution| execution.thread_profile.as_ref())
        .map(|profile| profile.name.clone())
        .ok_or_else(|| {
            anyhow!(
                "root item `{}` has no execution thread profile in its verified kind schema",
                resolved.canonical_ref
            )
        })?;

    let root_admission = creates_chain_root
        .then(|| {
            admit_verified_root_execution_inner(
                engine,
                &plan_ctx,
                &plan_ctx,
                project_binding,
                Arc::new(verified_attestation),
                node_history_policy,
                thread_kind.clone(),
                ref_bindings.clone(),
                product_selections.clone(),
                usage_subject.clone(),
                usage_subject_asserted_by.clone(),
                None,
                None,
                None,
                admitted_request_snapshot,
            )
        })
        .transpose()?;

    match root_admission {
        Some(admission) => admission.execution_request(
            RootExecutionRoute::RootExecutorChain,
            launch_mode.to_string(),
            parameters,
        ),
        None => {
            let executor_ref = resolved
                .metadata
                .executor_id
                .clone()
                .ok_or_else(|| {
                    anyhow!(
                        "root item `{}` is not directly executable because it has no root executor_id or declares `executor_id: null`; terminal executors end an executor chain. Define a wrapper tool with `executor_id: \"@subprocess\"` and a `config:` block, then execute the wrapper.",
                        item_ref
                    )
                })?;
            let root_raw_content_digest = resolved.raw_content_digest.clone();
            Ok(ResolvedExecutionRequest {
                kind: thread_kind,
                item_ref: item_ref.to_string(),
                executor_ref,
                launch_mode: launch_mode.to_string(),
                current_site_id: plan_ctx.current_site_id.clone(),
                origin_site_id: plan_ctx.origin_site_id.clone(),
                target_site_id: None,
                requested_by: Some(requested_by),
                usage_subject,
                usage_subject_asserted_by,
                run_owner: None,
                parameters,
                ref_bindings,
                product_selections,
                resolved_item: resolved,
                root_raw_content_digest,
                plan_context: plan_ctx,
                root_admission: None,
            })
        }
    }
}

/// Resolve a concrete history contract from the verified effective item used
/// by a non-execution root. This must run before root persistence.
///
/// Non-execution roots can legitimately bind subjects such as surfaces whose
/// kind has no `execution` block. They still use the normal effective-item
/// resolution, trust, and composition substrate; only executable launches use
/// the stricter `run_resolution_pipeline` entry point.
pub fn resolve_thread_history_policy(
    engine: &Engine,
    plan_context: &PlanContext,
    resolved_item: &ResolvedItem,
    node_history_policy: &ResolvedNodeThreadHistoryPolicy,
) -> Result<ResolvedThreadHistoryPolicy> {
    let verified = engine
        .verify(plan_context, resolved_item.clone())
        .map_err(|error| anyhow!("history-policy item verification failed: {error}"))?;
    let project_root = match &plan_context.project_context {
        ProjectContext::LocalPath { path } => Some(path.as_path()),
        ProjectContext::SnapshotHash { .. } | ProjectContext::ProjectRef { .. } => {
            resolved_item.materialized_project_root.as_deref()
        }
        ProjectContext::None => None,
    };
    let roots = engine.resolution_roots(
        project_root.map(Path::to_path_buf),
        verified.resolved.logical_project.clone(),
    );
    let request_snapshot = engine
        .effective_request_snapshot(project_root, &resolved_item.subject_resolution_authority)
        .map_err(|error| anyhow!("history-policy parser resolution failed: {error}"))?;
    let resolution = ryeos_engine::resolution::run_effective_item_pipeline(
        &resolved_item.canonical_ref,
        &engine.kinds,
        &request_snapshot.parser_dispatcher,
        &roots,
        &request_snapshot.trust_store,
        &engine.composers,
    )
    .map_err(|error| anyhow!("history-policy composition failed: {error}"))?;
    Ok(
        ryeos_engine::history_policy::resolve_launch_policy_from_resolution(
            &verified,
            &resolution,
            &engine.kinds,
            node_history_policy,
        )
        .map_err(|error| anyhow!("history-policy resolution failed: {error}"))?
        .history,
    )
}

/// [`resolve_thread_history_policy`] for an already verified live-project
/// subject whose project is read through `project_content`. Composition walks
/// project candidates from that authority only; `project_root` is the
/// coordinate it answers for and is never reopened as a pathname.
fn resolve_thread_history_policy_under_project_authority(
    engine: &Engine,
    verified: &VerifiedItem,
    project_root: &Path,
    project_content: &dyn ryeos_engine::project_content::AuthoritativeProjectContent,
    node_history_policy: &ResolvedNodeThreadHistoryPolicy,
) -> Result<ResolvedThreadHistoryPolicy> {
    let resolved_item = &verified.resolved;
    let roots = engine.resolution_roots(
        Some(project_root.to_path_buf()),
        resolved_item.logical_project.clone(),
    );
    let request_snapshot = engine
        .effective_request_snapshot_under_project_authority(
            project_root,
            project_content,
            &resolved_item.subject_resolution_authority,
        )
        .map_err(|error| anyhow!("history-policy parser resolution failed: {error}"))?;
    let (resolution, _probed_absences) =
        ryeos_engine::resolution::run_effective_item_pipeline_with_probes_under_project_authority(
            &resolved_item.canonical_ref,
            &engine.kinds,
            &request_snapshot.parser_dispatcher,
            &roots,
            &request_snapshot.trust_store,
            &engine.composers,
            project_root,
            project_content,
        )
        .map_err(|error| anyhow!("history-policy composition failed: {error}"))?;
    Ok(
        ryeos_engine::history_policy::resolve_launch_policy_from_resolution(
            verified,
            &resolution,
            &engine.kinds,
            node_history_policy,
        )
        .map_err(|error| anyhow!("history-policy resolution failed: {error}"))?
        .history,
    )
}

/// Build the immutable root contract from one engine-attested subject. The
/// composition pass is bound to the verified root digest by
/// `resolve_launch_policy_from_resolution`; an in-place edit between verify
/// and compose therefore fails instead of producing a mixed admission.
// Verified subject, node policy, usage attribution, bindings, and thread
// profile remain explicit at the root admission trust boundary.
pub fn admit_verified_root_execution(
    engine: &Arc<Engine>,
    execution_plan_context: &PlanContext,
    subject_plan_context: &PlanContext,
    project_binding: AdmittedProjectBinding,
    verified_subject: ryeos_engine::engine::VerifiedArtifactAttestation,
    node_history_policy: &ResolvedNodeThreadHistoryPolicy,
    thread_profile: String,
    ref_bindings: BTreeMap<String, String>,
    product_selections:
        ryeos_state::external_content::products::composition::ProductSelectionInputs,
    usage_subject: Option<UsageSubject>,
    usage_subject_asserted_by: Option<String>,
) -> Result<RootExecutionAdmission> {
    admit_verified_root_execution_inner(
        engine,
        execution_plan_context,
        subject_plan_context,
        project_binding,
        Arc::new(verified_subject),
        node_history_policy,
        thread_profile,
        ref_bindings,
        product_selections,
        usage_subject,
        usage_subject_asserted_by,
        None,
        None,
        None,
        None,
    )
}

/// Root admission with request-local timing boundaries. Authority and output
/// are identical to [`admit_verified_root_execution`]; the optional collector
/// only observes the deliberate re-verification and composition intervals.
pub fn admit_verified_root_execution_with_timings(
    engine: &Arc<Engine>,
    execution_plan_context: &PlanContext,
    subject_plan_context: &PlanContext,
    project_binding: AdmittedProjectBinding,
    verified_subject: Arc<ryeos_engine::engine::VerifiedArtifactAttestation>,
    node_history_policy: &ResolvedNodeThreadHistoryPolicy,
    thread_profile: String,
    ref_bindings: BTreeMap<String, String>,
    product_selections:
        ryeos_state::external_content::products::composition::ProductSelectionInputs,
    usage_subject: Option<UsageSubject>,
    usage_subject_asserted_by: Option<String>,
    launch_timings: Option<&crate::launch_stage_timings::LaunchStageTimings>,
    resolution_cache: Option<&crate::resolution_cache::ResolutionCache>,
    prevalidated_resolution_closure: Option<Arc<crate::resolution_cache::ResolvedClosure>>,
    admitted_request_snapshot: Option<Arc<ryeos_engine::engine::AdmittedRequestAuthoritySnapshot>>,
) -> Result<RootExecutionAdmission> {
    admit_verified_root_execution_inner(
        engine,
        execution_plan_context,
        subject_plan_context,
        project_binding,
        verified_subject,
        node_history_policy,
        thread_profile,
        ref_bindings,
        product_selections,
        usage_subject,
        usage_subject_asserted_by,
        launch_timings,
        resolution_cache,
        prevalidated_resolution_closure,
        admitted_request_snapshot,
    )
}

/// Exact verified subject plus its complete, attested resolution/composition
/// closure under one admitted project authority. This is the shared
/// threadless boundary used before local execution, in-process validation, and
/// remote forwarding. Turning it into durable execution authority is a
/// separate step.
#[derive(Debug, Clone)]
pub struct ValidatedRootResolution {
    verified_subject: VerifiedItem,
    resolution_closure: Arc<crate::resolution_cache::ResolvedClosure>,
    admitted_request_snapshot: Option<Arc<ryeos_engine::engine::AdmittedRequestAuthoritySnapshot>>,
}

impl ValidatedRootResolution {
    pub fn verified_subject(&self) -> &VerifiedItem {
        &self.verified_subject
    }

    pub fn resolution_closure(&self) -> &Arc<crate::resolution_cache::ResolvedClosure> {
        &self.resolution_closure
    }

    pub fn admitted_request_snapshot(
        &self,
    ) -> Option<&Arc<ryeos_engine::engine::AdmittedRequestAuthoritySnapshot>> {
        self.admitted_request_snapshot.as_ref()
    }
}

/// Resolve, verify, compose, and attest one root through the admission cache
/// without selecting an executor route or creating durable thread authority.
///
/// The opaque item attestation and, for pinned/COW projects, the state-issued
/// materialization proof are mandatory inputs. Cache hits are revalidated
/// against both before their closure can be returned.
pub fn validate_verified_root_resolution_with_timings(
    engine: &Arc<Engine>,
    subject_plan_context: &PlanContext,
    project_binding: &AdmittedProjectBinding,
    verified_attestation: Arc<ryeos_engine::engine::VerifiedArtifactAttestation>,
    launch_timings: Option<&crate::launch_stage_timings::LaunchStageTimings>,
    resolution_cache: Option<&crate::resolution_cache::ResolutionCache>,
    prevalidated_resolution_closure: Option<Arc<crate::resolution_cache::ResolvedClosure>>,
    admitted_request_snapshot: Option<Arc<ryeos_engine::engine::AdmittedRequestAuthoritySnapshot>>,
) -> Result<ValidatedRootResolution> {
    // Execution/project materialization authority and root-subject resolution
    // authority are independent. An augmentation worker, for example, executes
    // under its parent's project authority while its signed runtime descriptor
    // is deliberately admitted from bundle-only projectless resolution.
    // Validate the complete execution binding against its own sealed context,
    // then validate the subject context separately below.
    let mut binding_plan_context = subject_plan_context.clone();
    binding_plan_context.project_context = project_binding.project_context.clone();
    binding_plan_context.subject_resolution_authority =
        project_binding.subject_resolution_authority.clone();
    project_binding.validate_for(engine, &binding_plan_context)?;
    let subject_authority = if matches!(subject_plan_context.project_context, ProjectContext::None)
    {
        ryeos_engine::contracts::SubjectResolutionAuthority::Projectless
    } else {
        project_binding.subject_resolution_authority().clone()
    };
    subject_authority.validate_for_project_context(&subject_plan_context.project_context)?;
    let admitted_request_snapshot = match (
        admitted_request_snapshot,
        &subject_authority,
        project_binding.execution_workspace(),
        project_binding.pinned_materialization_proof(),
    ) {
        (Some(snapshot), _, _, _) => Some(snapshot),
        (None, authority, Some(project_root), Some(materialization))
            if authority.operational_generation().is_some() =>
        {
            Some(Arc::new(
                engine
                    .admit_request_authority_snapshot(
                        project_root,
                        &subject_authority,
                        materialization,
                    )
                    .map_err(anyhow::Error::new)
                    .context("admit pinned root request authority snapshot")?,
            ))
        }
        (None, authority, _, _) if authority.operational_generation().is_some() => {
            bail!("content-addressed root admission has no verified materialization authority")
        }
        (None, _, _, _) => None,
    };

    // Public verified data is evidence, never authority. Consume the opaque
    // engine attestation under the current/admitted authority every time.
    let reverify_timer = launch_timings
        .map(|timings| timings.nested("preflight_admission", "root_admission_attestation"));
    let verified_subject = match admitted_request_snapshot.as_ref() {
        Some(snapshot) => engine.consume_verified_attestation_under_admitted_authority(
            subject_plan_context,
            &verified_attestation,
            &subject_authority,
            snapshot,
        ),
        None => engine.consume_verified_attestation(
            subject_plan_context,
            &verified_attestation,
            &subject_authority,
        ),
    }
    .map_err(anyhow::Error::new)
    .context("root admission item attestation failed")?;
    drop(reverify_timer);

    let project_root = match &subject_plan_context.project_context {
        ProjectContext::LocalPath { path } => Some(path.as_path()),
        ProjectContext::SnapshotHash { .. } | ProjectContext::ProjectRef { .. } => verified_subject
            .resolved
            .materialized_project_root
            .as_deref(),
        ProjectContext::None => None,
    };
    let project_root_owned = project_root.map(Path::to_path_buf);
    let cache_key = if prevalidated_resolution_closure.is_some() {
        None
    } else {
        resolution_cache
            .map(|_| match admitted_request_snapshot.as_ref() {
                Some(snapshot) => Ok(
                    crate::resolution_cache::build_resolution_cache_key_from_snapshot(
                        engine,
                        &verified_subject.resolved.canonical_ref,
                        project_root,
                        snapshot
                            .authority_snapshot_for_root(project_root.ok_or_else(|| {
                                anyhow!("admitted pinned resolution key has no project root")
                            })?)
                            .map_err(anyhow::Error::new)
                            .context("validate admitted pinned resolution authority")?,
                    ),
                ),
                None => crate::resolution_cache::build_resolution_cache_key(
                    engine,
                    &verified_subject.resolved.canonical_ref,
                    subject_authority.clone(),
                    project_root,
                )
                .map(|(key, _)| key)
                .context("history-policy parser resolution failed"),
            })
            .transpose()?
    };
    let build_resolution_closure = || -> Result<(
        Arc<crate::resolution_cache::ResolvedClosure>,
        Vec<ryeos_engine::contracts::ProbedAbsence>,
    )> {
        let compose_timer = launch_timings.map(|timings| {
            timings.nested("preflight_admission", "root_admission_resolution_compose")
        });
        let verified_closure = match (
            admitted_request_snapshot.as_ref(),
            project_root_owned.clone(),
        ) {
            (Some(admitted), Some(project_root)) => engine
                .resolve_verified_resolution_closure_under_admitted_authority(
                    subject_plan_context,
                    &verified_attestation,
                    project_root,
                    admitted,
                ),
            _ => engine.resolve_verified_resolution_closure(
                subject_plan_context,
                &verified_attestation,
                project_root_owned.clone(),
            ),
        }
        .map_err(anyhow::Error::new)?;
        let (output, probed_absent, closure_attestation) = verified_closure.into_parts();
        drop(compose_timer);
        let materialization_lifeline = (!matches!(
            subject_authority,
            ryeos_engine::contracts::SubjectResolutionAuthority::Projectless
        ))
        .then(|| project_binding.materialization_lifeline())
        .flatten();
        let closure = Arc::new(
            crate::resolution_cache::ResolvedClosure::new_admitted_with_proof(
                output,
                subject_authority.clone(),
                project_root_owned.clone(),
                materialization_lifeline,
                Arc::new(closure_attestation),
                probed_absent.clone(),
            )?,
        );
        Ok((closure, probed_absent))
    };
    let resolution_closure = if let Some(closure) = prevalidated_resolution_closure {
        engine.validate_attested_resolution_closure(
            &verified_attestation,
            closure.output(),
            closure.probed_absent(),
            closure.resolution_root(),
            &subject_authority,
        )?;
        closure
    } else if let (Some(cache), Some(key)) = (resolution_cache, cache_key.as_ref()) {
        let cache_materialization = if matches!(
            subject_authority,
            ryeos_engine::contracts::SubjectResolutionAuthority::Projectless
        ) {
            crate::resolution_cache::ResolutionMaterializationBinding::admitted(
                ryeos_engine::contracts::SubjectResolutionAuthority::Projectless,
                None,
                None,
                None,
            )?
        } else {
            project_binding.resolution_materialization_binding()?
        };
        let mut mutable_authority_races = 0_usize;
        loop {
            let lookup_timer = launch_timings.map(|timings| {
                timings.nested(
                    "preflight_admission",
                    "root_admission_resolution_cache_lookup",
                )
            });
            let lookup = cache.begin_admitted(key, &cache_materialization)?;
            drop(lookup_timer);
            match lookup {
                crate::resolution_cache::ResolutionLookup::Hit(closure) => {
                    crate::resolution_cache::emit_resolution_cache_metric(
                        crate::resolution_cache::ResolutionCacheMetric::Root,
                        crate::resolution_cache::ResolutionCachePhase::Admission,
                        crate::resolution_cache::ResolutionCacheOutcome::Hit,
                        Some(crate::resolution_cache::ResolutionCacheReason::Ready),
                        0,
                    );
                    if let Some(attestation) = closure.verified_attestation() {
                        engine.validate_attested_resolution_closure(
                            attestation,
                            closure.output(),
                            closure.probed_absent(),
                            closure.resolution_root(),
                            &subject_authority,
                        )?;
                        break closure;
                    }
                    let canonical = match admitted_request_snapshot.as_ref() {
                        Some(authority) => {
                            let project_root = project_root_owned.clone().ok_or_else(|| {
                                anyhow!("content-addressed root cache upgrade has no project root")
                            })?;
                            engine.resolve_verified_resolution_closure_under_admitted_authority(
                                subject_plan_context,
                                &verified_attestation,
                                project_root,
                                authority,
                            )
                        }
                        None => engine.resolve_verified_resolution_closure(
                            subject_plan_context,
                            &verified_attestation,
                            project_root_owned.clone(),
                        ),
                    }
                    .map_err(anyhow::Error::new)?;
                    let (output, probed_absent, closure_attestation) = canonical.into_parts();
                    let materialization_lifeline = (!matches!(
                        subject_authority,
                        ryeos_engine::contracts::SubjectResolutionAuthority::Projectless
                    ))
                    .then(|| project_binding.materialization_lifeline())
                    .flatten();
                    let upgraded = Arc::new(
                        crate::resolution_cache::ResolvedClosure::new_admitted_with_proof(
                            output,
                            subject_authority.clone(),
                            project_root_owned.clone(),
                            materialization_lifeline,
                            Arc::new(closure_attestation),
                            probed_absent,
                        )?,
                    );
                    cache.attach_verified_attestation_if_same(key, &closure, upgraded.clone());
                    break upgraded;
                }
                crate::resolution_cache::ResolutionLookup::Wait(wait) => {
                    crate::resolution_cache::emit_resolution_cache_metric(
                        crate::resolution_cache::ResolutionCacheMetric::Root,
                        crate::resolution_cache::ResolutionCachePhase::Admission,
                        crate::resolution_cache::ResolutionCacheOutcome::SingleFlightWait,
                        None,
                        0,
                    );
                    if let Some(published) = wait.wait_blocking()? {
                        break published;
                    }
                    mutable_authority_races = mutable_authority_races.saturating_add(1);
                }
                crate::resolution_cache::ResolutionLookup::Build(fill) => {
                    crate::resolution_cache::emit_resolution_cache_metric(
                        crate::resolution_cache::ResolutionCacheMetric::Root,
                        crate::resolution_cache::ResolutionCachePhase::Admission,
                        crate::resolution_cache::ResolutionCacheOutcome::Miss,
                        None,
                        0,
                    );
                    let (closure, probed_absent) = match build_resolution_closure() {
                        Ok(built) => built,
                        Err(error) => {
                            let shared = match error.downcast::<ryeos_engine::error::EngineError>()
                            {
                                Ok(error) => fill.fail_error(error),
                                Err(error) => fill.fail_anyhow(error),
                            };
                            return Err(anyhow::Error::new(shared));
                        }
                    };
                    if let Some(published) = fill.complete(closure, probed_absent)? {
                        break published;
                    }
                    mutable_authority_races = mutable_authority_races.saturating_add(1);
                }
                crate::resolution_cache::ResolutionLookup::Bypass => {
                    crate::resolution_cache::emit_resolution_cache_metric(
                        crate::resolution_cache::ResolutionCacheMetric::Root,
                        crate::resolution_cache::ResolutionCachePhase::Admission,
                        crate::resolution_cache::ResolutionCacheOutcome::Bypass,
                        Some(crate::resolution_cache::ResolutionCacheReason::PendingCapacity),
                        0,
                    );
                    break build_resolution_closure()?.0;
                }
            }
            if mutable_authority_races > crate::resolution_cache::MAX_MUTABLE_AUTHORITY_RACE_RETRIES
            {
                bail!(
                    "root resolution changed repeatedly during admission; retry the launch against a stable live project"
                );
            }
        }
    } else {
        build_resolution_closure()?.0
    };
    project_binding.validate_resolution_closure_for_subject_authority(
        &resolution_closure,
        &subject_authority,
    )?;
    Ok(ValidatedRootResolution {
        verified_subject,
        resolution_closure,
        admitted_request_snapshot,
    })
}

fn admit_verified_root_execution_inner(
    engine: &Arc<Engine>,
    execution_plan_context: &PlanContext,
    subject_plan_context: &PlanContext,
    project_binding: AdmittedProjectBinding,
    verified_attestation: Arc<ryeos_engine::engine::VerifiedArtifactAttestation>,
    node_history_policy: &ResolvedNodeThreadHistoryPolicy,
    thread_profile: String,
    ref_bindings: BTreeMap<String, String>,
    product_selections:
        ryeos_state::external_content::products::composition::ProductSelectionInputs,
    usage_subject: Option<UsageSubject>,
    usage_subject_asserted_by: Option<String>,
    launch_timings: Option<&crate::launch_stage_timings::LaunchStageTimings>,
    resolution_cache: Option<&crate::resolution_cache::ResolutionCache>,
    prevalidated_resolution_closure: Option<Arc<crate::resolution_cache::ResolvedClosure>>,
    admitted_request_snapshot: Option<Arc<ryeos_engine::engine::AdmittedRequestAuthoritySnapshot>>,
) -> Result<RootExecutionAdmission> {
    project_binding.validate_for(engine, execution_plan_context)?;
    let non_project_context_mismatches =
        plan_context_mismatches(execution_plan_context, subject_plan_context)
            .into_iter()
            .filter(|field| !matches!(*field, "project_context" | "subject_resolution_authority"))
            .collect::<Vec<_>>();
    if !non_project_context_mismatches.is_empty() {
        bail!(
            "root subject resolution authority differs from execution planning authority in fields: {}",
            non_project_context_mismatches.join(", ")
        );
    }
    if execution_plan_context.project_context != subject_plan_context.project_context
        && (!matches!(&subject_plan_context.project_context, ProjectContext::None)
            || verified_attestation
                .verified_subject()
                .resolved
                .source_space
                != ItemSpace::Bundle)
    {
        bail!(
            "alternate root subject resolution scope is permitted only for an exact verified bundle subject with projectless resolution"
        );
    }
    validate_principal_identifier(
        "root admission planning principal",
        plan_principal_identifier(execution_plan_context),
    )?;
    let validated_resolution = validate_verified_root_resolution_with_timings(
        engine,
        subject_plan_context,
        &project_binding,
        verified_attestation,
        launch_timings,
        resolution_cache,
        prevalidated_resolution_closure,
        admitted_request_snapshot,
    )?;
    let ValidatedRootResolution {
        verified_subject,
        resolution_closure,
        admitted_request_snapshot,
    } = validated_resolution;
    let launch_policy = ryeos_engine::history_policy::resolve_launch_policy_from_resolution(
        &verified_subject,
        resolution_closure.output(),
        &engine.kinds,
        node_history_policy,
    )
    .map_err(|error| anyhow!("launch-policy resolution failed: {error}"))?;
    let history = launch_policy.history;
    let admission = RootExecutionAdmission {
        verified_subject,
        resolution_closure,
        plan_context: execution_plan_context.clone(),
        thread_profile,
        usage_subject,
        usage_subject_asserted_by,
        run_owner: None,
        ref_bindings,
        product_selections,
        captured_history_policy: capture_thread_history_policy(&history)?,
        resolved_history_policy: history,
        resolved_result_policy: launch_policy.result,
        project_binding,
        candidate_evaluation: None,
        qualification: None,
        authenticated_content_qualification_digest: None,
        request_trust: match admitted_request_snapshot.as_ref() {
            Some(admitted) => admitted.trust_store().clone(),
            None => engine.trust_store.snapshot(),
        },
        admitted_request_snapshot,
        selected_executor_route: None,
    };
    admission.ensure_matches_subject(
        engine,
        &admission.verified_subject,
        &admission.thread_profile,
    )?;
    Ok(admission)
}

/// The admission facts of a non-execution root apart from its project:
/// subject identity, acting principal and its scopes, sites, and protocol
/// profile are independent and stay explicit at this boundary.
#[derive(Debug, Clone)]
pub struct NonExecutionRootRequest<'a> {
    pub item_ref: &'a str,
    pub requested_by: &'a str,
    pub caller_scopes: Vec<String>,
    pub current_site_id: &'a str,
    pub origin_site_id: &'a str,
    pub thread_profile: String,
}

/// Resolve and capture policy for a non-execution root whose authoritative
/// subject is still a verified item (for example a UI seat presenting a
/// surface). This uses the same kind/composition/trust pipeline as execution;
/// callers never synthesize Durable policy or branch on the subject kind.
///
/// The project is walked by its canonicalized pathname. A caller that holds
/// the project as an open directory uses
/// [`admit_non_execution_root_under_project_authority`] instead.
pub fn admit_non_execution_root(
    engine: &Arc<Engine>,
    node_history_policy: &ResolvedNodeThreadHistoryPolicy,
    project_path: &Path,
    request: NonExecutionRootRequest<'_>,
) -> Result<NonExecutionRootAdmission> {
    let NonExecutionRootRequest {
        item_ref,
        requested_by,
        caller_scopes,
        current_site_id,
        origin_site_id,
        thread_profile,
    } = request;
    validate_principal_identifier("non-execution root acting principal", requested_by)?;
    let canonical_ref = CanonicalRef::parse(item_ref)
        .map_err(|error| anyhow!("invalid root policy item ref `{item_ref}`: {error}"))?;
    let canonical_project_path = project_path.canonicalize().with_context(|| {
        format!(
            "canonicalize non-execution root project {}",
            project_path.display()
        )
    })?;
    let (project_authority, plan_context) = live_non_execution_root_context(
        canonical_project_path,
        requested_by,
        caller_scopes,
        current_site_id,
        origin_site_id,
    )?;
    let resolved = engine
        .resolve(&plan_context, &canonical_ref)
        .map_err(|error| anyhow!("root policy item resolution failed: {error}"))?;
    let verified_subject = engine
        .verify(&plan_context, resolved.clone())
        .map_err(|error| anyhow!("root policy item verification failed: {error}"))?;
    let resolved_history_policy =
        resolve_thread_history_policy(engine, &plan_context, &resolved, node_history_policy)?;
    seal_live_non_execution_root(
        engine,
        verified_subject,
        plan_context,
        project_authority,
        thread_profile,
        resolved_history_policy,
    )
}

/// [`admit_non_execution_root`] for a project held as an exact open
/// directory. Discovery, source bytes, project trust, the parser overlay and
/// history-policy composition are all read through `project`'s descriptor;
/// the project's pathname is never reopened, so a directory substituted at
/// that pathname after `project` was opened cannot redirect admission.
/// `project.path()`, the identity the directory was bound to, is the
/// resolution coordinate and the recorded project root.
pub fn admit_non_execution_root_under_project_authority(
    engine: &Arc<Engine>,
    node_history_policy: &ResolvedNodeThreadHistoryPolicy,
    project: &lillux::PinnedDirectory,
    request: NonExecutionRootRequest<'_>,
) -> Result<NonExecutionRootAdmission> {
    let NonExecutionRootRequest {
        item_ref,
        requested_by,
        caller_scopes,
        current_site_id,
        origin_site_id,
        thread_profile,
    } = request;
    validate_principal_identifier("non-execution root acting principal", requested_by)?;
    let canonical_ref = CanonicalRef::parse(item_ref)
        .map_err(|error| anyhow!("invalid root policy item ref `{item_ref}`: {error}"))?;
    let project_root = project.path();
    if !project_root.is_absolute() {
        bail!(
            "non-execution root project authority is not bound to an absolute path: {}",
            project_root.display()
        );
    }
    let (project_authority, plan_context) = live_non_execution_root_context(
        project_root.to_path_buf(),
        requested_by,
        caller_scopes,
        current_site_id,
        origin_site_id,
    )?;
    let verified_subject = engine
        .resolve_verified_under_project_authority(
            &plan_context,
            &canonical_ref,
            project_root,
            project,
        )
        .map_err(|error| anyhow!("root policy item resolution failed: {error}"))?;
    let resolved_history_policy = resolve_thread_history_policy_under_project_authority(
        engine,
        &verified_subject,
        project_root,
        project,
        node_history_policy,
    )?;
    seal_live_non_execution_root(
        engine,
        verified_subject,
        plan_context,
        project_authority,
        thread_profile,
        resolved_history_policy,
    )
}

/// The read-only live project authority and planning context of a
/// non-execution root rooted at the absolute `project_root`.
fn live_non_execution_root_context(
    project_root: PathBuf,
    requested_by: &str,
    caller_scopes: Vec<String>,
    current_site_id: &str,
    origin_site_id: &str,
) -> Result<(ryeos_state::objects::ExecutionProjectAuthority, PlanContext)> {
    let mut capability_ceiling = caller_scopes.clone();
    capability_ceiling.sort();
    capability_ceiling.dedup();
    let project_authority = ryeos_state::objects::ExecutionProjectAuthority::live(
        project_root.clone(),
        format!("local:{}", project_root.display()),
        ryeos_state::objects::LiveProjectAccess::ReadOnly,
        ryeos_state::objects::LiveFilesystemConfinement::standard_fixed_parents(),
        ryeos_state::objects::EnvironmentAuthority::None,
        capability_ceiling,
    )?;
    let plan_context = PlanContext {
        // This admission has no registry reader, so a live checkout states
        // no project identity here.
        logical_project: ryeos_engine::contracts::unestablished_project(
            &ryeos_engine::contracts::SubjectResolutionAuthority::LiveFs,
        ),
        requested_by: EffectivePrincipal::Local(Principal {
            fingerprint: requested_by.to_string(),
            scopes: caller_scopes,
        }),
        project_context: ProjectContext::LocalPath { path: project_root },
        subject_resolution_authority: ryeos_engine::contracts::SubjectResolutionAuthority::LiveFs,
        current_site_id: current_site_id.to_string(),
        origin_site_id: origin_site_id.to_string(),
        execution_hints: ExecutionHints::default(),
        scheduled_fire: None,
        validate_only: false,
    };
    Ok((project_authority, plan_context))
}

fn seal_live_non_execution_root(
    engine: &Arc<Engine>,
    verified_subject: VerifiedItem,
    plan_context: PlanContext,
    project_authority: ryeos_state::objects::ExecutionProjectAuthority,
    thread_profile: String,
    resolved_history_policy: ResolvedThreadHistoryPolicy,
) -> Result<NonExecutionRootAdmission> {
    let admission = NonExecutionRootAdmission {
        request_engine: Arc::clone(engine),
        verified_subject,
        plan_context,
        project_authority,
        project_binding: None,
        thread_profile,
        captured_history_policy: capture_thread_history_policy(&resolved_history_policy)?,
        resolved_history_policy,
    };
    admission.validate_for_persistence()?;
    Ok(admission)
}

/// Admit a daemon-owned root against an already-captured immutable project
/// generation. This is the pinned counterpart of [`admit_non_execution_root`]
/// and reuses the same engine/project binding that owns the CoW workspace.
pub fn admit_pinned_non_execution_root(
    engine: &Arc<Engine>,
    node_history_policy: &ResolvedNodeThreadHistoryPolicy,
    item_ref: &str,
    plan_context: PlanContext,
    project_binding: AdmittedProjectBinding,
    thread_profile: String,
) -> Result<NonExecutionRootAdmission> {
    validate_principal_identifier(
        "pinned non-execution root acting principal",
        plan_principal_identifier(&plan_context),
    )?;
    project_binding.validate_for(engine, &plan_context)?;
    let canonical_ref = CanonicalRef::parse(item_ref)
        .map_err(|error| anyhow!("invalid pinned root policy item ref `{item_ref}`: {error}"))?;
    let resolved = engine
        .resolve(&plan_context, &canonical_ref)
        .map_err(|error| anyhow!("pinned root policy item resolution failed: {error}"))?;
    let verified_subject = engine
        .verify(&plan_context, resolved.clone())
        .map_err(|error| anyhow!("pinned root policy item verification failed: {error}"))?;
    let resolved_history_policy =
        resolve_thread_history_policy(engine, &plan_context, &resolved, node_history_policy)?;
    let admission = NonExecutionRootAdmission {
        request_engine: Arc::clone(engine),
        verified_subject,
        plan_context,
        project_authority: project_binding.exact_authority().clone(),
        project_binding: Some(project_binding),
        thread_profile,
        captured_history_policy: capture_thread_history_policy(&resolved_history_policy)?,
        resolved_history_policy,
    };
    admission.validate_for_persistence()?;
    Ok(admission)
}

/// Trust-verified root admission captured before any thread row exists.
#[derive(Debug, Clone)]
pub struct PreflightRootExecution {
    pub root_admission: RootExecutionAdmission,
}

/// Kind-agnostic existence + trust gate for accepted/background launch.
///
/// Resolves the root item and verifies its trust, returning one indivisible
/// subject-and-history contract before a thread id is minted.
/// Unlike [`resolve_root_execution`]
/// (the terminal-only resolver used by the tool subprocess path), this does
/// not demand `metadata.executor_id` or build a plan — which executor runs
/// (terminal subprocess vs runtime-registry runtime) is decided by
/// `dispatch::dispatch`. Route-specific pre-thread-creation checks
/// (terminal executor_id, direct-runtime caps) live in
/// `ryeos_executor::dispatch::preflight_root_dispatch`.
///
/// Fails fast — before any thread_id is minted — on invalid refs and trust
/// violations.
pub fn preflight_root_execution(
    params: ResolveRootExecutionParams<'_>,
) -> Result<PreflightRootExecution> {
    // Root admission resolves and composes items, and composition runs a
    // handler process. A thread that retains fork-sensitive descriptor
    // authority, such as a CAS mutation guard, can never start that process,
    // so refuse at this entry rather than deep inside a composer. Callers must
    // resolve first and take their guard afterwards.
    if lillux::current_thread_retains_fork_sensitive_descriptors()
        || ryeos_state::recovery::cas_mutation_guard_held_on_current_thread()
    {
        bail!(
            "root execution preflight refused: the calling thread retains fork-sensitive descriptor authority (such as a CAS mutation guard) and resolution must start handler processes"
        );
    }
    let ResolveRootExecutionParams {
        engine,
        plan_context,
        project_binding,
        node_history_policy,
        item_ref,
        ref_bindings,
        product_selections,
        launch_mode,
        usage_subject,
        usage_subject_asserted_by,
        ..
    } = params;
    let plan_ctx = plan_context;
    project_binding.validate_for(engine, &plan_ctx)?;
    let requested_by = plan_principal_identifier(&plan_ctx);
    validate_principal_identifier("root execution acting principal", requested_by)?;

    let canonical_ref =
        CanonicalRef::parse(item_ref).map_err(|e| anyhow!("invalid item ref: {e}"))?;

    validate_launch_mode(launch_mode)?;

    let root_executable = engine
        .kinds
        .get(&canonical_ref.kind)
        .and_then(|schema| schema.execution())
        .and_then(|execution| execution.thread_profile.as_ref())
        .is_some_and(|profile| profile.root_executable);
    if !root_executable {
        bail!(
            "root item `{item_ref}` has no root-executable thread profile in its verified kind schema"
        );
    }

    let (verified, admitted_request_snapshot) =
        resolve_root_attestation(engine, &plan_ctx, &project_binding, &canonical_ref)?;

    let thread_profile = engine
        .kinds
        .get(&canonical_ref.kind)
        .and_then(|schema| schema.execution())
        .and_then(|execution| execution.thread_profile.as_ref())
        .map(|profile| profile.name.clone())
        .ok_or_else(|| {
            anyhow!(
                "verified root `{}` has no execution thread profile",
                canonical_ref
            )
        })?;
    let root_admission = admit_verified_root_execution_inner(
        engine,
        &plan_ctx,
        &plan_ctx,
        project_binding,
        Arc::new(verified),
        node_history_policy,
        thread_profile,
        ref_bindings,
        product_selections,
        usage_subject,
        usage_subject_asserted_by,
        None,
        None,
        None,
        admitted_request_snapshot,
    )?;
    Ok(PreflightRootExecution { root_admission })
}

/// Preflight a root while preserving the narrow two-generation authority of
/// an independent candidate operation. Ordinary callers have no such scope
/// and retain the existing one-project invariant unchanged. Candidate
/// operations resolve the executable closure from their immutable base, then
/// bind the admitted request to the separately verified candidate workspace
/// before it can be launched.
pub fn preflight_root_execution_for_provenance(
    params: ResolveRootExecutionParams<'_>,
    provenance: &crate::execution_provenance::ExecutionProvenance,
) -> Result<PreflightRootExecution> {
    let Some(scope) = provenance.candidate_evaluation_scope().cloned() else {
        return preflight_root_execution(params);
    };
    let ResolveRootExecutionParams {
        engine: _,
        plan_context,
        project_binding: _,
        node_history_policy,
        item_ref,
        ref_bindings,
        product_selections,
        launch_mode,
        parameters,
        usage_subject,
        usage_subject_asserted_by,
        creates_chain_root,
    } = params;
    let resolution_plan_context = scope.resolution_plan_context_for(&plan_context)?;
    let preflight = preflight_root_execution(ResolveRootExecutionParams {
        engine: scope.request_engine(),
        plan_context: resolution_plan_context,
        project_binding: scope.base_project_binding().clone(),
        node_history_policy,
        item_ref,
        ref_bindings,
        product_selections,
        launch_mode,
        parameters,
        usage_subject,
        usage_subject_asserted_by,
        creates_chain_root,
    })?;
    Ok(PreflightRootExecution {
        root_admission: preflight
            .root_admission
            .for_candidate_evaluation(provenance, scope)?,
    })
}

/// Result of dry-run validation (verify + trust + build_plan, no spawn).
pub struct ValidatedItem {
    pub trust_class: TrustClass,
    pub plan_id: String,
}

fn verified_execution_subject(
    engine: &Engine,
    resolved: &ResolvedExecutionRequest,
) -> Result<VerifiedItem> {
    match resolved.root_admission.as_ref() {
        Some(admission) => {
            admission.ensure_matches_request(resolved)?;
            Ok(admission.verified_subject().clone())
        }
        None if resolved
            .plan_context
            .subject_resolution_authority
            .operational_generation()
            .is_some() =>
        {
            bail!(
                "content-addressed execution request has no admitted root authority; path-backed verification is forbidden"
            )
        }
        None => engine
            .verify(&resolved.plan_context, resolved.resolved_item.clone())
            .map_err(|e| anyhow!("verification failed: {e}")),
    }
}

/// Resolve the exact current signed protocol a direct item's kind and composed
/// definition select on this node. An item that states one protocol resolves
/// to it; an item that lists several admissible protocols resolves to the one
/// the node's own reported guarantees meet, and none or several is refused.
/// This is the non-spawning identity owner shared by ordinary execution and
/// independent product-qualification rechecks; wire and result-retention
/// policy remain with the executor. The selection is a node-local launch fact
/// beside the resolution output and never part of its definition digest.
pub fn resolve_direct_terminator_protocol<'a>(
    engine: &'a Engine,
    resolved: &ResolvedExecutionRequest,
    isolation: &ryeos_engine::isolation::IsolationRuntime,
) -> Result<&'a ryeos_engine::protocols::VerifiedProtocol> {
    Ok(select_direct_terminator_protocol(engine, resolved, isolation)?.protocol)
}

/// The selection `resolve_direct_terminator_protocol` returns the protocol of,
/// with the holding it was selected under.
pub fn select_direct_terminator_protocol<'a>(
    engine: &'a Engine,
    resolved: &ResolvedExecutionRequest,
    isolation: &ryeos_engine::isolation::IsolationRuntime,
) -> Result<ryeos_engine::protocols::SelectedProtocol<'a>> {
    let kind = &resolved.resolved_item.kind;
    let schema = engine
        .kinds
        .get(kind)
        .ok_or_else(|| anyhow!("execution kind schema not registered: {kind}"))?;
    let execution = schema
        .execution()
        .ok_or_else(|| anyhow!("execution kind '{kind}' has no execution schema"))?;
    match execution.terminator.as_ref() {
        Some(ryeos_engine::kind_registry::TerminatorDecl::Subprocess { .. }) => {}
        Some(ryeos_engine::kind_registry::TerminatorDecl::InProcess { .. }) => {
            bail!("execution kind '{kind}' has an in-process terminator")
        }
        None => bail!("execution kind '{kind}' has no terminator"),
    }
    let effective = engine.effective_item(ryeos_engine::engine::EffectiveItemRequest {
        logical_project: resolved.resolved_item.logical_project.clone(),
        item_ref: resolved.resolved_item.canonical_ref.clone(),
        expected_kind: Some(kind.clone()),
        project_root: resolved.resolved_item.materialized_project_root.clone(),
        subject_resolution_authority: resolved.resolved_item.subject_resolution_authority.clone(),
    })?;
    if effective.source.content_hash != resolved.resolved_item.content_hash {
        bail!("effective subprocess protocol selection changed the verified root bytes");
    }
    ryeos_engine::protocols::select_subprocess_protocol(
        execution,
        &effective.composed_value,
        &engine.protocols,
        isolation,
    )?
    .ok_or_else(|| anyhow!("execution kind '{kind}' has no subprocess terminator"))
}

pub(super) fn build_execution_plan_for_request(
    engine: &Engine,
    resolved: &ResolvedExecutionRequest,
    verified: &VerifiedItem,
    isolation: &ryeos_engine::isolation::IsolationRuntime,
    sealed_content: Option<&dyn ryeos_engine::project_content::SealedDependencyBytes>,
    parent_filesystem_ceiling: ryeos_engine::isolation::IsolationFilesystemAuthorityCeiling,
) -> Result<ryeos_engine::contracts::ExecutionPlan> {
    build_execution_plan_for_request_with_logical_context(
        engine,
        resolved,
        verified,
        isolation,
        sealed_content,
        parent_filesystem_ceiling,
        None,
    )
}

pub(super) fn build_execution_plan_for_request_with_logical_context(
    engine: &Engine,
    resolved: &ResolvedExecutionRequest,
    verified: &VerifiedItem,
    isolation: &ryeos_engine::isolation::IsolationRuntime,
    sealed_content: Option<&dyn ryeos_engine::project_content::SealedDependencyBytes>,
    parent_filesystem_ceiling: ryeos_engine::isolation::IsolationFilesystemAuthorityCeiling,
    logical_context: Option<(&str, Option<&std::path::Path>)>,
) -> Result<ryeos_engine::contracts::ExecutionPlan> {
    // The protocol this node selects for the item is a launch fact beside the
    // item's resolution. It supplies the filesystem ceiling of an item that
    // lists several admissible protocols and keys the plan identity.
    let selected = select_planned_terminator_protocol(engine, resolved, isolation)?;
    let filesystem_ceiling =
        project_execution_filesystem_authority_ceiling(engine, resolved, selected.as_ref())?
            .intersect(parent_filesystem_ceiling);
    let mut plan = if let Some((root_source, logical_project_root)) = logical_context {
        engine
            .build_bundle_plan_from_captured_root_with_logical_project_root(
                &resolved.plan_context,
                verified,
                root_source,
                &resolved.parameters,
                &resolved.plan_context.execution_hints,
                sealed_content,
                filesystem_ceiling,
                selected,
                logical_project_root,
            )
            .map_err(|e| engine_error_in_context("current Bundle plan build failed", e))?
    } else {
        match resolved
            .root_admission
            .as_ref()
            .and_then(|admission| admission.admitted_request_snapshot())
        {
            Some(authority) => {
                let admission = resolved
                    .root_admission
                    .as_ref()
                    .expect("admitted request snapshot belongs to a root admission");
                let project_root = admission.resolution_workspace().ok_or_else(|| {
                    anyhow!("content-addressed execution plan has no admitted project root")
                })?;
                // Definitions/config and their materialization proof belong to the
                // admitted resolution generation. An independent candidate operation
                // intentionally executes against a different workspace. Keep that
                // execution context, but use the base subject for source planning;
                // neither re-admit candidate definitions nor weaken the engine's
                // exact materialization check to make these coordinates agree.
                let mut plan_context = resolved.plan_context.clone();
                plan_context.subject_resolution_authority =
                    admission.resolution_subject_authority().clone();
                engine
                    .build_plan_under_admitted_authority(
                        &plan_context,
                        verified,
                        &resolved.parameters,
                        &resolved.plan_context.execution_hints,
                        project_root,
                        authority,
                        sealed_content,
                        filesystem_ceiling,
                        selected,
                    )
                    .map_err(|e| engine_error_in_context("plan build failed", e))
            }
            None if resolved
                .plan_context
                .subject_resolution_authority
                .operational_generation()
                .is_some() =>
            {
                bail!(
                    "content-addressed execution request has no admitted plan authority; path-backed plan construction is forbidden"
                )
            }
            None => engine
                .build_plan(
                    &resolved.plan_context,
                    verified,
                    &resolved.parameters,
                    &resolved.plan_context.execution_hints,
                    sealed_content,
                    filesystem_ceiling,
                    selected,
                )
                .map_err(|e| engine_error_in_context("plan build failed", e)),
        }?
    };
    plan.network_authority_ceiling = project_execution_network_authority_ceiling(engine, resolved)?;
    plan.execution_posture = project_execution_posture(engine, resolved)?;
    plan.filesystem_authority_ceiling = plan
        .filesystem_authority_ceiling
        .intersect(filesystem_ceiling);
    Ok(plan)
}

/// The protocol this node selects for a request whose item lists several
/// admissible protocols. An item that states one protocol, and a request with
/// no admitted composed subject to read a list from, plan exactly as before and
/// carry no selection.
fn select_planned_terminator_protocol<'a>(
    engine: &'a Engine,
    resolved: &ResolvedExecutionRequest,
    isolation: &ryeos_engine::isolation::IsolationRuntime,
) -> Result<Option<ryeos_engine::protocols::SelectedProtocol<'a>>> {
    let kind = &resolved.resolved_item.kind;
    let execution = engine
        .kinds
        .get(kind)
        .and_then(|schema| schema.execution.as_ref())
        .ok_or_else(|| anyhow!("execution kind `{kind}` has no execution schema"))?;
    let Some(admission) = resolved.root_admission.as_ref() else {
        return Ok(None);
    };
    ryeos_engine::protocols::select_listed_protocol(
        execution,
        &admission.resolution_output().composed.composed,
        &engine.protocols,
        isolation,
    )
}

pub(super) fn project_execution_filesystem_authority_ceiling(
    engine: &Engine,
    resolved: &ResolvedExecutionRequest,
    selected: Option<&ryeos_engine::protocols::SelectedProtocol<'_>>,
) -> Result<ryeos_engine::isolation::IsolationFilesystemAuthorityCeiling> {
    let kind = &resolved.resolved_item.kind;
    let execution = engine
        .kinds
        .get(kind)
        .and_then(|schema| schema.execution.as_ref())
        .ok_or_else(|| anyhow!("execution kind `{kind}` has no execution schema"))?;
    if execution.filesystem_authority_ceiling.is_none() {
        return Ok(ryeos_engine::isolation::IsolationFilesystemAuthorityCeiling::NodePolicy);
    }
    let admission = resolved.root_admission.as_ref().ok_or_else(|| {
        anyhow!(
            "execution kind `{kind}` declares a filesystem-authority projection but the request has no admitted composed subject"
        )
    })?;
    execution
        .project_filesystem_authority_ceiling_selected(
            &admission.resolution_output().composed.composed,
            selected.and_then(|selected| selected.holding),
        )
        .map_err(|error| anyhow!("compile execution filesystem-authority ceiling: {error}"))
}

/// Compile the kind-owned network projection from the same complete composed
/// subject already admitted for this root. Raw item parsing and runtime
/// dispatch must not infer this field: extensions may have changed it, and the
/// serialized plan is the authority later intersected with its parent launch.
pub(super) fn project_execution_network_authority_ceiling(
    engine: &Engine,
    resolved: &ResolvedExecutionRequest,
) -> Result<ryeos_engine::isolation::IsolationNetworkAuthorityCeiling> {
    let kind = &resolved.resolved_item.kind;
    let execution = engine
        .kinds
        .get(kind)
        .and_then(|schema| schema.execution.as_ref())
        .ok_or_else(|| anyhow!("execution kind `{kind}` has no execution schema"))?;
    let Some(_declaration) = execution.network_authority_ceiling.as_ref() else {
        return Ok(ryeos_engine::isolation::IsolationNetworkAuthorityCeiling::NodePolicy);
    };
    let admission = resolved.root_admission.as_ref().ok_or_else(|| {
        anyhow!(
            "execution kind `{kind}` declares a network-authority projection but the request has no admitted composed subject"
        )
    })?;
    execution
        .project_network_authority_ceiling(&admission.resolution_output().composed.composed)
        .map_err(|error| anyhow!("compile execution network-authority ceiling: {error}"))
}

/// Compile the kind-owned execution-posture projection from the same complete
/// composed subject already admitted for this root, as the network projection
/// does. Extensions may have changed `host_authority`; the raw root carrier
/// is not the authority.
pub fn project_execution_posture(
    engine: &Engine,
    resolved: &ResolvedExecutionRequest,
) -> Result<ryeos_engine::contracts::ExecutionPosture> {
    let kind = &resolved.resolved_item.kind;
    let execution = engine
        .kinds
        .get(kind)
        .and_then(|schema| schema.execution.as_ref())
        .ok_or_else(|| anyhow!("execution kind `{kind}` has no execution schema"))?;
    if execution.host_authority.is_none() {
        return Ok(ryeos_engine::contracts::ExecutionPosture::Confined);
    }
    let admission = resolved.root_admission.as_ref().ok_or_else(|| {
        anyhow!(
            "execution kind `{kind}` declares a host-authority projection but the request has no admitted composed subject"
        )
    })?;
    execution
        .project_execution_posture(&admission.resolution_output().composed.composed)
        .map_err(|error| anyhow!("compile execution posture: {error}"))
}

/// Wrap an engine error under `label`. The interpreter and launch-command
/// refusals stay typed in the error chain so dispatch reports their own codes; every other error
/// keeps its rendered message.
pub(crate) fn engine_error_in_context(
    label: &str,
    error: ryeos_engine::error::EngineError,
) -> anyhow::Error {
    use ryeos_engine::error::EngineError;
    match error {
        // A typed launch refusal keeps its type under the label, so a run
        // that met it while planning answers with its code, not as an
        // unclassified failure.
        error @ (EngineError::InterpreterNotAdmitted { .. }
        | EngineError::RuntimeBinaryNotFound { .. }
        | EngineError::CommandNotCaptured { .. }
        | EngineError::ExecutableNotPinned { .. }) => {
            anyhow::Error::new(error).context(label.to_owned())
        }
        other => anyhow!("{label}: {other}"),
    }
}

/// Judge a validated plan's command by the node's interpreter rule, as a
/// restart-recoverable launch's command capture would, so validate refuses
/// what launch refuses. Only the live and projectless cases are judged, with
/// the project root capture is given; a content-addressed project is judged
/// by capture against its materialised workspace. A command that cannot be
/// canonicalised here is left for capture to report.
fn refuse_interpreter_outside_runtime_surfaces(
    resolved: &ResolvedExecutionRequest,
    plan: &ryeos_engine::contracts::ExecutionPlan,
) -> Result<()> {
    let Some(ryeos_engine::contracts::PlanNode::DispatchSubprocess { spec, .. }) =
        plan.nodes.first()
    else {
        return Ok(());
    };
    if spec.verified_command.is_some()
        || ryeos_engine::external_content::parse_realization_command_ref(&spec.cmd)?.is_some()
    {
        return Ok(());
    }
    let project_root = match &resolved.plan_context.project_context {
        ProjectContext::LocalPath { path } => Some(path.as_path()),
        ProjectContext::None => None,
        ProjectContext::SnapshotHash { .. } | ProjectContext::ProjectRef { .. } => return Ok(()),
    };
    let command = Path::new(&spec.cmd);
    let Ok((canonical, origin)) =
        ryeos_engine::isolation::classify_command_origin(command, project_root)
    else {
        return Ok(());
    };
    if origin == ryeos_engine::isolation::CommandOrigin::NotAdmitted {
        return Err(ryeos_engine::error::EngineError::InterpreterNotAdmitted {
            command: command.to_path_buf(),
            canonical,
            rule: ryeos_engine::error::InterpreterRule::OutsideRuntimeSurfaces,
        }
        .into());
    }
    Ok(())
}

/// Run verify → trust → build_plan without spawning.
pub fn validate_item(
    engine: &Engine,
    resolved: &ResolvedExecutionRequest,
    isolation: &ryeos_engine::isolation::IsolationRuntime,
    lifecycle_authority: &ryeos_state::objects::ExecutionLifecycleAuthority,
) -> Result<ValidatedItem> {
    let verified = verified_execution_subject(engine, resolved)?;
    let plan = build_execution_plan_for_request(
        engine,
        resolved,
        &verified,
        isolation,
        None,
        ryeos_engine::isolation::IsolationFilesystemAuthorityCeiling::NodePolicy,
    )?;
    if lifecycle_authority.recovery
        == ryeos_state::objects::ExecutionRecoveryAuthority::RestartRecoverable
    {
        refuse_interpreter_outside_runtime_surfaces(resolved, &plan)?;
    }

    Ok(ValidatedItem {
        trust_class: verified.trust_class,
        plan_id: plan.plan_id,
    })
}

/// The identity a root admitted for `requested_by` is stamped with, from
/// `trust`; see [`ThreadLifecycleService::root_owner`].
fn root_owner_in(
    trust: &ryeos_engine::trust::TrustStore,
    requested_by: Option<&str>,
) -> Result<Option<ryeos_state::principal_id::PrincipalId>> {
    let Some(key) = requested_by else {
        return Ok(None);
    };
    match trust.owner_for(key) {
        Ok(owner) => Ok(Some(owner.principal)),
        Err(
            refusal @ (ryeos_engine::trust::OwnerRefusal::Unavailable
            | ryeos_engine::trust::OwnerRefusal::ChainCorrupt { .. }),
        ) => Err(crate::handler_context::owner_refusal_answer(&refusal).into()),
        // A principal that is not a key at all (a keyless route's `route:<id>`,
        // a webhook's `webhook:hmac:<id>`, no id) acts for no identity: the run
        // is refused typed here and nothing is stored, never saved ownerless.
        Err(ryeos_engine::trust::OwnerRefusal::NotAFingerprint(_)) => {
            Err(crate::handler_error::typed_refusal(
                "route_principal_has_no_identity",
                403,
                "the caller acts for no identity on this node, so no run is started for it",
            )
            .into())
        }
        Err(refusal) => Err(crate::handler_context::owner_refusal_answer(&refusal).into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "fp:7e577e577e577e577e577e577e577e577e577e577e577e577e577e577e577e57";

    #[test]
    fn a_root_whose_owner_lookup_cannot_run_is_refused_typed_and_never_stamped_unowned() {
        // A store with no node registry cannot resolve any owner.
        let refused = root_owner_in(&ryeos_engine::trust::TrustStore::empty(), Some(KEY))
            .expect_err("the admission is refused");
        // The boundary reads the typed answer with `extract_handler_error`,
        // which walks the error chain, so wrapping context does not hide it.
        let refused = refused.context("create the root thread");
        match crate::handler_error::extract_handler_error(&refused).as_ref() {
            Some(crate::handler_error::HandlerError::Structured { status, code, .. }) => {
                assert_eq!(*status, 503);
                assert_eq!(code, "owner_resolution_unavailable");
            }
            other => panic!("expected the typed 503, got {other:?}"),
        }
        // A store that resolves stamps the key's identity; a node-started root
        // names no key and stays unstamped.
        let trust = ryeos_engine::trust::TrustStore::empty().with_succession_chain(&[]);
        assert!(root_owner_in(&trust, Some(KEY)).unwrap().is_some());
        assert!(root_owner_in(&trust, None).unwrap().is_none());
    }

    /// The read-back of the typed 503 above: the refusal comes before any
    /// write, so a node that cannot resolve owners holds no thread for the
    /// refused root.
    #[test]
    fn run_owner_identity_a_root_refused_for_a_failed_owner_lookup_leaves_no_thread_behind() {
        let root = tempfile::tempdir().unwrap();
        let (store, state) = crate::state::test_support::build(root.path()).unwrap();
        // The state's own engine resolves owners; this one has no node
        // registry, so no owner can be resolved.
        let engine = Arc::new(
            ryeos_engine::engine::Engine::new(
                ryeos_engine::kind_registry::KindRegistry::empty(),
                ryeos_engine::parsers::ParserDispatcher::new(
                    ryeos_engine::parsers::ParserRegistry::empty(),
                    Arc::new(ryeos_engine::handlers::HandlerRegistry::empty()),
                ),
                Vec::new(),
            )
            .with_trust_store(ryeos_engine::trust::TrustStore::empty()),
        );
        let service = ThreadLifecycleService::new_for_test_with_site_id(
            state.state_store.clone(),
            engine,
            Arc::new(crate::kind_profiles::KindProfileRegistry::build(None)),
            state.events.clone(),
            state.event_streams.clone(),
            "site:test",
        )
        .unwrap();
        let params = ThreadCreateParams {
            run_owner: None,
            thread_id: "T-no-owner-lookup".to_owned(),
            chain_root_id: "T-no-owner-lookup".to_owned(),
            kind: "system_task".to_owned(),
            item_ref: "service:example".to_owned(),
            executor_ref: "native:service".to_owned(),
            launch_mode: "wait".to_owned(),
            current_site_id: "site:test".to_owned(),
            origin_site_id: "site:test".to_owned(),
            upstream_thread_id: None,
            requested_by: Some(KEY.to_owned()),
            project_root: None,
            project_authority: ryeos_state::objects::ExecutionProjectAuthority::PROJECTLESS,
            base_project_snapshot_hash: None,
            usage_subject: None,
            usage_subject_asserted_by: None,
            captured_history_policy: None,
        };
        let refused = service
            .persist_thread(&params)
            .expect_err("the root is refused");
        match crate::handler_error::extract_handler_error(&refused).as_ref() {
            Some(crate::handler_error::HandlerError::Structured { status, code, .. }) => {
                assert_eq!(
                    (*status, code.as_str()),
                    (503, "owner_resolution_unavailable")
                );
            }
            other => panic!("expected the typed 503, got {other:?}: {refused:#}"),
        }
        assert!(
            state
                .state_store
                .get_thread("T-no-owner-lookup")
                .unwrap()
                .is_none(),
            "nothing was saved for the refused root"
        );
        assert!(
            state.state_store.list_threads(10).unwrap().is_empty(),
            "the store holds no thread at all"
        );
        // The service holds the store; it goes before the store does.
        drop(service);
        drop(state);
        drop(store);
    }

    /// A detached child is its own chain root, created through the root
    /// admission with its parent's acting key as `requested_by`
    /// (`spawn_detached_child.rs`). Its owner is therefore the same function
    /// of the same key as its parent's, and a run that names no key stays
    /// unowned; bundle events follow the stamp.
    #[test]
    fn a_detached_child_root_is_stamped_with_the_owner_of_its_parents_key() {
        let trust = ryeos_engine::trust::TrustStore::empty().with_succession_chain(&[]);
        let parent = root_owner_in(&trust, Some(KEY)).unwrap();
        let detached_child = root_owner_in(&trust, Some(KEY)).unwrap();
        assert!(parent.is_some());
        assert_eq!(parent, detached_child);
        assert_ne!(
            parent,
            root_owner_in(
                &trust,
                Some("fp:cafecafecafecafecafecafecafecafecafecafecafecafecafecafecafecafe")
            )
            .unwrap()
        );
    }

    use ryeos_engine::resolution::{
        KindComposedView, ResolutionOutput, ResolutionStepName, ResolvedAncestor,
    };

    #[test]
    fn a_principal_that_is_not_a_key_starts_no_run_and_is_refused_typed() {
        let trust = ryeos_engine::trust::TrustStore::empty().with_succession_chain(&[]);
        for principal in ["route:ui-launch", "webhook:hmac:r1", ""] {
            let refused = root_owner_in(&trust, Some(principal)).expect_err("refused");
            match crate::handler_error::extract_handler_error(&refused).as_ref() {
                Some(crate::handler_error::HandlerError::Structured { status, code, .. }) => {
                    assert_eq!(*status, 403);
                    assert_eq!(code, "route_principal_has_no_identity");
                }
                other => panic!("typed 403 for {principal:?}, got {other:?}"),
            }
        }
    }

    #[test]
    fn a_stated_title_is_trimmed_bounded_and_free_of_control_characters() {
        assert_eq!(
            validate_title("  Plan the move  ").unwrap(),
            "Plan the move"
        );
        assert_eq!(
            validate_title(&"x".repeat(TITLE_MAX_SCALARS))
                .unwrap()
                .chars()
                .count(),
            TITLE_MAX_SCALARS
        );
        for bad in [
            String::new(),
            "   ".to_string(),
            "x".repeat(TITLE_MAX_SCALARS + 1),
            "a\nb".to_string(),
            "a\u{7}b".to_string(),
        ] {
            assert!(validate_title(&bad).is_err(), "{bad:?} must be refused");
        }
    }

    #[test]
    fn an_item_ref_titles_a_thread_by_its_last_segment_and_never_exceeds_80() {
        assert_eq!(
            item_ref_title("directive:team/plans/weekly_review").as_deref(),
            Some("weekly_review")
        );
        assert_eq!(item_ref_title("tool:solo").as_deref(), Some("solo"));
        assert_eq!(item_ref_title("directive:a/b/").as_deref(), Some("b"));
        assert_eq!(item_ref_title(""), None);
        let long = format!("directive:a/{}", "n".repeat(500));
        let title = item_ref_title(&long).unwrap();
        assert!(title.chars().count() <= DERIVED_TITLE_MAX_SCALARS + 1);
        assert!(title.ends_with('…'));
    }

    #[test]
    fn a_default_title_never_replaces_a_stated_one() {
        let none = BTreeMap::new();
        let defaulted = facets_with_default_title(&none, "directive:a/review");
        assert_eq!(
            defaulted.get(TITLE_FACET_KEY).map(String::as_str),
            Some("review")
        );
        let stated = BTreeMap::from([(TITLE_FACET_KEY.to_string(), "Mine".to_string())]);
        let kept = facets_with_default_title(&stated, "directive:a/review");
        assert_eq!(kept.get(TITLE_FACET_KEY).map(String::as_str), Some("Mine"));
        let other = BTreeMap::from([("fleet".to_string(), "r1".to_string())]);
        let both = facets_with_default_title(&other, "directive:a/review");
        assert_eq!(both.len(), 2);
    }

    #[test]
    fn a_recorded_service_thread_record_stamps_the_in_process_handler_driver() {
        let params = ThreadCreateParams {
            run_owner: None,
            thread_id: "T-service".to_owned(),
            chain_root_id: "T-service".to_owned(),
            kind: "service_run".to_owned(),
            item_ref: "service:example".to_owned(),
            executor_ref: "native:service".to_owned(),
            launch_mode: "inline".to_owned(),
            current_site_id: "site:test".to_owned(),
            origin_site_id: "site:test".to_owned(),
            upstream_thread_id: None,
            requested_by: None,
            project_root: None,
            project_authority: ryeos_state::objects::ExecutionProjectAuthority::PROJECTLESS,
            base_project_snapshot_hash: None,
            usage_subject: None,
            usage_subject_asserted_by: None,
            captured_history_policy: None,
        };
        let launch_metadata = crate::launch_metadata::RuntimeLaunchMetadata::default()
            .with_launch_driver(ryeos_state::objects::ExecutionLaunchDriver::InProcessHandler);
        assert_eq!(
            recorded_service_thread_record(&params, &launch_metadata).backend_kind,
            Some(ryeos_state::objects::ExecutionLaunchDriver::InProcessHandler)
        );
    }

    #[test]
    fn recorded_service_terminal_json_equality_uses_canonical_cas_numbers() {
        let typed_spend = serde_json::to_value(3.0478680000000002_f64)
            .expect("encode typed floating-point result");
        let requested = json!({
            "rows": [{"spend_usd": typed_spend}],
            "semantics": {"source": "latest cumulative usage"}
        });
        let canonical = lillux::canonical_json(&requested).expect("canonical result bytes");
        let authoritative: Value =
            serde_json::from_str(&canonical).expect("decode authoritative result");

        assert_ne!(
            authoritative, requested,
            "fixture must exercise serde_json's distinct typed-number representations"
        );
        assert!(
            recorded_service_terminal_json_equal(Some(&authoritative), Some(&requested),)
                .expect("compare canonical terminal fields")
        );
        assert!(recorded_service_terminal_json_equal(None, None).unwrap());
        assert!(!recorded_service_terminal_json_equal(None, Some(&requested)).unwrap());
        assert!(
            !recorded_service_terminal_json_equal(
                Some(&authoritative),
                Some(&json!({
                    "rows": [{"spend_usd": 3.047869}],
                    "semantics": {"source": "latest cumulative usage"}
                })),
            )
            .unwrap()
        );
        assert!(!recorded_service_terminal_json_equal(Some(&json!(1)), Some(&json!(1.0))).unwrap());
        assert!(
            !recorded_service_terminal_json_equal(Some(&json!(-0.0)), Some(&json!(0.0))).unwrap()
        );
    }

    #[test]
    fn digest_only_result_retention_keeps_only_digest_and_policy_identity() {
        let policy = ryeos_engine::history_policy::ResolvedThreadResultPolicy {
            retention: ryeos_engine::history_policy::ThreadResultRetention::DigestOnly,
            canonical_item_ref: "service:test/sensitive".to_string(),
            item_content_hash: "1".repeat(64),
            item_signer_fingerprint: Some("2".repeat(64)),
            item_trust_class: ryeos_engine::contracts::TrustClass::Trusted,
            kind_schema_content_hash: "3".repeat(64),
            source: ryeos_engine::history_policy::ResultPolicyProvenance::ItemAuthored {
                composed_path: "result_retention".to_string(),
                effective_trust_class: ryeos_engine::resolution::TrustClass::TrustedBundle,
            },
        };
        let live = json!({"userCode":"SECRET-CODE","verificationUri":"https://example.invalid"});
        let retained = retained_thread_result(&live, &policy).unwrap();

        assert_eq!(retained["kind"], "ryeos.digest_only_result");
        assert_eq!(retained["schema"], 1);
        assert_eq!(
            retained["result_digest"],
            ryeos_state::objects::canonical_value_digest(&live).unwrap()
        );
        assert_eq!(
            retained["policy"]["canonical_item_ref"],
            "service:test/sensitive"
        );
        assert!(
            !serde_json::to_string(&retained)
                .unwrap()
                .contains("SECRET-CODE")
        );

        let mut full = policy;
        full.retention = ryeos_engine::history_policy::ThreadResultRetention::Full;
        assert_eq!(retained_thread_result(&live, &full).unwrap(), live);
    }

    #[test]
    fn digest_only_error_retention_does_not_persist_secret_text() {
        let policy = ryeos_engine::history_policy::ResolvedThreadResultPolicy {
            retention: ryeos_engine::history_policy::ThreadResultRetention::DigestOnly,
            canonical_item_ref: "service:test/sensitive".to_string(),
            item_content_hash: "1".repeat(64),
            item_signer_fingerprint: Some("2".repeat(64)),
            item_trust_class: ryeos_engine::contracts::TrustClass::Trusted,
            kind_schema_content_hash: "3".repeat(64),
            source: ryeos_engine::history_policy::ResultPolicyProvenance::ItemAuthored {
                composed_path: "result_retention".to_string(),
                effective_trust_class: ryeos_engine::resolution::TrustClass::TrustedBundle,
            },
        };
        let live = json!({"error":"DEVICE-CREDENTIAL-SENTINEL"});
        let retained = retained_thread_error(&live, &policy).unwrap();
        assert_eq!(retained["kind"], "ryeos.digest_only_error");
        assert!(
            !serde_json::to_string(&retained)
                .unwrap()
                .contains("DEVICE-CREDENTIAL-SENTINEL")
        );
    }

    fn test_result_policy(
        retention: ryeos_engine::history_policy::ThreadResultRetention,
    ) -> ryeos_engine::history_policy::ResolvedThreadResultPolicy {
        ryeos_engine::history_policy::ResolvedThreadResultPolicy {
            retention,
            canonical_item_ref: "service:test/large-result".to_string(),
            item_content_hash: "1".repeat(64),
            item_signer_fingerprint: Some("2".repeat(64)),
            item_trust_class: ryeos_engine::contracts::TrustClass::Trusted,
            kind_schema_content_hash: "3".repeat(64),
            source: ryeos_engine::history_policy::ResultPolicyProvenance::DefaultFull,
        }
    }

    #[test]
    fn full_result_retention_rejects_oversized_content_before_finalization() {
        let live = json!({
            "payload": "x".repeat(ryeos_state::objects::MAX_THREAD_RESULT_CONTENT_BYTES)
        });

        let error = retained_thread_result(
            &live,
            &test_result_policy(ryeos_engine::history_policy::ThreadResultRetention::Full),
        )
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("validate retained thread result")
        );
    }

    #[test]
    fn full_error_retention_rejects_oversized_content_before_finalization() {
        let live = json!({
            "error": "x".repeat(ryeos_state::objects::MAX_THREAD_RESULT_CONTENT_BYTES)
        });

        let error = retained_thread_error(
            &live,
            &test_result_policy(ryeos_engine::history_policy::ThreadResultRetention::Full),
        )
        .unwrap_err();
        assert!(error.to_string().contains("validate retained thread error"));
    }

    #[test]
    fn digest_only_retention_accepts_an_oversized_live_result() {
        let live = json!({
            "payload": "x".repeat(ryeos_state::objects::MAX_THREAD_RESULT_CONTENT_BYTES)
        });

        let retained = retained_thread_result(
            &live,
            &test_result_policy(ryeos_engine::history_policy::ThreadResultRetention::DigestOnly),
        )
        .unwrap();
        assert_eq!(retained["kind"], "ryeos.digest_only_result");
        ryeos_state::objects::validate_thread_result_content(Some(&retained), None).unwrap();
    }

    fn empty_test_engine() -> Arc<Engine> {
        Arc::new(Engine::new(
            ryeos_engine::kind_registry::KindRegistry::empty(),
            ryeos_engine::parsers::dispatcher::ParserDispatcher::new(
                ryeos_engine::parsers::registry::ParserRegistry::empty(),
                Arc::new(ryeos_engine::handlers::registry::HandlerRegistry::empty()),
            ),
            Vec::new(),
        ))
    }

    fn sealed_cow_resolution(
        subject_authority: ryeos_engine::contracts::SubjectResolutionAuthority,
        workspace: PathBuf,
    ) -> crate::resolution_cache::ResolvedClosure {
        let root = ResolvedAncestor {
            requested_id: "example".to_string(),
            resolved_ref: "directive:example".to_string(),
            source_path: workspace.join(".ryeos/directives/example.md"),
            source_space: ItemSpace::Project,
            source_root: ItemSourceRoot::Project,
            trust_class: ResolutionTrustClass::TrustedProject,
            signer_fingerprint: Some("fixture-signer".to_string()),
            alias_resolution: None,
            added_by: ResolutionStepName::PipelineInit,
            raw_content: "# Example\n".to_string(),
            source_content_digest: "1".repeat(64),
            raw_content_digest: "2".repeat(64),
        };
        crate::resolution_cache::ResolvedClosure::restored(
            ResolutionOutput {
                root,
                ancestors: Vec::new(),
                references_edges: Vec::new(),
                referenced_items: Vec::new(),
                step_outputs: Default::default(),
                effective_trust_class: ResolutionTrustClass::TrustedProject,
                composed: KindComposedView::identity(json!({})),
            },
            subject_authority,
            Some(workspace),
        )
        .unwrap()
    }

    fn sealed_projectless_resolution(
        source_space: ItemSpace,
    ) -> Result<crate::resolution_cache::ResolvedClosure> {
        let root = ResolvedAncestor {
            requested_id: "augmentation-runtime".to_string(),
            resolved_ref: "runtime:augmentation-runtime".to_string(),
            source_path: PathBuf::from("/bundle/.ryeos/runtimes/augmentation-runtime.yaml"),
            source_space,
            source_root: match source_space {
                ItemSpace::Project => ItemSourceRoot::Project,
                ItemSpace::Bundle => ItemSourceRoot::Bundle {
                    name: "fixture".to_owned(),
                },
                ItemSpace::Node => ItemSourceRoot::Node,
            },
            trust_class: ResolutionTrustClass::TrustedBundle,
            signer_fingerprint: Some("fixture-signer".to_string()),
            alias_resolution: None,
            added_by: ResolutionStepName::PipelineInit,
            raw_content: "executor: native:augmentation-runtime\n".to_string(),
            source_content_digest: "1".repeat(64),
            raw_content_digest: "2".repeat(64),
        };
        crate::resolution_cache::ResolvedClosure::restored(
            ResolutionOutput {
                root,
                ancestors: Vec::new(),
                references_edges: Vec::new(),
                referenced_items: Vec::new(),
                step_outputs: Default::default(),
                effective_trust_class: ResolutionTrustClass::TrustedBundle,
                composed: KindComposedView::identity(json!({})),
            },
            ryeos_engine::contracts::SubjectResolutionAuthority::Projectless,
            None,
        )
    }

    fn live_test_binding(engine: &Arc<Engine>, workspace: &Path) -> AdmittedProjectBinding {
        let canonical_root = workspace.canonicalize().unwrap();
        let authority = ryeos_state::objects::ExecutionProjectAuthority::live(
            canonical_root.clone(),
            format!("local:{}", canonical_root.display()),
            ryeos_state::objects::LiveProjectAccess::ReadOnly,
            ryeos_state::objects::LiveFilesystemConfinement::standard_fixed_parents(),
            ryeos_state::objects::EnvironmentAuthority::None,
            Vec::new(),
        )
        .unwrap();
        let plan_context = PlanContext {
            logical_project: ryeos_engine::contracts::LogicalProject::Absent(
                ryeos_engine::contracts::LogicalProjectAbsence::NotRegistered,
            ),
            requested_by: EffectivePrincipal::Local(Principal {
                fingerprint: "fp:bundle-subject-test".to_string(),
                scopes: Vec::new(),
            }),
            project_context: ProjectContext::LocalPath {
                path: canonical_root,
            },
            subject_resolution_authority:
                ryeos_engine::contracts::SubjectResolutionAuthority::LiveFs,
            current_site_id: "site:test".to_string(),
            origin_site_id: "site:test".to_string(),
            execution_hints: ExecutionHints::default(),
            scheduled_fire: None,
            validate_only: false,
        };
        AdmittedProjectBinding::restore(
            engine,
            &plan_context,
            authority,
            ryeos_engine::contracts::SubjectResolutionAuthority::LiveFs,
        )
        .unwrap()
    }

    #[test]
    fn projectless_resolution_excludes_retained_execution_scratch() {
        let engine = empty_test_engine();
        let scratch = tempfile::tempdir().unwrap().keep();
        let lifeline = Arc::new(crate::temp_dir_guard::TempDirGuard::new(scratch.clone()));
        let provenance = crate::execution_provenance::ExecutionProvenance::root_projectless(
            scratch.clone(),
            engine.clone(),
            lifeline,
            ryeos_state::objects::ExecutionProjectAuthority::PROJECTLESS,
        )
        .unwrap();
        let plan_context = PlanContext {
            logical_project: ryeos_engine::contracts::LogicalProject::Absent(
                ryeos_engine::contracts::LogicalProjectAbsence::Projectless,
            ),
            requested_by: EffectivePrincipal::Local(Principal {
                fingerprint: "fp:projectless-resolution-test".to_string(),
                scopes: Vec::new(),
            }),
            project_context: ProjectContext::None,
            subject_resolution_authority:
                ryeos_engine::contracts::SubjectResolutionAuthority::Projectless,
            current_site_id: "site:test".to_string(),
            origin_site_id: "site:test".to_string(),
            execution_hints: ExecutionHints::default(),
            scheduled_fire: None,
            validate_only: false,
        };
        let binding =
            AdmittedProjectBinding::from_provenance(&engine, &plan_context, &provenance).unwrap();
        drop(provenance);

        // Both cache admission and managed launch must resolve without a
        // project overlay while the admitted cwd remains alive and usable.
        assert!(scratch.is_dir());
        assert_eq!(binding.execution_workspace(), Some(scratch.as_path()));
        assert!(binding.resolution_workspace().is_none());
        assert!(
            binding
                .resolution_materialization_binding()
                .unwrap()
                .active_project_root()
                .is_none()
        );
        let error = engine
            .effective_request_snapshot(
                binding.execution_workspace(),
                binding.subject_resolution_authority(),
            )
            .expect_err("scratch must still be refused as projectless resolution authority");
        assert!(
            error
                .to_string()
                .contains("projectless subject resolution cannot carry a project root")
        );
        engine
            .effective_request_snapshot(
                binding.resolution_workspace(),
                binding.subject_resolution_authority(),
            )
            .expect("the managed-launch request snapshot must exclude scratch");
        drop(binding);
        assert!(
            !scratch.exists(),
            "resolution must not retain the private scratch lifeline"
        );
    }

    #[test]
    fn live_resolution_keeps_the_admitted_project_root() {
        let engine = empty_test_engine();
        let workspace = tempfile::tempdir().unwrap();
        let binding = live_test_binding(&engine, workspace.path());
        assert_eq!(
            binding.resolution_workspace(),
            binding.execution_workspace()
        );
        assert_eq!(binding.resolution_workspace(), Some(workspace.path()));
    }

    #[test]
    fn project_binding_accepts_only_bundle_content_for_projectless_subject_resolution() {
        let engine = empty_test_engine();
        let workspace = tempfile::tempdir().unwrap();
        let binding = live_test_binding(&engine, workspace.path());

        binding
            .validate_resolution_closure(&sealed_projectless_resolution(ItemSpace::Bundle).unwrap())
            .expect("a bundle-only projectless subject may execute under project authority");

        let error = sealed_projectless_resolution(ItemSpace::Project)
            .expect_err("project content must never enter projectless subject resolution");
        let rendered = format!("{error:#}");
        assert!(
            rendered.contains("project-space content"),
            "unexpected rejection: {rendered}"
        );
    }

    #[test]
    fn sealed_cow_program_from_generation_a_validates_under_same_lineage_generation_b() {
        let engine = empty_test_engine();
        let original = tempfile::tempdir().unwrap();
        let generation_a_workspace = tempfile::tempdir().unwrap();
        let generation_b_workspace = tempfile::tempdir().unwrap();
        let base = "a".repeat(64);
        let generation_b = "b".repeat(64);
        let authority_a = ryeos_state::objects::ExecutionProjectAuthority::pinned(
            "test-project".to_string(),
            Some(original.path().to_path_buf()),
            base.clone(),
            ryeos_state::objects::PinnedProjectRealization::Cow {
                terminal_publication: ryeos_state::objects::PinnedTerminalPublication::Discard,
            },
            ryeos_state::objects::EnvironmentAuthority::None,
            Vec::new(),
        )
        .unwrap();
        let authority_b = authority_a
            .transition_operational_generation(
                ryeos_state::objects::OperationalProjectAuthorityTransition::AdvancePinnedCowContinuation {
                    result_snapshot_hash: &generation_b,
                },
            )
            .unwrap();
        let subject_a = ryeos_engine::contracts::SubjectResolutionAuthority::CowWorkspace {
            base_snapshot_hash: base.clone(),
            current_operational_generation: base.clone(),
        };
        let subject_b = ryeos_engine::contracts::SubjectResolutionAuthority::CowWorkspace {
            base_snapshot_hash: base,
            current_operational_generation: generation_b,
        };
        let plan_context = PlanContext {
            logical_project: ryeos_engine::contracts::unestablished_project(&subject_b),
            requested_by: EffectivePrincipal::Local(Principal {
                fingerprint: "fp:cow-recovery-test".to_string(),
                scopes: Vec::new(),
            }),
            project_context: ProjectContext::LocalPath {
                path: generation_b_workspace.path().to_path_buf(),
            },
            subject_resolution_authority: subject_b.clone(),
            current_site_id: "site:test".to_string(),
            origin_site_id: "site:test".to_string(),
            execution_hints: ExecutionHints::default(),
            scheduled_fire: None,
            validate_only: false,
        };
        let binding =
            AdmittedProjectBinding::restore(&engine, &plan_context, authority_b, subject_b)
                .unwrap();
        assert_eq!(
            binding.resolution_workspace(),
            Some(generation_b_workspace.path())
        );
        let sealed = sealed_cow_resolution(subject_a, generation_a_workspace.path().to_path_buf());
        binding.validate_resolution_closure(&sealed).unwrap();
    }

    #[test]
    fn sealed_cow_program_from_another_base_is_rejected() {
        let engine = empty_test_engine();
        let original = tempfile::tempdir().unwrap();
        let active_workspace = tempfile::tempdir().unwrap();
        let sealed_workspace = tempfile::tempdir().unwrap();
        let active_base = "a".repeat(64);
        let other_base = "c".repeat(64);
        let authority = ryeos_state::objects::ExecutionProjectAuthority::pinned(
            "test-project".to_string(),
            Some(original.path().to_path_buf()),
            active_base.clone(),
            ryeos_state::objects::PinnedProjectRealization::Cow {
                terminal_publication: ryeos_state::objects::PinnedTerminalPublication::Discard,
            },
            ryeos_state::objects::EnvironmentAuthority::None,
            Vec::new(),
        )
        .unwrap();
        let subject = ryeos_engine::contracts::SubjectResolutionAuthority::CowWorkspace {
            base_snapshot_hash: active_base.clone(),
            current_operational_generation: active_base,
        };
        let plan_context = PlanContext {
            logical_project: ryeos_engine::contracts::unestablished_project(&subject),
            requested_by: EffectivePrincipal::Local(Principal {
                fingerprint: "fp:cow-recovery-test".to_string(),
                scopes: Vec::new(),
            }),
            project_context: ProjectContext::LocalPath {
                path: active_workspace.path().to_path_buf(),
            },
            subject_resolution_authority: subject.clone(),
            current_site_id: "site:test".to_string(),
            origin_site_id: "site:test".to_string(),
            execution_hints: ExecutionHints::default(),
            scheduled_fire: None,
            validate_only: false,
        };
        let binding =
            AdmittedProjectBinding::restore(&engine, &plan_context, authority, subject).unwrap();
        let sealed = sealed_cow_resolution(
            ryeos_engine::contracts::SubjectResolutionAuthority::CowWorkspace {
                base_snapshot_hash: other_base.clone(),
                current_operational_generation: other_base,
            },
            sealed_workspace.path().to_path_buf(),
        );
        assert!(binding.validate_resolution_closure(&sealed).is_err());
    }

    #[test]
    fn project_binding_rejects_an_equivalent_but_different_engine_instance() {
        let admitted_engine = empty_test_engine();
        let different_engine = empty_test_engine();
        let scratch = tempfile::tempdir().unwrap().keep();
        let lifeline = Arc::new(crate::temp_dir_guard::TempDirGuard::new(scratch.clone()));
        let provenance = crate::execution_provenance::ExecutionProvenance::root_projectless(
            scratch,
            admitted_engine.clone(),
            lifeline,
            ryeos_state::objects::ExecutionProjectAuthority::PROJECTLESS,
        )
        .unwrap();
        let plan_context = PlanContext {
            logical_project: ryeos_engine::contracts::LogicalProject::Absent(
                ryeos_engine::contracts::LogicalProjectAbsence::Projectless,
            ),
            requested_by: EffectivePrincipal::Local(Principal {
                fingerprint: "fp:project-binding-test".to_string(),
                scopes: Vec::new(),
            }),
            project_context: ProjectContext::None,
            subject_resolution_authority:
                ryeos_engine::contracts::SubjectResolutionAuthority::Projectless,
            current_site_id: "site:test".to_string(),
            origin_site_id: "site:test".to_string(),
            execution_hints: ExecutionHints::default(),
            scheduled_fire: None,
            validate_only: false,
        };

        AdmittedProjectBinding::from_provenance(&admitted_engine, &plan_context, &provenance)
            .expect("the exact provenance engine is admitted");
        let error =
            AdmittedProjectBinding::from_provenance(&different_engine, &plan_context, &provenance)
                .expect_err(
                    "equivalent engine configuration must not replace the provenance engine",
                );
        assert!(
            error
                .to_string()
                .contains("does not match execution provenance engine")
        );
    }

    #[test]
    fn sealed_root_request_serializes_current_schema_and_requires_project_authority() {
        let fixture = SealedRootExecutionRequest::storage_test_fixture();
        let value = serde_json::to_value(&fixture).unwrap();
        assert_eq!(
            value["schema_version"],
            json!(SEALED_ROOT_EXECUTION_REQUEST_SCHEMA_VERSION)
        );
        assert_eq!(value["project_authority"]["kind"], json!("projectless"));
        assert!(value["scheduled_fire"].is_null());
        assert_eq!(
            value["executor_route"]["route"],
            json!("managed_runtime_for_kind")
        );
        assert_eq!(
            value["executor_route"]["runtime_ref"],
            json!("runtime:storage-fixture")
        );
        assert_eq!(value["executor_route"]["serves_kind"], json!("graph"));
        assert_eq!(
            value["executor_route"]["executor_ref"],
            json!("native:storage-fixture")
        );

        let mut missing_authority = value.clone();
        missing_authority
            .as_object_mut()
            .unwrap()
            .remove("project_authority");
        assert!(serde_json::from_value::<SealedRootExecutionRequest>(missing_authority).is_err());

        let mut missing_scheduled_fire = value.clone();
        missing_scheduled_fire
            .as_object_mut()
            .unwrap()
            .remove("scheduled_fire");
        assert!(
            serde_json::from_value::<SealedRootExecutionRequest>(missing_scheduled_fire).is_err()
        );

        let mut incomplete_route = value.clone();
        incomplete_route["executor_route"]
            .as_object_mut()
            .unwrap()
            .remove("runtime_content_hash");
        assert!(serde_json::from_value::<SealedRootExecutionRequest>(incomplete_route).is_err());

        let mut old_schema = value;
        old_schema["schema_version"] = json!(SEALED_ROOT_EXECUTION_REQUEST_SCHEMA_VERSION - 1);
        let old_schema: SealedRootExecutionRequest = serde_json::from_value(old_schema).unwrap();
        let capsule_root = tempfile::tempdir().unwrap();
        let error = old_schema
            .restore(&empty_test_engine(), capsule_root.path())
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("sealed root execution request schema mismatch")
        );
    }

    fn signed_verified_item(
        body_hash: &str,
        source_hash: &str,
        signer_fingerprint: &str,
    ) -> VerifiedItem {
        VerifiedItem {
            resolved: ResolvedItem {
                logical_project: ryeos_engine::contracts::LogicalProject::Absent(
                    ryeos_engine::contracts::LogicalProjectAbsence::Projectless,
                ),
                canonical_ref: CanonicalRef::parse("service:items/effective").unwrap(),
                kind: "service".to_string(),
                source_path: PathBuf::from("/bundle/.ryeos/services/items/effective.yaml"),
                source_space: ItemSpace::Bundle,
                source_root: ItemSourceRoot::Bundle {
                    name: "fixture".to_owned(),
                },
                resolved_from: "bundle:standard".to_string(),
                shadowed: Vec::new(),
                probed_absent: Vec::new(),
                materialized_project_root: None,
                subject_resolution_authority:
                    ryeos_engine::contracts::SubjectResolutionAuthority::Projectless,
                raw_content_digest: body_hash.to_string(),
                content_hash: source_hash.to_string(),
                signature_header: Some(SignatureHeader {
                    timestamp: "2026-07-16T00:00:00Z".to_string(),
                    content_hash: body_hash.to_string(),
                    signature_b64: "signature".to_string(),
                    signer_fingerprint: signer_fingerprint.to_string(),
                }),
                source_format: ResolvedSourceFormat {
                    extension: ".yaml".to_string(),
                    parser: "parser:yaml".to_string(),
                    signature: SignatureEnvelope {
                        prefix: "# ".to_string(),
                        suffix: None,
                        after_shebang: false,
                    },
                },
                metadata: ItemMetadata::default(),
            },
            signer: Some(SignerFingerprint(signer_fingerprint.to_string())),
            trust_class: TrustClass::Trusted,
            pinned_version: None,
        }
    }

    #[test]
    fn signed_admission_compares_header_to_signature_stripped_body_hash() {
        let signer = "22".repeat(32);
        let body_hash = "33".repeat(32);
        let source_hash = "44".repeat(32);
        let verified = signed_verified_item(&body_hash, &source_hash, &signer);

        assert_eq!(verified_item_signer(&verified).unwrap(), Some(signer));

        let mut inconsistent = verified;
        let verified_raw = "55".repeat(32);
        inconsistent.resolved.raw_content_digest = verified_raw.clone();
        let error = verified_item_signer(&inconsistent).unwrap_err().to_string();
        assert!(error.contains("conflicting verified and header content hashes"));
        assert!(error.contains(&body_hash));
        assert!(error.contains(&verified_raw));
    }

    #[test]
    fn canonical_principal_identifier_is_structured_but_scheme_agnostic() {
        assert!(validate_principal_identifier("principal", "session:session-1").is_ok());
        assert!(
            validate_principal_identifier("principal", &format!("fp:{}", "ab".repeat(32))).is_ok()
        );
        assert!(validate_principal_identifier("principal", "actor:agent-1").is_ok());

        for invalid in [
            "",
            " session:value",
            "session:value ",
            "session:",
            "Session:value",
            "session",
            "session:\nvalue",
        ] {
            assert!(
                validate_principal_identifier("principal", invalid).is_err(),
                "accepted invalid principal identifier {invalid:?}"
            );
        }
    }

    #[test]
    fn engine_and_state_history_duration_domains_match() {
        assert_eq!(
            ryeos_engine::history_policy::MAX_TERMINAL_DURATION_SECONDS,
            ryeos_state::MAX_TERMINAL_DURATION_SECONDS
        );
    }

    #[test]
    fn capture_history_policy_maps_engine_types_without_string_roundtrip() {
        let policy = ResolvedThreadHistoryPolicy {
            retention: ryeos_engine::history_policy::ThreadHistoryRetention::TerminalFor {
                seconds: 60,
            },
            canonical_item_ref: "directive:test".to_string(),
            item_content_hash: "11".repeat(32),
            item_signer_fingerprint: Some("22".repeat(32)),
            item_trust_class: TrustClass::Trusted,
            kind_schema_content_hash: "33".repeat(32),
            source: PolicyProvenance::ItemAuthored {
                composed_path: "history".to_string(),
                requested_seconds: 30,
                effective_trust_class: ResolutionTrustClass::TrustedProject,
                minimum_clamp: Some(ryeos_engine::history_policy::ThreadHistoryMinimumClamp {
                    requested_seconds: 30,
                    minimum_seconds: 60,
                }),
                node_policy: NodeHistoryPolicyProvenance {
                    path: PathBuf::from(ryeos_engine::history_policy::NODE_HISTORY_POLICY_CONFIG),
                    space: ItemSpace::Project,
                    content_hash: "44".repeat(32),
                    signer_fingerprint: "55".repeat(32),
                },
            },
        };

        let captured = capture_thread_history_policy(&policy).unwrap();
        assert_eq!(
            captured.item_trust_class,
            ryeos_state::objects::CapturedItemTrustClass::Trusted
        );
        assert!(matches!(
            &captured.resolved_from,
            ryeos_state::objects::CapturedPolicyProvenance::ItemAuthored {
                effective_trust_class:
                    ryeos_state::objects::CapturedEffectiveTrustClass::TrustedProject,
                minimum_clamp: Some(ryeos_state::objects::CapturedThreadHistoryMinimumClamp {
                    requested_seconds: 30,
                    minimum_seconds: 60,
                }),
                ..
            }
        ));
        let wire = serde_json::to_value(captured).unwrap();
        assert_eq!(wire["item_trust_class"], json!("trusted"));
        assert_eq!(
            wire["resolved_from"]["item_authored"]["effective_trust_class"],
            json!("trusted_project")
        );
        assert_eq!(
            wire["resolved_from"]["item_authored"]["node_policy"]["space"],
            json!("project")
        );
        assert_eq!(
            wire["resolved_from"]["item_authored"]["node_policy"]["path"],
            json!(ryeos_engine::history_policy::NODE_HISTORY_POLICY_CONFIG)
        );
    }

    #[test]
    fn managed_envelope_is_native_success_with_outputs_and_cost() {
        let result = json!("directive_return");
        let outputs = json!({ "answer": 42 });
        let raw_cost = json!({ "input_tokens": 120, "output_tokens": 45, "total_usd": "0.0012" });
        let env = managed_runtime_envelope(
            "T-child",
            "completed",
            Some(&result),
            None,
            Some(&raw_cost),
            &outputs,
            &["w1".to_string()],
        );
        assert_eq!(env["success"], json!(true));
        assert_eq!(env["child_thread_id"], json!("T-child"));
        assert_eq!(env["status"], json!("completed"));
        assert_eq!(env["result"], result);
        // Structured outputs + warnings are preserved verbatim (raw cost too).
        assert_eq!(env["outputs"], outputs);
        assert_eq!(env["warnings"], json!(["w1"]));
        assert_eq!(env["cost"]["input_tokens"], json!(120));
    }

    #[test]
    fn degraded_envelope_is_visible_failure() {
        let child_result = json!({ "answer": 42 });
        let env = degraded_follow_envelope("T-child", "completed", Some(&child_result), None, None);
        // A lost canonical envelope becomes a visible in-band FAILURE so the parent
        // resumes into on_error, not a silent empty success.
        assert_eq!(env["success"], json!(false));
        assert_eq!(env["child_thread_id"], json!("T-child"));
        assert_eq!(env["status"], json!("failed"));
        assert_eq!(env["result"]["code"], json!(DEGRADED_FOLLOW_ENVELOPE_CODE));
        assert_eq!(env["result"]["child_status"], json!("completed"));
        assert_eq!(env["result"]["child_result"], child_result);
        assert_eq!(env["cost"], json!(null));
    }

    #[test]
    fn degraded_envelope_reports_the_childs_own_typed_failure_when_it_names_the_child() {
        let failure = ryeos_runtime::RuntimeFailure::platform(
            "T-child",
            "hard_spend_bound_ineligible",
            "launch_refused",
            "hard spend limit 1 requires a mechanically proven spend bound",
            false,
        );
        let error = serde_json::to_value(&failure).unwrap();
        let env = degraded_follow_envelope("T-child", "failed", None, Some(&error), None);
        assert_eq!(env["success"], json!(false));
        assert_eq!(env["result"], error);
        assert_eq!(env["result"]["code"], json!("hard_spend_bound_ineligible"));
        assert_eq!(env["result"]["origin"], json!("platform"));
        // The marker that the canonical envelope was lost stays in the warnings.
        assert_eq!(env["warnings"], json!([DEGRADED_FOLLOW_ENVELOPE_CODE]));
    }

    #[test]
    fn degraded_envelope_ignores_a_typed_failure_that_names_another_thread() {
        let failure = ryeos_runtime::RuntimeFailure::platform(
            "T-other",
            "hard_spend_bound_ineligible",
            "launch_refused",
            "refused",
            false,
        );
        let error = serde_json::to_value(&failure).unwrap();
        let env = degraded_follow_envelope("T-child", "failed", None, Some(&error), None);
        assert_eq!(env["result"]["code"], json!(DEGRADED_FOLLOW_ENVELOPE_CODE));
        assert_eq!(env["result"]["child_result"], error);
    }

    fn waiter(phase: &str, terminal: Option<&str>) -> crate::runtime_db::FollowWaiter {
        crate::runtime_db::FollowWaiter {
            follow_key: "parent-1/gr-1/n_follow/3".to_string(),
            parent_thread_id: "parent-1".to_string(),
            parent_chain_root_id: "chain-parent".to_string(),
            parent_successor_thread_id: Some("succ-1".to_string()),
            follow_node: "n_follow".to_string(),
            graph_run_id: "gr-1".to_string(),
            step_count: 3,
            frontier_id: None,
            fanout: false,
            expected_children: 1,
            child_project_authority: None,
            children: vec![crate::runtime_db::FollowWaiterChild {
                item_index: 0,
                item_ref: "directive:example/child".to_string(),
                spec_hash: "spec-1".to_string(),
                child_thread_id: "child-1".to_string(),
                child_chain_root_id: "chain-child".to_string(),
                sealed_root_request: SealedRootExecutionRequest::storage_test_fixture(),
                terminal_thread_id: terminal.map(|_| "child-tail".to_string()),
                terminal_status: terminal.map(str::to_string),
                terminal_envelope: None,
                created_at_ms: 0,
                updated_at_ms: 0,
            }],
            phase: phase.to_string(),
            created_at_ms: 0,
            updated_at_ms: 0,
        }
    }

    fn settled_envelope(
        status: ryeos_runtime::envelope::RuntimeResultStatus,
        result: Value,
        cost: Option<&ryeos_runtime::envelope::RuntimeCost>,
    ) -> Value {
        ryeos_runtime::envelope::encode_follow_terminal_envelope(
            "T-child-tail",
            status,
            result,
            cost,
        )
        .unwrap()
    }

    #[test]
    fn child_thread_settled_payload_carries_a_worker_result_and_cost() {
        use ryeos_runtime::envelope::{RuntimeCost, RuntimeResultStatus, UsdNanos};
        let waiter = waiter(crate::runtime_db::follow_phase::READY, Some("completed"));
        let cost = RuntimeCost {
            input_tokens: 7,
            output_tokens: 9,
            total_usd: UsdNanos::from_nanos(1_000).unwrap(),
            basis: None,
            usage_status: Default::default(),
        };
        let envelope = settled_envelope(
            RuntimeResultStatus::Completed,
            json!({
                "child_thread_id": "T-child-tail", "status": "completed",
                "outcome_kind": "completed",
                "result": {"turn_id": "t1", "result": {"text": "all done", "truncated": false}},
                "cost": null,
            }),
            Some(&cost),
        );
        let payload =
            child_thread_settled_payload(&waiter, &waiter.children[0], &envelope).unwrap();
        // `child_thread_id` is the id the follow's `child_thread_spawned` names.
        assert_eq!(payload["child_thread_id"], json!("child-1"));
        assert_eq!(payload["follow_key"], json!("parent-1/gr-1/n_follow/3"));
        assert_eq!(payload["node"], json!("n_follow"));
        assert_eq!(payload["cohort_index"], json!(0));
        assert_eq!(payload["status"], json!("completed"));
        assert_eq!(payload["outcome_kind"], json!("completed"));
        assert_eq!(payload["result_summary"], json!("all done"));
        assert_eq!(payload["truncated"], json!(false));
        assert_eq!(
            payload["cost"],
            json!({"input_tokens": 7, "output_tokens": 9, "total_usd": "0.000001"})
        );
    }

    #[test]
    fn child_thread_settled_payload_always_names_an_outcome_kind() {
        use ryeos_runtime::envelope::RuntimeResultStatus;
        let waiter = waiter(crate::runtime_db::follow_phase::READY, Some("cancelled"));
        let worker_failure = settled_envelope(
            RuntimeResultStatus::Cancelled,
            json!({
                "child_thread_id": "T-child-tail", "status": "cancelled",
                "outcome_kind": "approval_required", "result": null, "cost": null,
            }),
            None,
        );
        let payload =
            child_thread_settled_payload(&waiter, &waiter.children[0], &worker_failure).unwrap();
        assert_eq!(payload["outcome_kind"], json!("approval_required"));
        assert_eq!(payload["status"], json!("cancelled"));
        assert_eq!(payload["result_summary"], json!(null));
        assert_eq!(payload["cost"], json!(null));

        // A child that reports no classification falls back to its status.
        for (status, kind) in [
            (RuntimeResultStatus::Completed, "completed"),
            (RuntimeResultStatus::Failed, "failed"),
            (RuntimeResultStatus::Cancelled, "cancelled"),
        ] {
            let envelope = settled_envelope(status, json!({"answer": 1}), None);
            let payload =
                child_thread_settled_payload(&waiter, &waiter.children[0], &envelope).unwrap();
            assert_eq!(payload["outcome_kind"], json!(kind));
            assert_eq!(payload["result_summary"], json!(null));
        }
    }

    #[test]
    fn child_thread_settled_summary_is_bounded_on_a_utf8_boundary() {
        use ryeos_runtime::envelope::RuntimeResultStatus;
        let waiter = waiter(crate::runtime_db::follow_phase::READY, Some("completed"));
        // Each `é` is two bytes, so the 2 KiB cut lands between two of them
        // only if the cut respects the boundary.
        let text = format!("a{}", "é".repeat(2000));
        let envelope = settled_envelope(
            RuntimeResultStatus::Completed,
            json!({
                "child_thread_id": "T-child-tail", "status": "completed",
                "outcome_kind": "completed",
                "result": {"result": {"text": text, "truncated": false}}, "cost": null,
            }),
            None,
        );
        let payload =
            child_thread_settled_payload(&waiter, &waiter.children[0], &envelope).unwrap();
        let summary = payload["result_summary"].as_str().unwrap();
        assert!(summary.len() <= CHILD_THREAD_SETTLED_SUMMARY_BYTES);
        assert_eq!(summary.len(), CHILD_THREAD_SETTLED_SUMMARY_BYTES - 1);
        assert!(text.starts_with(summary));
        assert_eq!(payload["truncated"], json!(true));

        let (whole, cut) = cut_on_char_boundary("short", 2048);
        assert_eq!((whole, cut), ("short", false));
    }

    #[test]
    fn child_thread_settled_operation_id_is_keyed_by_the_child() {
        let waiter = waiter(crate::runtime_db::follow_phase::READY, None);
        let child = &waiter.children[0];
        let first = child_thread_settled_operation_id(&waiter.follow_key, child).unwrap();
        assert_eq!(
            first,
            child_thread_settled_operation_id(&waiter.follow_key, child).unwrap()
        );
        let mut other = child.clone();
        other.child_thread_id = "child-2".to_string();
        assert_ne!(
            first,
            child_thread_settled_operation_id(&waiter.follow_key, &other).unwrap()
        );
    }

    #[test]
    fn follow_fact_suspended_parent_wire_shape() {
        let f =
            FollowFact::suspended_parent(&waiter(crate::runtime_db::follow_phase::WAITING, None));
        let v = serde_json::to_value(&f).unwrap();
        assert_eq!(v["role"], json!("suspended_parent"));
        assert_eq!(v["display_state"], json!("suspended"));
        assert_eq!(v["phase"], json!("waiting"));
        assert_eq!(v["follow_node"], json!("n_follow"));
        assert_eq!(v["child_thread_id"], json!("child-1"));
        assert_eq!(v["child_chain_root_id"], json!("chain-child"));
        // Still running → terminal status present but null.
        assert!(v.get("child_terminal_status").is_some());
        assert_eq!(v["child_terminal_status"], json!(null));
        assert_eq!(v["parent_successor_thread_id"], json!("succ-1"));
    }

    #[test]
    fn follow_fact_resume_successor_live_omits_phase_carries_terminal() {
        let f = FollowFact::resume_successor_live(&waiter(
            crate::runtime_db::follow_phase::READY,
            Some("completed"),
        ));
        let v = serde_json::to_value(&f).unwrap();
        assert_eq!(v["role"], json!("resume_successor"));
        assert_eq!(v["display_state"], json!("resumed"));
        // `phase` is a suspended_parent-only field.
        assert!(
            v.get("phase").is_none(),
            "resume_successor carries no phase"
        );
        assert_eq!(v["child_terminal_status"], json!("completed"));
        assert_eq!(v["child_chain_root_id"], json!("chain-child"));
    }

    #[test]
    fn follow_fact_resume_successor_durable_is_minimal() {
        let f = FollowFact::resume_successor_durable("succ-9");
        let v = serde_json::to_value(&f).unwrap();
        assert_eq!(v["role"], json!("resume_successor"));
        assert_eq!(v["display_state"], json!("resumed"));
        assert!(v.get("phase").is_none());
        assert!(v.get("follow_node").is_none());
        assert!(v.get("child_thread_id").is_none());
        assert!(v.get("child_chain_root_id").is_none());
        // Present-but-null (the field is always emitted when the fact exists).
        assert_eq!(v["child_terminal_status"], json!(null));
        assert_eq!(v["parent_successor_thread_id"], json!("succ-9"));
    }

    #[test]
    fn verified_list_display_carries_no_unauthorized_enrichment() {
        let root = tempfile::tempdir().expect("tempdir");
        let (_store_owner, state) =
            crate::state::test_support::build(root.path()).expect("application state");
        let item = |thread_id: &str, status: &str| ThreadListItem {
            thread_id: thread_id.to_string(),
            chain_root_id: thread_id.to_string(),
            kind: "unprofiled_kind".to_string(),
            status: status.to_string(),
            item_ref: "directive:demo".to_string(),
            launch_mode: "managed_async".to_string(),
            current_site_id: "site:test".to_string(),
            origin_site_id: "site:test".to_string(),
            upstream_thread_id: None,
            successor_thread_id: None,
            requested_by: Some("fp:test".to_string()),
            project_root: Some("/srv/project".to_string()),
            project_authority: None,
            lifecycle_authority: None,
            admitted_launch_capsule_hash: None,
            created_at: "t".to_string(),
            updated_at: "t".to_string(),
        };
        let views = state.threads.display_verified_thread_list_items(vec![
            item("T-b", "continued"),
            item("T-a", "running"),
        ]);
        assert_eq!(
            views
                .iter()
                .map(|view| view.item.thread_id.as_str())
                .collect::<Vec<_>>(),
            ["T-b", "T-a"],
            "the caller's verified order is preserved"
        );
        for view in &views {
            assert!(view.follow.is_none());
            assert!(view.project.is_none(), "no project path is disclosed");
            assert_eq!(view.pending, 0);
            assert!(view.facets.is_empty());
            assert!(view.current_node.is_none());
            assert!(view.error.is_none());
            assert!(!view.execution.supports_continuation);
            assert!(!view.execution.supports_operator_followup);
        }
        assert!(
            state
                .threads
                .display_verified_thread_list_items(Vec::new())
                .is_empty()
        );
    }

    fn worker_profile() -> crate::kind_profiles::ThreadKindProfile {
        crate::kind_profiles::ThreadKindProfile {
            root_executable: true,
            supports_interrupt: false,
            supports_continuation: true,
            supports_operator_followup: false,
            acts_from_item: true,
            retirement_fence: false,
            listing: Default::default(),
        }
    }

    fn sealed(
        interrupt: &str,
        followup: &str,
        decline: &str,
    ) -> crate::thread_acts::SealedThreadActs {
        crate::thread_acts::SealedThreadActs {
            interrupt: interrupt.to_string(),
            followup: followup.to_string(),
            decline: decline.to_string(),
            decline_max_chars: None,
        }
    }

    #[test]
    fn a_worker_thread_follow_up_is_its_sealed_follow_up_mode() {
        // The kind's own boolean is never read for a kind that takes its acts
        // from the item: the sealed follow-up mode alone decides.
        let mut profile = worker_profile();
        // Even a stray `true` on the profile is never read.
        profile.supports_operator_followup = true;
        for (acts, expected) in [
            (Some(sealed("mid_turn", "mid_turn", "in_reply")), true),
            (Some(sealed("none", "between_turns", "next_prompt")), true),
            (Some(sealed("mid_turn", "none", "none")), false),
            (Some(sealed("none", "none", "none")), false),
            (None, false),
        ] {
            assert_eq!(
                followup_fact(true, &profile, acts.as_ref()),
                expected,
                "{acts:?}"
            );
        }
        assert!(
            !followup_fact(false, &profile, Some(&sealed("none", "mid_turn", "none"))),
            "a kind that cannot continue takes no follow-up"
        );
    }

    #[test]
    fn a_kind_with_its_own_follow_up_fact_ignores_sealed_acts() {
        let mut profile = worker_profile();
        profile.acts_from_item = false;
        profile.supports_operator_followup = true;
        assert!(followup_fact(true, &profile, None));
        profile.supports_operator_followup = false;
        assert!(!followup_fact(
            true,
            &profile,
            Some(&sealed("mid_turn", "mid_turn", "in_reply"))
        ));
    }

    #[test]
    fn a_list_row_carries_the_sealed_modes_only_when_something_is_sealed() {
        let row = |acts| ThreadListView {
            item: ThreadListItem {
                thread_id: "T-w".to_string(),
                chain_root_id: "T-w".to_string(),
                kind: "worker_execution".to_string(),
                status: "running".to_string(),
                item_ref: "worker_execution:demo".to_string(),
                launch_mode: "managed_async".to_string(),
                current_site_id: "site:test".to_string(),
                origin_site_id: "site:test".to_string(),
                upstream_thread_id: None,
                successor_thread_id: None,
                requested_by: None,
                project_root: None,
                project_authority: None,
                lifecycle_authority: None,
                admitted_launch_capsule_hash: None,
                created_at: "t".to_string(),
                updated_at: "t".to_string(),
            },
            execution: ExecutionFacts {
                supports_continuation: true,
                supports_operator_followup: true,
            },
            acts,
            follow: None,
            project: None,
            pending: 0,
            facets: Default::default(),
            title: None,
            current_node: None,
            error: None,
        };
        let sealed_row =
            serde_json::to_value(row(Some(sealed("none", "between_turns", "next_prompt"))))
                .unwrap();
        assert_eq!(
            sealed_row["acts"],
            json!({"interrupt": "none", "followup": "between_turns", "decline": "next_prompt"})
        );
        assert!(
            serde_json::to_value(row(None))
                .unwrap()
                .get("acts")
                .is_none()
        );
    }

    #[test]
    fn one_unreadable_row_names_its_failure_and_leaves_the_others() {
        let malformed = serde_json::json!({"worker_execution": {"thread_acts": {
            "interrupt": {"mode": "none"}, "followup": {"mode": "none"}
        }}});
        let read = |launch: Option<&Value>| -> Result<(ExecutionFacts, Option<crate::thread_acts::SealedThreadActs>)> {
            let acts = match launch {
                Some(value) => crate::thread_acts::SealedThreadActs::from_runtime_launch(
                    &json!({"runtime_data": value}),
                )?,
                None => None,
            };
            let profile = worker_profile();
            let facts = ExecutionFacts {
                supports_continuation: true,
                supports_operator_followup: followup_fact(true, &profile, acts.as_ref()),
            };
            Ok((facts, acts))
        };
        let good = json!({"worker_execution": {"thread_acts": {
            "interrupt": {"mode": "none"}, "followup": {"mode": "between_turns"},
            "decline": {"reason": "none"}
        }}});
        let rows: Vec<_> = [Some(&good), Some(&malformed), None]
            .into_iter()
            .map(|launch| list_row_facts(true, "T-row", read(launch)))
            .collect();
        assert!(rows[0].0.supports_operator_followup && rows[0].2.is_none() && rows[0].1.is_some());
        assert!(!rows[1].0.supports_operator_followup && rows[1].1.is_none());
        assert_eq!(
            rows[1].2.as_deref(),
            Some("sealed_acts_unreadable"),
            "the row names a fixed text, never the cause"
        );
        assert_eq!(
            combine_row_errors(Some("Error: compile graph".into()), rows[1].2.clone()).as_deref(),
            Some("Error: compile graph; sealed_acts_unreadable"),
            "a failed thread keeps its terminal summary beside the seal failure"
        );
        assert_eq!(
            combine_row_errors(Some("x".into()), None).as_deref(),
            Some("x")
        );
        assert_eq!(combine_row_errors(None, None), None);
        assert!(!rows[2].0.supports_operator_followup && rows[2].2.is_none());
    }

    #[test]
    fn thread_view_omits_absent_follow_and_zero_pending() {
        // A non-follow, un-steered thread pays nothing for the new fields.
        let view = ThreadListView {
            item: ThreadListItem {
                thread_id: "T-x".to_string(),
                chain_root_id: "T-x".to_string(),
                kind: "directive".to_string(),
                status: "running".to_string(),
                item_ref: "directive:demo".to_string(),
                launch_mode: "managed_async".to_string(),
                current_site_id: "site:test".to_string(),
                origin_site_id: "site:test".to_string(),
                upstream_thread_id: None,
                successor_thread_id: None,
                requested_by: None,
                project_root: None,
                project_authority: None,
                lifecycle_authority: None,
                admitted_launch_capsule_hash: None,
                created_at: "t".to_string(),
                updated_at: "t".to_string(),
            },
            acts: None,
            execution: ExecutionFacts {
                supports_continuation: true,
                supports_operator_followup: true,
            },
            follow: None,
            project: None,
            pending: 0,
            facets: std::collections::BTreeMap::new(),
            title: None,
            current_node: None,
            error: None,
        };
        let v = serde_json::to_value(&view).unwrap();
        assert!(v.get("follow").is_none(), "absent follow omitted");
        // A thread with no title says so: the field is present and null.
        assert_eq!(v.get("title"), Some(&Value::Null));
        assert!(v.get("pending").is_none(), "zero pending omitted");
        // Execution facts still flatten as before.
        assert_eq!(v["execution"]["supports_continuation"], json!(true));

        // A staged input surfaces the count.
        let steered = ThreadListView { pending: 2, ..view };
        let v2 = serde_json::to_value(&steered).unwrap();
        assert_eq!(v2["pending"], json!(2));
    }

    #[test]
    fn execution_tree_fan_in_reuses_one_decorated_snapshot_for_every_path() {
        let thread = ThreadListView {
            item: ThreadListItem {
                thread_id: "T-joined".to_string(),
                chain_root_id: "T-root".to_string(),
                kind: "graph".to_string(),
                status: "completed".to_string(),
                item_ref: "graph:test/fan-in".to_string(),
                launch_mode: "managed_async".to_string(),
                current_site_id: "site:test".to_string(),
                origin_site_id: "site:test".to_string(),
                upstream_thread_id: None,
                successor_thread_id: None,
                requested_by: None,
                project_root: None,
                project_authority: None,
                lifecycle_authority: None,
                admitted_launch_capsule_hash: None,
                created_at: "t0".to_string(),
                updated_at: "t1".to_string(),
            },
            acts: None,
            execution: ExecutionFacts {
                supports_continuation: true,
                supports_operator_followup: false,
            },
            follow: None,
            project: None,
            pending: 2,
            facets: BTreeMap::from([("game".to_string(), "fixture".to_string())]),
            title: None,
            current_node: Some(CurrentNode {
                node: "done".to_string(),
                step: 11,
            }),
            error: None,
        };
        let paths = vec![
            (
                "T-joined".to_string(),
                ExecutionTreePosition {
                    parent_thread_id: Some("T-left".to_string()),
                    relation: "spawned".to_string(),
                    depth: 3,
                    has_children: false,
                },
            ),
            (
                "T-joined".to_string(),
                ExecutionTreePosition {
                    parent_thread_id: Some("T-right".to_string()),
                    relation: "spawned".to_string(),
                    depth: 3,
                    has_children: false,
                },
            ),
        ];

        let rows = expand_execution_tree_paths(vec![thread], paths).unwrap();

        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].tree.parent_thread_id.as_deref(), Some("T-left"));
        assert_eq!(rows[1].tree.parent_thread_id.as_deref(), Some("T-right"));
        for row in rows {
            assert_eq!(row.thread.pending, 2);
            assert_eq!(
                row.thread.facets.get("game").map(String::as_str),
                Some("fixture")
            );
            let current = row.thread.current_node.expect("current graph node");
            assert_eq!(current.node, "done");
            assert_eq!(current.step, 11);
        }
    }

    #[test]
    fn terminal_error_summary_prefers_runtime_result_and_compacts_lines() {
        let raw = serde_json::json!({
            "reason": "runtime_exited_without_callback_finalization",
            "result": "Error: compile graph\n\nCaused by: bad expression"
        })
        .to_string();
        assert_eq!(
            terminal_error_summary(&raw).as_deref(),
            Some("Error: compile graph Caused by: bad expression")
        );
    }
}

#[cfg(test)]
mod signer_case_tests {
    use super::*;
    use ryeos_engine::resolution::{ResolutionStepName, ResolvedAncestor};

    fn signed_node(signer: &str) -> ResolvedAncestor {
        ResolvedAncestor {
            requested_id: "example".to_string(),
            resolved_ref: "directive:example".to_string(),
            source_path: PathBuf::from("/project/.ryeos/directives/example.md"),
            source_space: ItemSpace::Project,
            source_root: ItemSourceRoot::Project,
            trust_class: ryeos_engine::resolution::TrustClass::TrustedProject,
            signer_fingerprint: Some(signer.to_owned()),
            alias_resolution: None,
            added_by: ResolutionStepName::PipelineInit,
            raw_content: "# Example\n".to_string(),
            source_content_digest: "1".repeat(64),
            raw_content_digest: "2".repeat(64),
        }
    }

    #[test]
    fn an_uppercase_signer_fingerprint_is_refused_in_an_admitted_resolution() {
        validate_resolution_signer_authority(&signed_node(&"ab".repeat(32))).unwrap();
        let error = validate_resolution_signer_authority(&signed_node(&"AB".repeat(32)))
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("non-canonical signer fingerprint"),
            "{error}"
        );
        assert!(error.contains("64 lowercase hex"), "{error}");
    }
}

/// The managed-root birth a child admission performs.
pub struct ManagedChildBirth<'a> {
    pub request: &'a ResolvedExecutionRequest,
    pub project_authority: ryeos_state::objects::ExecutionProjectAuthority,
    pub initial_events: Vec<NewEventRecord>,
    pub launch_metadata: Option<&'a crate::launch_metadata::RuntimeLaunchMetadata>,
}

/// A child admitted with its lineage.
#[derive(Debug)]
pub struct AdmittedChild {
    /// A stop the child inherited when it was linked.
    pub inherited_stop: Option<crate::state_store::StopIntent>,
    /// `Appended`, or `AlreadyPresent` on a re-drive.
    pub lineage: ChildLineageAppendOutcome,
}

/// The birth refusal a detached reservation records when its parent could no
/// longer admit the child (gone, not running, stop-requested, or admission
/// closed). Nothing was written, and the reservation is never born.
pub const PARENT_CANNOT_ADMIT_CHILD: &str =
    ryeos_state::caller_refusal::PARENT_CANNOT_ADMIT_CHILD.code;
