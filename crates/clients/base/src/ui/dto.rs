//! RyeOs daemon DTOs.
//!
//! These structs model the JSON returned by the current daemon UI endpoints
//! without making those endpoint names part of the RyeOs product model.

use serde::{Deserialize, Serialize};

/// How the daemon delivered a `service:threads/input` submit. Typed so the
/// client branches on a variant, not a string literal. Unknown/future values
/// fold to `Unknown` (treated as non-launched).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThreadDelivery {
    Launched,
    Submitted,
    Refused,
    #[serde(other)]
    Unknown,
}

/// A control command submitted for an existing thread via
/// `service:commands/submit`. Typed so the client emits a variant, not a string
/// literal; serializes to the daemon's accepted `command_type` vocabulary
/// (validated daemon-side in `command_service`). Note: interrupting a *running*
/// directive is NOT one of these — that is a text-bearing live redirect via
/// `service:threads/input` (the foot input / Alt+Enter), not a control command.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThreadControlCommand {
    Continue,
    Cancel,
    Kill,
    Interrupt,
}

impl ThreadControlCommand {
    /// The wire `command_type` spelling.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Continue => "continue",
            Self::Cancel => "cancel",
            Self::Kill => "kill",
            Self::Interrupt => "interrupt",
        }
    }
}

/// A thread's lifecycle status as it arrives on the wire. Mirrors the substrate
/// status vocabulary (the daemon is the source of truth); typed here so UI code
/// classifies by variant rather than matching raw status strings scattered in
/// logic. Unknown/future values fold to `Unknown`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThreadStatus {
    Created,
    Running,
    Completed,
    Failed,
    Cancelled,
    Killed,
    TimedOut,
    Continued,
    #[serde(other)]
    Unknown,
}

impl ThreadStatus {
    /// Parse the wire spelling; unrecognized → `Unknown`. The one boundary
    /// where a status string becomes a variant (mirrors the substrate enum's
    /// own `from_str_lossy`).
    pub fn from_wire(status: &str) -> Self {
        match status {
            "created" => Self::Created,
            "running" => Self::Running,
            "completed" => Self::Completed,
            "failed" => Self::Failed,
            "cancelled" => Self::Cancelled,
            "killed" => Self::Killed,
            "timed_out" => Self::TimedOut,
            "continued" => Self::Continued,
            _ => Self::Unknown,
        }
    }
}

/// Daemon-authored per-execution facts, surfaced both on thread projections
/// (`thread.execution`) and on a continuation launch result — the substrate
/// authority the client gates machine-continuation (`supports_continuation`) and
/// operator-input (`supports_operator_followup`) affordances on. Mirrors the
/// daemon `ExecutionFacts`.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq)]
pub struct ExecutionFacts {
    #[serde(default)]
    pub supports_continuation: bool,
    /// `false` for machine-only kinds (graph): the kind is continuation-capable
    /// but folds no conversation, so the operator-input affordance must gate on
    /// this, not on `supports_continuation` alone.
    #[serde(default)]
    pub supports_operator_followup: bool,
}

/// Daemon-authored graph follow-lineage fact, surfaced on a thread projection's
/// `follow` field when the thread participates in a `follow:` relationship —
/// either the suspended parent awaiting a child chain, or the resume successor
/// that consumes the child's result. Instance-derived (distinct from the
/// kind-derived [`ExecutionFacts`]); absent (`None` on the row) for non-follow
/// threads. Mirrors the daemon `FollowFact` wire shape exactly.
#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
pub struct FollowFact {
    /// [`follow_role::SUSPENDED_PARENT`] or [`follow_role::RESUME_SUCCESSOR`].
    #[serde(default)]
    pub role: String,
    /// Computed display state ([`follow_display_state::SUSPENDED`] /
    /// [`follow_display_state::RESUMED`]): the coarse, tone-friendly lineage
    /// state a view labels off so a suspended parent reads distinctly from a
    /// stalled `continued`. Mirrors the daemon `FollowFact.display_state`.
    #[serde(default)]
    pub display_state: String,
    /// Live waiter phase (`waiting`/`ready`/`resuming`); `suspended_parent` only.
    #[serde(default)]
    pub phase: Option<String>,
    /// The graph node id that issued the follow.
    #[serde(default)]
    pub follow_node: Option<String>,
    /// The followed child chain's head thread.
    #[serde(default)]
    pub child_thread_id: Option<String>,
    /// The followed child chain's root id.
    #[serde(default)]
    pub child_chain_root_id: Option<String>,
    /// The child chain's terminal status once known; `None` while still running.
    #[serde(default)]
    pub child_terminal_status: Option<String>,
    /// The parent's resume-successor thread id.
    #[serde(default)]
    pub parent_successor_thread_id: Option<String>,
    /// Aggregate completion progress for a fanout cohort. Absent on classic
    /// daemon payloads and durable successor facts without a live waiter.
    #[serde(default)]
    pub cohort: Option<FollowCohortProgress>,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq)]
pub struct FollowCohortProgress {
    #[serde(default)]
    pub done: u32,
    #[serde(default)]
    pub expected: u32,
}

/// The `follow.role` wire strings a client branches on. Kept in sync with the
/// daemon `thread_lifecycle::follow_role`.
pub mod follow_role {
    pub const SUSPENDED_PARENT: &str = "suspended_parent";
    pub const RESUME_SUCCESSOR: &str = "resume_successor";
}

/// The `follow.display_state` wire strings — the coarse tone/label state. Kept in
/// sync with the daemon `thread_lifecycle::follow_display_state`.
pub mod follow_display_state {
    pub const SUSPENDED: &str = "suspended";
    pub const RESUME_QUEUED: &str = "resume_queued";
    pub const RESUMED: &str = "resumed";
}

impl FollowFact {
    /// This thread issued a follow and is suspended (`continued`) awaiting its
    /// child chain — never a valid operator-input target while suspended.
    pub fn is_suspended_parent(&self) -> bool {
        self.role == follow_role::SUSPENDED_PARENT
    }

    /// This thread is the parent's resume successor (consumes the child result).
    pub fn is_resume_successor(&self) -> bool {
        self.role == follow_role::RESUME_SUCCESSOR
    }
}

/// The typed result of a `service:threads/input` submit
/// (`{ thread_id?, delivery, notice?, pending?, execution? }`). A non-launch
/// invocation (e.g. a slash command) deserializes to all-default — `delivery`
/// absent.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct LaunchOutcome {
    #[serde(default)]
    pub thread_id: Option<String>,
    #[serde(default)]
    pub delivery: Option<ThreadDelivery>,
    #[serde(default)]
    pub notice: Option<String>,
    /// Staged-input depth after an accepted live steer (`delivery: submitted`) —
    /// the count of operator inputs queued behind the not-yet-folded ones.
    /// Absent on launch/refuse outcomes.
    #[serde(default)]
    pub pending: Option<u64>,
    /// Present on a continuation launch (kind known synchronously); absent on a
    /// fresh async launch (the thread is created later).
    #[serde(default)]
    pub execution: Option<ExecutionFacts>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct RyeosDimensionDto {
    #[serde(default)]
    pub schema_version: String,
    #[serde(default)]
    pub generated_at: String,
    #[serde(default)]
    pub session: RyeosSessionDto,
    #[serde(default)]
    pub local_node: RyeosLocalNodeDto,
    #[serde(default)]
    pub project: Option<RyeosProjectDto>,
    #[serde(default)]
    pub remotes: Vec<RyeosRemoteDto>,
    #[serde(default)]
    pub invalid_remotes: Vec<RyeosInvalidRemoteDto>,
    #[serde(default)]
    pub threads: RyeosThreadSummaryDto,
    #[serde(default)]
    pub schedules: RyeosScheduleSummaryDto,
    #[serde(default)]
    pub gc: RyeosGcSummaryDto,
}

/// The one attention response contract this client reads.
pub const ATTENTION_CONTRACT: &str = "ryeos.ui.attention.v3";

/// The attention queue as the daemon reports it. The counts are the daemon's
/// own; a client never derives them from the items.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct RyeosAttentionDto {
    #[serde(default)]
    pub schema_version: String,
    /// One page of the needs-you queue, oldest first.
    #[serde(default, rename = "attention")]
    pub items: Vec<RyeosAttentionItemDto>,
    #[serde(default)]
    pub counts: RyeosAttentionCountsDto,
    #[serde(default)]
    pub running: RyeosRunningDto,
}

impl RyeosAttentionDto {
    /// Read a response of the contract this client speaks; any other version
    /// is refused with the reason, since there is no reader for it.
    pub fn from_response(value: &serde_json::Value) -> Result<Self, String> {
        let found = value
            .get("schema_version")
            .and_then(serde_json::Value::as_str);
        if found != Some(ATTENTION_CONTRACT) {
            return Err(format!(
                "attention response is {}; this client reads {ATTENTION_CONTRACT}",
                found.unwrap_or("unversioned")
            ));
        }
        serde_json::from_value(value.clone()).map_err(|error| error.to_string())
    }
}

/// The one coverage-wording response contract this client reads.
pub const COVERAGE_WORDING_CONTRACT: &str = "ryeos.ui.coverage_wording.v1";

/// The tones a wording entry may name. `none` draws as the neutral ink.
const WORDING_TONES: [&str; 5] = ["none", "good", "warn", "danger", "accent"];

/// One sentence and the tone it is drawn in.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RyeosWordingEntry {
    pub label: String,
    pub tone: String,
}

/// The signed words for a table's coverage line, as the daemon serves them.
/// The client holds no wording of its own: with no words loaded, every
/// coverage line reads as unknown.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RyeosCoverageWordingDto {
    /// Used when the state is not one of `states`.
    pub fallback: RyeosWordingEntry,
    /// The default sentence for each state.
    pub states: std::collections::BTreeMap<String, RyeosWordingEntry>,
    /// The sentence for a reason, whichever state reports it.
    pub reasons: std::collections::BTreeMap<String, RyeosWordingEntry>,
    /// Signed bounds the client applies to what a source shows.
    #[serde(default)]
    pub limits: RyeosCoverageLimitsDto,
}

/// The signed bounds that ride with the coverage wording.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RyeosCoverageLimitsDto {
    /// The most rows one source shows, whether it is an array or a map. Absent
    /// means no bound.
    #[serde(default)]
    pub source_rows: Option<usize>,
}

impl RyeosCoverageWordingDto {
    /// The wording unit tests of this crate start from: the fixed "not known"
    /// sentence for every state, the signed 500-row bound, and nothing else.
    /// A test of the unloaded state clears the field.
    #[cfg(test)]
    pub(crate) fn unit_test_default() -> Self {
        Self {
            fallback: RyeosWordingEntry {
                label: "This page's coverage is not known.".into(),
                tone: "none".into(),
            },
            states: Default::default(),
            reasons: Default::default(),
            limits: RyeosCoverageLimitsDto {
                source_rows: Some(500),
            },
        }
    }

    /// Read a response of the contract this client speaks. Any other version,
    /// an empty sentence or a tone outside the closed list is refused.
    pub fn from_response(value: &serde_json::Value) -> Result<Self, String> {
        let found = value
            .get("schema_version")
            .and_then(serde_json::Value::as_str);
        if found != Some(COVERAGE_WORDING_CONTRACT) {
            return Err(format!(
                "coverage wording is {}; this client reads {COVERAGE_WORDING_CONTRACT}",
                found.unwrap_or("unversioned")
            ));
        }
        let wording: Self =
            serde_json::from_value(value.clone()).map_err(|error| error.to_string())?;
        let entries = std::iter::once(&wording.fallback)
            .chain(wording.states.values())
            .chain(wording.reasons.values());
        for entry in entries {
            if entry.label.trim().is_empty() {
                return Err("coverage wording has an empty sentence".into());
            }
            if !WORDING_TONES.contains(&entry.tone.as_str()) {
                return Err(format!(
                    "coverage wording has an unknown tone {}",
                    entry.tone
                ));
            }
        }
        if wording.limits.source_rows == Some(0) {
            return Err("coverage wording has a zero source row limit".into());
        }
        Ok(wording)
    }

    /// The sentence for a reported `(state, reason)`: the reason's own when it
    /// has one and the state is known, else the state's default, else the
    /// fallback. A code is never returned as text.
    pub fn resolve(&self, state: &str, reason: &str) -> &RyeosWordingEntry {
        match self.states.get(state) {
            Some(default) => self.reasons.get(reason).unwrap_or(default),
            None => &self.fallback,
        }
    }
}

/// One attention or running item, as far as the shell reads it.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct RyeosAttentionItemDto {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub tone: String,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub since_ms: i64,
    #[serde(default)]
    pub project_root: Option<String>,
    #[serde(default)]
    pub subject: RyeosAttentionSubjectDto,
    /// The actions the item allows, by name.
    #[serde(default)]
    pub actions: std::collections::BTreeMap<String, bool>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct RyeosAttentionSubjectDto {
    #[serde(default)]
    pub chain_root_id: String,
    #[serde(default)]
    pub thread_id: String,
}

/// The count of one project's items; a null root is a projectless run.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct RyeosProjectCountDto {
    #[serde(default)]
    pub project_root: Option<String>,
    #[serde(default)]
    pub count: usize,
}

/// What the principal is running: launched or followed, never scheduled or
/// child runs.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct RyeosRunningDto {
    #[serde(default)]
    pub count: usize,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub tone: String,
    #[serde(default)]
    pub by_project: Vec<RyeosProjectCountDto>,
    #[serde(default)]
    pub chains: Vec<String>,
    #[serde(default)]
    pub chains_truncated: bool,
    #[serde(default)]
    pub items: Vec<RyeosAttentionItemDto>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct RyeosAttentionCountsDto {
    #[serde(default)]
    pub total: usize,
    #[serde(default)]
    pub by_kind: Vec<RyeosAttentionKindCountDto>,
    #[serde(default)]
    pub by_project: Vec<RyeosProjectCountDto>,
    #[serde(default)]
    pub chains: Vec<String>,
    #[serde(default)]
    pub chains_truncated: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct RyeosAttentionKindCountDto {
    #[serde(default)]
    pub kind: String,
    /// The noun the bars show beside the count.
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub tone: String,
    #[serde(default)]
    pub count: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct RyeosSessionDto {
    #[serde(default)]
    pub session_id: String,
    #[serde(default)]
    pub root_ref: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub user_principal_id: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct RyeosLocalNodeDto {
    #[serde(default)]
    pub identity: RyeosIdentityDto,
    #[serde(default)]
    pub status: serde_json::Value,
    #[serde(default)]
    pub health: serde_json::Value,
    #[serde(default)]
    pub spaces: Vec<RyeosSpaceDto>,
    #[serde(default)]
    pub bundles: Vec<RyeosBundleDto>,
    #[serde(default)]
    pub services: Vec<RyeosServiceDto>,
    #[serde(default)]
    pub commands: Vec<RyeosCommandDto>,
    #[serde(default)]
    pub command_aliases: Vec<RyeosCommandDto>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct RyeosIdentityDto {
    #[serde(default)]
    pub principal_id: String,
    #[serde(default)]
    pub fingerprint: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct RyeosSpaceDto {
    #[serde(default)]
    pub space: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub path: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct RyeosBundleDto {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub path: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct RyeosServiceDto {
    #[serde(default)]
    pub endpoint: String,
    #[serde(default)]
    pub service_ref: String,
    #[serde(default)]
    pub availability: String,
    #[serde(default)]
    pub required_caps: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct RyeosCommandDto {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub target: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct RyeosProjectDto {
    #[serde(default)]
    pub path: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct RyeosProjectsDto {
    #[serde(default)]
    pub version: u32,
    #[serde(default)]
    pub projects: Vec<RyeosKnownProjectDto>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct RyeosKnownProjectDto {
    #[serde(default)]
    pub project_key: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub root: String,
    #[serde(default)]
    pub added_at: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub exists: bool,
    #[serde(default)]
    pub current: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct RyeosRemoteDto {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub principal_id: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct RyeosThreadSummaryDto {
    #[serde(default)]
    pub active_count: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct RyeosScheduleSummaryDto {
    pub identity_filtered: bool,
    pub owner_principal_id: String,
    pub coverage: String,
    #[serde(default)]
    pub total: usize,
    #[serde(default)]
    pub enabled: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct RyeosGcSummaryDto {
    #[serde(default)]
    pub activity: String,
    #[serde(default)]
    pub coverage: String,
    #[serde(default)]
    pub recent_events: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct RyeosInvalidRemoteDto {
    pub name: String,
    pub scope: String,
    pub error: String,
    pub repair_hint: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct RyeosThreadsDto {
    #[serde(default)]
    pub threads: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct RyeosFilesDto {
    #[serde(default)]
    pub root: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default)]
    pub entries: Vec<RyeosFileEntryDto>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct RyeosFileEntryDto {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub is_dir: bool,
    #[serde(default)]
    pub size: Option<u64>,
    #[serde(default)]
    pub modified: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct RyeosFileReadDto {
    #[serde(default)]
    pub root: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub size: usize,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default)]
    pub content: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct RyeosRawContentDto {
    #[serde(default)]
    pub content: String,
    #[serde(default)]
    pub bytes: usize,
    #[serde(default)]
    pub truncated: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thread_status_parses_serdes_and_folds_unknown() {
        // from_wire: exact substrate spellings, and a multi-word one.
        assert_eq!(ThreadStatus::from_wire("timed_out"), ThreadStatus::TimedOut);
        assert_eq!(ThreadStatus::from_wire("running"), ThreadStatus::Running);
        // Unrecognized folds to Unknown (both via from_wire and serde `other`).
        assert_eq!(ThreadStatus::from_wire("nonsense"), ThreadStatus::Unknown);
        assert_eq!(
            serde_json::from_value::<ThreadStatus>(serde_json::json!("nonsense")).unwrap(),
            ThreadStatus::Unknown
        );
        // snake_case round-trip on the wire spelling.
        assert_eq!(
            serde_json::to_value(ThreadStatus::TimedOut).unwrap(),
            serde_json::json!("timed_out")
        );
        assert_eq!(
            serde_json::from_value::<ThreadStatus>(serde_json::json!("timed_out")).unwrap(),
            ThreadStatus::TimedOut
        );
    }

    #[test]
    fn follow_fact_deserializes_daemon_suspended_parent_shape() {
        // The exact wire shape the daemon emits on a `continued` follow parent.
        let row = serde_json::json!({
            "role": "suspended_parent",
            "display_state": "suspended",
            "phase": "waiting",
            "follow_node": "n_follow",
            "child_thread_id": "T-child",
            "child_chain_root_id": "T-child",
            "child_terminal_status": null,
            "parent_successor_thread_id": "T-succ",
            "cohort": { "done": 1, "expected": 3 }
        });
        let f: FollowFact = serde_json::from_value(row).unwrap();
        assert!(f.is_suspended_parent());
        assert!(!f.is_resume_successor());
        assert_eq!(f.display_state, "suspended");
        assert_eq!(f.phase.as_deref(), Some("waiting"));
        assert_eq!(f.follow_node.as_deref(), Some("n_follow"));
        assert_eq!(f.child_chain_root_id.as_deref(), Some("T-child"));
        assert!(f.child_terminal_status.is_none());
        assert_eq!(f.parent_successor_thread_id.as_deref(), Some("T-succ"));
        assert_eq!(
            f.cohort,
            Some(FollowCohortProgress {
                done: 1,
                expected: 3
            })
        );
    }

    #[test]
    fn follow_fact_deserializes_minimal_resume_successor_shape() {
        // The waiter-cleared durable form: only role + successor identity.
        let row = serde_json::json!({
            "role": "resume_successor",
            "display_state": "resumed",
            "child_terminal_status": null,
            "parent_successor_thread_id": "T-succ"
        });
        let f: FollowFact = serde_json::from_value(row).unwrap();
        assert!(f.is_resume_successor());
        assert_eq!(f.display_state, "resumed");
        assert!(f.phase.is_none(), "resume_successor carries no phase");
        assert!(f.follow_node.is_none());
        assert!(f.child_thread_id.is_none());
        assert!(f.cohort.is_none(), "legacy/durable shape defaults cohort");
    }

    #[test]
    fn launch_outcome_reads_pending_on_submitted() {
        let resp = serde_json::json!({
            "thread_id": "T-1",
            "delivery": "submitted",
            "notice": "Input queued (2 staged).",
            "pending": 2,
            "execution": { "supports_continuation": true, "supports_operator_followup": true }
        });
        let out: LaunchOutcome = serde_json::from_value(resp).unwrap();
        assert_eq!(out.delivery, Some(ThreadDelivery::Submitted));
        assert_eq!(out.pending, Some(2));
        // A launch/refuse outcome without the field stays None.
        let bare: LaunchOutcome = serde_json::from_value(serde_json::json!({})).unwrap();
        assert_eq!(bare.pending, None);
    }
}
