//! Shared types for the scheduler module.

use serde::{Deserialize, Deserializer, Serialize, de::Error as _};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result};
use ryeos_engine::execution_contract::ProjectExecutionPolicy;
use ryeos_scheduler_contract::{
    ScheduleAutoPauseReason, ScheduleExecution, parse_misfire_policy, parse_overlap_policy,
    validate_expression, validate_schedule_execution, validate_schedule_id,
    validate_schedule_ref_bindings, validate_timezone,
};

pub const NODE_MAINTENANCE_POLICY_SOURCE: &str = "policies/maintenance.yaml";

/// The one current wire shape for signed schedule sources.
///
/// Every execution/projection consumer deserializes this type before using a
/// schedule. Policy-owned document regeneration authenticates ownership
/// separately; it never reuses the replaced execution payload.
/// Unknown fields and partial nested records are
/// rejected instead of being filtered into a different effective schedule.
#[derive(Debug, Clone, Serialize)]
pub struct ScheduleSourceRecord {
    pub spec_version: u32,
    pub schedule_id: String,
    pub item_ref: String,
    pub ref_bindings: BTreeMap<String, String>,
    pub schedule_type: String,
    pub expression: String,
    pub params: Value,
    pub timezone: String,
    pub misfire_policy: String,
    pub overlap_policy: String,
    pub lateness_grace_secs: i64,
    pub enabled: bool,
    pub project_root: Option<String>,
    pub registered_at: i64,
    pub execution: ScheduleExecution,
    pub managed_by: Option<ScheduleManagedBy>,
    /// Why the scheduler paused this schedule by itself. Present only on a
    /// disabled schedule the scheduler paused; an operator pause, a resume
    /// and every registration leave it absent, which omits the key.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub paused_reason: Option<ScheduleAutoPauseReason>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScheduleSourceWire {
    spec_version: u32,
    schedule_id: String,
    item_ref: String,
    ref_bindings: BTreeMap<String, String>,
    schedule_type: String,
    expression: String,
    params: Value,
    timezone: String,
    misfire_policy: String,
    overlap_policy: String,
    lateness_grace_secs: i64,
    enabled: bool,
    // Values, rather than Options, deliberately make omission a serde error.
    // Explicit null is decoded into None below.
    project_root: Value,
    registered_at: i64,
    execution: ScheduleExecution,
    managed_by: Value,
    // Added after the first signed specs; absence is the ordinary state.
    #[serde(default)]
    paused_reason: Option<ScheduleAutoPauseReason>,
}

impl<'de> Deserialize<'de> for ScheduleSourceRecord {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let wire = ScheduleSourceWire::deserialize(deserializer)?;
        let project_root = serde_json::from_value::<Option<String>>(wire.project_root)
            .map_err(D::Error::custom)?;
        let managed_by = serde_json::from_value::<Option<ScheduleManagedBy>>(wire.managed_by)
            .map_err(D::Error::custom)?;
        Ok(Self {
            spec_version: wire.spec_version,
            schedule_id: wire.schedule_id,
            item_ref: wire.item_ref,
            ref_bindings: wire.ref_bindings,
            schedule_type: wire.schedule_type,
            expression: wire.expression,
            params: wire.params,
            timezone: wire.timezone,
            misfire_policy: wire.misfire_policy,
            overlap_policy: wire.overlap_policy,
            lateness_grace_secs: wire.lateness_grace_secs,
            enabled: wire.enabled,
            project_root,
            registered_at: wire.registered_at,
            execution: wire.execution,
            managed_by,
            paused_reason: wire.paused_reason,
        })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum ScheduleManagedBy {
    #[serde(rename = "project_ai_sync")]
    ProjectAiSync {
        project_root: String,
        project_key: String,
        source_snapshot_hash: String,
        source_path: String,
        source_body_hash: String,
    },
    #[serde(rename = "node_maintenance_policy")]
    NodeMaintenancePolicy { source: String },
}

impl ScheduleSourceRecord {
    pub fn validate(&self, expected_id: Option<&str>) -> Result<()> {
        if self.spec_version != ryeos_scheduler_contract::SCHEDULE_SPEC_VERSION {
            anyhow::bail!(
                "schedule {} declares unsupported spec_version {}",
                self.schedule_id,
                self.spec_version
            );
        }
        validate_schedule_id(&self.schedule_id)?;
        if let Some(expected_id) = expected_id
            && self.schedule_id != expected_id
        {
            anyhow::bail!(
                "schedule record declares schedule_id '{}' but filename is '{}'",
                self.schedule_id,
                expected_id
            );
        }
        ryeos_engine::canonical_ref::CanonicalRef::parse(&self.item_ref)
            .with_context(|| format!("invalid scheduled item_ref: {}", self.item_ref))?;
        validate_schedule_ref_bindings(&self.ref_bindings)?;
        validate_expression(&self.schedule_type, &self.expression)?;
        validate_timezone(&self.timezone)?;
        parse_misfire_policy(&self.misfire_policy)?;
        parse_overlap_policy(&self.overlap_policy)?;
        if self.lateness_grace_secs <= 0 {
            anyhow::bail!(
                "lateness_grace_secs must be positive, got {}",
                self.lateness_grace_secs
            );
        }
        if !self.params.is_object() {
            anyhow::bail!("schedule params must be a mapping");
        }
        if self.registered_at < 0 {
            anyhow::bail!("schedule registered_at must not be negative");
        }
        require_non_empty(
            self.execution.authority.principal_id(),
            "execution.authority.principal_id",
        )?;
        if self.execution.capabilities.is_empty() {
            anyhow::bail!("schedule execution.capabilities must not be empty");
        }
        for capability in &self.execution.capabilities {
            require_non_empty(capability, "execution.capabilities entry")?;
        }
        validate_schedule_execution(&self.execution)?;
        if let Some(project_root) = &self.project_root {
            validate_canonical_absolute_path(project_root, "project_root")?;
        }
        match (&self.execution.policy.project, &self.project_root) {
            (ProjectExecutionPolicy::Projectless, None) => {}
            (ProjectExecutionPolicy::Projectless, Some(_)) => {
                anyhow::bail!("projectless scheduled execution must not declare project_root")
            }
            (_, Some(_)) => {}
            (_, None) => anyhow::bail!("project-backed scheduled execution requires project_root"),
        }
        if let Some(managed_by) = &self.managed_by {
            validate_managed_by(managed_by, self.project_root.as_deref())?;
        }
        if self.enabled && self.paused_reason.is_some() {
            anyhow::bail!("an enabled schedule must not carry a paused_reason");
        }
        Ok(())
    }

    pub fn to_spec_record(
        &self,
        signer_fingerprint: &str,
        spec_hash: &str,
    ) -> Result<ScheduleSpecRecord> {
        self.validate(None)?;
        if !is_canonical_hash(signer_fingerprint) {
            anyhow::bail!("schedule signer_fingerprint must be lowercase SHA-256 hex");
        }
        if !is_canonical_hash(spec_hash) {
            anyhow::bail!("schedule spec_hash must be lowercase SHA-256 hex");
        }
        let record = ScheduleSpecRecord {
            schedule_id: self.schedule_id.clone(),
            item_ref: self.item_ref.clone(),
            ref_bindings: self.ref_bindings.clone(),
            params: serde_json::to_string(&self.params)
                .context("encode authored schedule params")?,
            schedule_type: self.schedule_type.clone(),
            expression: self.expression.clone(),
            timezone: self.timezone.clone(),
            misfire_policy: self.misfire_policy.clone(),
            overlap_policy: self.overlap_policy.clone(),
            lateness_grace_secs: self.lateness_grace_secs,
            enabled: self.enabled,
            project_root: self.project_root.clone(),
            signer_fingerprint: signer_fingerprint.to_owned(),
            spec_hash: spec_hash.to_owned(),
            registered_at: self.registered_at,
            execution: self.execution.clone(),
        };
        validate_schedule_spec_record(&record)?;
        Ok(record)
    }
}

fn validate_managed_by(
    managed_by: &ScheduleManagedBy,
    schedule_project_root: Option<&str>,
) -> Result<()> {
    match managed_by {
        ScheduleManagedBy::ProjectAiSync {
            project_root,
            project_key,
            source_snapshot_hash,
            source_path,
            source_body_hash,
        } => {
            validate_canonical_absolute_path(project_root, "managed_by.project_root")?;
            if schedule_project_root != Some(project_root.as_str()) {
                anyhow::bail!(
                    "project-managed schedule project_root must exactly match managed_by.project_root"
                );
            }
            for (value, field) in [
                (project_key, "managed_by.project_key"),
                (source_snapshot_hash, "managed_by.source_snapshot_hash"),
                (source_body_hash, "managed_by.source_body_hash"),
            ] {
                if !is_canonical_hash(value) {
                    anyhow::bail!("schedule {field} must be lowercase SHA-256 hex");
                }
            }
            validate_canonical_source_path(source_path)?;
        }
        ScheduleManagedBy::NodeMaintenancePolicy { source } => {
            if source != NODE_MAINTENANCE_POLICY_SOURCE {
                anyhow::bail!(
                    "node-maintenance schedule source must be {}",
                    NODE_MAINTENANCE_POLICY_SOURCE
                );
            }
            if schedule_project_root.is_some() {
                anyhow::bail!("node-maintenance schedule must not declare project_root");
            }
        }
    }
    Ok(())
}

fn require_non_empty(value: &str, field: &str) -> Result<()> {
    if value.trim().is_empty() {
        anyhow::bail!("schedule {field} must be non-empty");
    }
    Ok(())
}

fn is_canonical_hash(value: &str) -> bool {
    lillux::cas::valid_hash(value) && value.bytes().all(|byte| !byte.is_ascii_uppercase())
}

fn validate_canonical_absolute_path(value: &str, field: &str) -> Result<()> {
    require_non_empty(value, field)?;
    let path = Path::new(value);
    if !path.is_absolute() {
        anyhow::bail!("schedule {field} must be an absolute path");
    }
    let mut rebuilt = PathBuf::new();
    for component in path.components() {
        match component {
            Component::RootDir | Component::Normal(_) => rebuilt.push(component.as_os_str()),
            _ => anyhow::bail!("schedule {field} must be lexically normalized"),
        }
    }
    if rebuilt.to_string_lossy() != value {
        anyhow::bail!("schedule {field} must be lexically normalized UTF-8");
    }
    Ok(())
}

fn validate_canonical_source_path(value: &str) -> Result<()> {
    require_non_empty(value, "managed_by.source_path")?;
    if value.contains('\\') {
        anyhow::bail!("schedule managed_by.source_path must use '/' separators");
    }
    let path = Path::new(value);
    if path.is_absolute()
        || path
            .components()
            .any(|component| !matches!(component, Component::Normal(_)))
        || !path.starts_with(".ryeos/config/schedules")
        || path.extension().and_then(|extension| extension.to_str()) != Some("yaml")
    {
        anyhow::bail!(
            "schedule managed_by.source_path must be a contained canonical .ryeos/config/schedules/*.yaml path"
        );
    }
    let rebuilt = path
        .components()
        .map(|component| component.as_os_str().to_string_lossy())
        .collect::<Vec<_>>()
        .join("/");
    if rebuilt != value {
        anyhow::bail!("schedule managed_by.source_path must be lexically normalized UTF-8");
    }
    Ok(())
}

/// Projection record for a schedule spec in `scheduler.sqlite3`.
#[derive(Debug, Clone, Serialize)]
pub struct ScheduleSpecRecord {
    pub schedule_id: String,
    pub item_ref: String,
    pub ref_bindings: BTreeMap<String, String>,
    pub params: String,
    pub schedule_type: String,
    pub expression: String,
    pub timezone: String,
    pub misfire_policy: String,
    pub overlap_policy: String,
    pub lateness_grace_secs: i64,
    pub enabled: bool,
    pub project_root: Option<String>,
    pub signer_fingerprint: String,
    pub spec_hash: String,
    /// Immutable scheduling anchor (millis since epoch).
    /// Set once at creation, preserved on updates. Used by timer for fire-time calculation.
    pub registered_at: i64,
    /// Complete admitted execution authority and ordinary execution policy.
    pub execution: ScheduleExecution,
}

/// Validate the complete, authored schedule contract before it enters the
/// projection. Policy fields are never inferred here: omission/invalid data is
/// a source-spec error and must be corrected in signed configuration.
pub fn validate_schedule_spec_record(record: &ScheduleSpecRecord) -> Result<()> {
    validate_schedule_id(&record.schedule_id)?;
    ryeos_engine::canonical_ref::CanonicalRef::parse(&record.item_ref)
        .with_context(|| format!("invalid scheduled item_ref: {}", record.item_ref))?;
    validate_schedule_ref_bindings(&record.ref_bindings)?;
    validate_expression(&record.schedule_type, &record.expression)?;
    validate_timezone(&record.timezone)?;
    parse_misfire_policy(&record.misfire_policy)?;
    parse_overlap_policy(&record.overlap_policy)?;
    if record.lateness_grace_secs <= 0 {
        anyhow::bail!(
            "lateness_grace_secs must be positive, got {}",
            record.lateness_grace_secs
        );
    }
    let params: serde_json::Value =
        serde_json::from_str(&record.params).context("schedule params must be valid JSON")?;
    if !params.is_object() {
        anyhow::bail!("schedule params must be a JSON object");
    }
    if record.registered_at < 0 {
        anyhow::bail!("schedule registered_at must not be negative");
    }
    if !is_canonical_hash(&record.signer_fingerprint) {
        anyhow::bail!("schedule signer_fingerprint must be lowercase SHA-256 hex");
    }
    if !is_canonical_hash(&record.spec_hash) {
        anyhow::bail!("schedule spec_hash must be lowercase SHA-256 hex");
    }
    if record.execution.capabilities.is_empty()
        || record
            .execution
            .capabilities
            .iter()
            .any(|capability| capability.trim().is_empty())
    {
        anyhow::bail!("schedule capabilities must contain only non-empty strings");
    }
    if let Some(project_root) = &record.project_root {
        validate_canonical_absolute_path(project_root, "project_root")?;
    }
    match (&record.execution.policy.project, &record.project_root) {
        (ProjectExecutionPolicy::Projectless, None) => {}
        (ProjectExecutionPolicy::Projectless, Some(_)) => {
            anyhow::bail!("projectless scheduled execution must not declare project_root")
        }
        (_, Some(_)) => {}
        (_, None) => anyhow::bail!("project-backed scheduled execution requires project_root"),
    }
    validate_schedule_execution(&record.execution)?;
    Ok(())
}

/// Rebuildable planning cursor for a schedule.
///
/// The fire-id rows remain the source of idempotency. Startup validates this
/// cursor against the indexed latest fire before using it as the bounded
/// misfire anchor, and repairs any mismatch without replaying JSONL history.
#[derive(Debug, Clone, Serialize)]
pub struct ScheduleCursorRecord {
    pub schedule_id: String,
    pub spec_hash: String,
    pub last_scheduled_at: Option<i64>,
    pub next_fire_at: Option<i64>,
    pub last_evaluated_at: Option<i64>,
    pub updated_at: i64,
}

pub use ryeos_state::gc::retention::FireRecord;

/// Signal sent via mpsc to reload the timer loop, or, with `run_now`, to ask
/// it to fire one schedule by hand and answer on the request's own channel.
#[derive(Debug, Clone)]
pub struct ReloadSignal {
    pub schedule_id: Option<String>,
    pub run_now: Option<RunNowRequest>,
}

impl ReloadSignal {
    /// A plain reload of one schedule, or of all of them.
    pub fn reload(schedule_id: Option<String>) -> Self {
        Self {
            schedule_id,
            run_now: None,
        }
    }

    /// A request to fire `schedule_id` now, and the receiver its answer comes on.
    pub fn run_now(
        schedule_id: String,
    ) -> (
        Self,
        tokio::sync::oneshot::Receiver<Result<RunNowOutcome, String>>,
    ) {
        let (reply, receiver) = tokio::sync::oneshot::channel();
        let request = RunNowRequest {
            reply: std::sync::Arc::new(std::sync::Mutex::new(Some(reply))),
        };
        (
            Self {
                schedule_id: Some(schedule_id),
                run_now: Some(request),
            },
            receiver,
        )
    }
}

/// The answer channel of one run-now request. Cloneable only because the
/// signal it rides on is; it answers once.
#[derive(Clone)]
pub struct RunNowRequest {
    reply: std::sync::Arc<
        std::sync::Mutex<Option<tokio::sync::oneshot::Sender<Result<RunNowOutcome, String>>>>,
    >,
}

impl std::fmt::Debug for RunNowRequest {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("RunNowRequest")
    }
}

impl RunNowRequest {
    pub fn answer(&self, outcome: Result<RunNowOutcome, String>) {
        if let Some(reply) = self.reply.lock().ok().and_then(|mut slot| slot.take()) {
            let _ = reply.send(outcome);
        }
    }
}

/// What a manual fire came to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunNowOutcome {
    /// The fire was claimed and its item enqueued.
    Dispatched { fire_id: String, thread_id: String },
    /// The schedule is paused or disabled; nothing was claimed.
    Paused,
    /// The schedule's overlap policy is `skip` and a fire is still running.
    OverlapSkip,
    /// Another fire already holds this millisecond's id; press again.
    Collision,
    /// A runtime mutation holds the scheduler; nothing was claimed. Retry.
    RuntimeBusy,
    /// The daemon is shutting down; nothing was written or started.
    ShuttingDown,
    /// The fire was claimed and then refused (authority or launch); the
    /// recorded outcome says why.
    Refused { fire_id: String, outcome: String },
    /// The schedule's authority no longer holds. Nothing was claimed and the
    /// schedule was not paused; `outcome` is the typed code a timed fire's
    /// refusal would record (`authority_revoked`, `authority_expired`, ...).
    AuthorityRefused { outcome: String },
}

/// A pending fire to dispatch (from misfire catch-up or recovery).
#[derive(Debug, Clone)]
pub struct PendingFire {
    pub fire_id: String,
    pub scheduled_at: i64,
    pub reason: &'static str,
}

/// Compute the deterministic fire_id for a schedule at a given time.
pub fn fire_id(schedule_id: &str, scheduled_at_ms: i64) -> String {
    format!("{}@{}", schedule_id, scheduled_at_ms)
}

/// The id of a fire an owner started by hand at `ms`. It carries a `manual-`
/// marker after the `@`, so it can never equal a timed boundary's
/// [`fire_id`] (`{schedule_id}@{ms}`, digits only): a press at the instant a
/// boundary falls due claims nothing the boundary needs.
pub fn manual_fire_id(schedule_id: &str, ms: i64) -> String {
    ryeos_state::gc::retention::canonical_fire_id(
        schedule_id,
        ms,
        ryeos_state::gc::retention::MANUAL_TRIGGER_REASON,
    )
}

/// Compute the deterministic thread_id from a fire_id.
/// Uses `lillux::cas::sha256_hex` (same hash used throughout ryeosd).
/// Takes the first 32 hex chars (128 bits) and formats them as a
/// canonical ryeos execution thread id (`T-{uuid}`). Scheduler-specific
/// identity remains in `fire_id`; execution threads must stay in the
/// global `T-*` namespace enforced by thread lifecycle.
pub fn thread_id_from_fire(fire_id: &str) -> String {
    let hash = lillux::cas::sha256_hex(fire_id.as_bytes());
    format!(
        "T-{}-{}-{}-{}-{}",
        &hash[0..8],
        &hash[8..12],
        &hash[12..16],
        &hash[16..20],
        &hash[20..32],
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use ryeos_scheduler_contract::ScheduleExecutionAuthority;

    fn source_with_policy(
        policy: ryeos_engine::execution_contract::ExecutionPolicy,
        project_root: Option<&str>,
    ) -> ScheduleSourceRecord {
        ScheduleSourceRecord {
            spec_version: ryeos_scheduler_contract::SCHEDULE_SPEC_VERSION,
            schedule_id: "policy-lane".to_string(),
            item_ref: "directive:test/job".to_string(),
            ref_bindings: BTreeMap::new(),
            schedule_type: "interval".to_string(),
            expression: "60".to_string(),
            params: serde_json::json!({}),
            timezone: "UTC".to_string(),
            misfire_policy: "skip".to_string(),
            overlap_policy: "skip".to_string(),
            lateness_grace_secs: 60,
            enabled: true,
            project_root: project_root.map(str::to_string),
            registered_at: 1_000,
            execution: ScheduleExecution {
                owner: "pid:v1:0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e0a7e"
                    .parse()
                    .unwrap(),
                authority: ScheduleExecutionAuthority::Node {
                    principal_id: format!("fp:{}", "33".repeat(32)),
                    effective_origin_site_id: "site:test".to_string(),
                },
                capabilities: vec!["ryeos.execute.directive.test/job".to_string()],
                policy,
                limits: None,
                max_fires: None,
                expires_at: None,
                sealed_project: None,
            },
            managed_by: None,
            paused_reason: None,
        }
    }

    #[test]
    fn paused_reason_is_only_valid_on_a_disabled_schedule() {
        let mut source = source_with_policy(
            ryeos_engine::execution_contract::ExecutionPolicy::projectless(
                ryeos_engine::execution_contract::ExecutionResponse::Accepted,
            ),
            None,
        );
        source.validate(None).unwrap();
        assert!(
            serde_json::to_value(&source)
                .unwrap()
                .get("paused_reason")
                .is_none()
        );

        source.paused_reason = Some(ScheduleAutoPauseReason::MaxFiresReached);
        assert!(source.validate(None).is_err());

        source.enabled = false;
        source.validate(None).unwrap();
        let wire = serde_json::to_value(&source).unwrap();
        assert_eq!(wire["paused_reason"], "max_fires_reached");
        let decoded: ScheduleSourceRecord = serde_json::from_value(wire).unwrap();
        assert_eq!(
            decoded.paused_reason,
            Some(ScheduleAutoPauseReason::MaxFiresReached)
        );
    }

    #[test]
    fn a_source_from_before_the_owner_identity_is_refused() {
        let source = source_with_policy(
            ryeos_engine::execution_contract::ExecutionPolicy::projectless(
                ryeos_engine::execution_contract::ExecutionResponse::Accepted,
            ),
            None,
        );
        source.validate(None).unwrap();

        let mut older = source.clone();
        older.spec_version = 2;
        assert!(older.validate(None).is_err());

        let mut wire = serde_json::to_value(&source).unwrap();
        wire["spec_version"] = serde_json::json!(2);
        wire["execution"].as_object_mut().unwrap().remove("owner");
        assert!(serde_json::from_value::<ScheduleSourceRecord>(wire).is_err());
    }

    #[test]
    fn fire_id_format() {
        let fid = fire_id("test-sched", 1700000000000);
        assert_eq!(fid, "test-sched@1700000000000");
    }

    #[test]
    fn a_manual_fire_id_never_equals_a_timed_boundary_id() {
        for ms in [0, 1000, 1700000000000] {
            assert_ne!(manual_fire_id("s", ms), fire_id("s", ms));
            assert!(manual_fire_id("s", ms).starts_with(&format!("s@manual-{ms}")));
        }
        assert_ne!(
            thread_id_from_fire(&manual_fire_id("s", 1000)),
            thread_id_from_fire(&fire_id("s", 1000))
        );
    }

    #[test]
    fn fire_id_deterministic() {
        let a = fire_id("my-schedule", 1000);
        let b = fire_id("my-schedule", 1000);
        assert_eq!(a, b);
    }

    #[test]
    fn fire_id_different_times() {
        let a = fire_id("my-schedule", 1000);
        let b = fire_id("my-schedule", 2000);
        assert_ne!(a, b);
    }

    #[test]
    fn fire_id_different_schedules() {
        let a = fire_id("schedule-a", 1000);
        let b = fire_id("schedule-b", 1000);
        assert_ne!(a, b);
    }

    #[test]
    fn thread_id_has_canonical_thread_prefix() {
        let tid = thread_id_from_fire("test@1000");
        assert!(tid.starts_with("T-"));
    }

    #[test]
    fn thread_id_is_uuid_shaped() {
        let tid = thread_id_from_fire("test@1000");
        let uuid_part = tid.strip_prefix("T-").expect("T- prefix");
        let groups: Vec<&str> = uuid_part.split('-').collect();
        assert_eq!(groups.len(), 5);
        assert_eq!(
            groups.iter().map(|g| g.len()).collect::<Vec<_>>(),
            vec![8, 4, 4, 4, 12]
        );
        assert!(
            groups
                .iter()
                .flat_map(|group| group.chars())
                .all(|c| c.is_ascii_hexdigit())
        );
    }

    #[test]
    fn thread_id_deterministic() {
        let a = thread_id_from_fire("test@1000");
        let b = thread_id_from_fire("test@1000");
        assert_eq!(a, b);
    }

    #[test]
    fn thread_id_different_fires() {
        let a = thread_id_from_fire("sched@1000");
        let b = thread_id_from_fire("sched@2000");
        assert_ne!(a, b);
    }

    #[test]
    fn scheduled_execution_preserves_explicit_live_direct_lane() {
        let source = source_with_policy(
            ryeos_engine::execution_contract::ExecutionPolicy::local_live(
                ryeos_engine::execution_contract::ExecutionResponse::Accepted,
            ),
            Some("/project"),
        );

        source.validate(None).unwrap();
        assert!(matches!(
            source.execution.policy.project,
            ProjectExecutionPolicy::LiveDirect { .. }
        ));
    }

    #[test]
    fn scheduled_execution_preserves_explicit_pinned_lane() {
        let source = source_with_policy(
            ryeos_engine::execution_contract::ExecutionPolicy::local_pinned_current_head(
                ryeos_engine::execution_contract::ExecutionResponse::Accepted,
                ryeos_state::project_identity::PushedProject::test_named("demo"),
            ),
            Some("/project"),
        );

        source.validate(None).unwrap();
        assert!(matches!(
            source.execution.policy.project,
            ProjectExecutionPolicy::Pinned {
                source: ryeos_engine::execution_contract::PinnedSource::CurrentHead { .. },
                ..
            }
        ));
    }

    #[test]
    fn scheduled_execution_rejects_interactive_capture_live_lane() {
        let source = source_with_policy(
            ryeos_engine::execution_contract::ExecutionPolicy::local_pinned_capture(
                ryeos_engine::execution_contract::ExecutionResponse::Accepted,
            ),
            Some("/project"),
        );

        let error = source.validate(None).unwrap_err();
        assert!(format!("{error:#}").contains("cannot use capture_live"));
    }
}
