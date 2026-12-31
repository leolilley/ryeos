//! ThreadSnapshot — current durable state of one thread.
//!
//! A new snapshot is created on every state transition. Previous snapshots
//! remain in CAS (immutable). The chain_state points to the latest.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::Context as _;
use serde::{Deserialize, Serialize};

use super::validate_object_kind;

/// Clean-cut current thread-snapshot format. Schema identifiers are immutable
/// CAS wire identities; older shapes are not accepted through a compatibility
/// reader.
/// v6: exact project authority contract and admitted launch capsule root.
/// v7: embedded `ThreadUsage.spend_usd` is exact fixed-point money as a
/// canonical decimal string; JSON-number money does not decode.
/// v8: pinned COW authority persists both its immutable base snapshot and its
/// current operational generation.
/// v9: terminal result/error content has a dedicated bounded contract, and
/// managed runtime terminal state stores only its non-derivable supplement.
/// v10: retained-current-HEAD authority embeds the exact principal/project
/// destination and admitted compare-and-swap base.
/// v11: captured node-history policy provenance uses the flat exact signed
/// item identity rather than the predecessor tagged config wrapper.
/// v12: live project authority records fixed-parent confinement and the
/// admitted execution namespace as the symlink boundary.
/// v15: a terminal snapshot records the run's `recording_depth`: the depth its
/// admitted protocol declared against what the daemon observed at settle.
/// v16: a terminal snapshot records the run's `turn_metrics`: the daemon's
/// own elapsed time, paused time, step count and compaction count.
pub const THREAD_SNAPSHOT_SCHEMA_VERSION: u32 = 16;

/// Maximum compact-JSON bytes retained across a terminal snapshot's result and
/// error values. Terminal content has its own bounded contract: it is not an
/// event payload, and lifecycle events must not duplicate it merely to make the
/// result durable.
pub const MAX_THREAD_RESULT_CONTENT_BYTES: usize = 4 * 1024 * 1024;

struct BoundedJsonSize {
    bytes: usize,
    maximum: usize,
    exceeded: bool,
}

impl std::io::Write for BoundedJsonSize {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        let next = self
            .bytes
            .checked_add(buffer.len())
            .ok_or_else(|| std::io::Error::other("serialized JSON size overflow"))?;
        if next > self.maximum {
            self.exceeded = true;
            return Err(std::io::Error::other(
                "serialized JSON exceeds the thread result content limit",
            ));
        }
        self.bytes = next;
        Ok(buffer.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn serialized_json_size_bounded<T: Serialize + ?Sized>(
    value: &T,
    maximum: usize,
    label: &str,
) -> anyhow::Result<usize> {
    let mut counter = BoundedJsonSize {
        bytes: 0,
        maximum,
        exceeded: false,
    };
    if let Err(error) = serde_json::to_writer(&mut counter, value) {
        if counter.exceeded {
            anyhow::bail!("{label} exceeds the {maximum}-byte serialized maximum");
        }
        return Err(error).with_context(|| format!("serialize {label} for bounded validation"));
    }
    counter
        .flush()
        .context("finish bounded thread result content measurement")?;
    Ok(counter.bytes)
}

/// Validate the exact terminal result/error content retained by a thread
/// snapshot and return each compact serialized size. Keeping this in the state
/// layer makes authoritative loads, projection rebuilds, and daemon writers
/// share one ceiling.
pub fn validate_thread_result_content(
    result: Option<&serde_json::Value>,
    error: Option<&serde_json::Value>,
) -> anyhow::Result<(usize, usize)> {
    let result_bytes = result
        .map(|value| {
            serialized_json_size_bounded(value, MAX_THREAD_RESULT_CONTENT_BYTES, "thread result")
        })
        .transpose()
        .context("measure thread result")?
        .unwrap_or(0);
    let remaining = MAX_THREAD_RESULT_CONTENT_BYTES
        .checked_sub(result_bytes)
        .context("thread result content byte count overflow")?;
    let error_bytes = error
        .map(|value| serialized_json_size_bounded(value, remaining, "thread result and error"))
        .transpose()
        .context("measure thread error")?
        .unwrap_or(0);
    let total_bytes = result_bytes
        .checked_add(error_bytes)
        .context("thread result content byte count overflow")?;
    if total_bytes > MAX_THREAD_RESULT_CONTENT_BYTES {
        anyhow::bail!(
            "thread result and error total {total_bytes} serialized bytes (max {MAX_THREAD_RESULT_CONTENT_BYTES})"
        );
    }
    Ok((result_bytes, error_bytes))
}

/// Non-derivable fields from a managed runtime's terminal envelope. The
/// terminal result/error and cost remain in their existing typed snapshot
/// fields; storing only this supplement avoids a second copy of the result.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedRuntimeTerminalSupplement {
    pub outputs: serde_json::Value,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UsageSubject {
    pub namespace: String,
    pub subject: String,
}

impl UsageSubject {
    pub fn validate(&self) -> anyhow::Result<()> {
        validate_usage_namespace(&self.namespace)?;
        validate_usage_subject(&self.subject)?;
        Ok(())
    }
}

fn validate_usage_namespace(value: &str) -> anyhow::Result<()> {
    if value.is_empty() || value.len() > 64 {
        anyhow::bail!("usage_subject.namespace must be 1..=64 characters");
    }
    let mut chars = value.chars();
    let first = chars.next().unwrap();
    if !first.is_ascii_lowercase() && !first.is_ascii_digit() {
        anyhow::bail!("usage_subject.namespace must start with lowercase ASCII or digit");
    }
    if !value
        .chars()
        .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '_' || ch == '-')
    {
        anyhow::bail!(
            "usage_subject.namespace may contain only lowercase ASCII, digits, '_' and '-'"
        );
    }
    Ok(())
}

fn validate_usage_subject(value: &str) -> anyhow::Result<()> {
    if value.is_empty() || value.len() > 256 {
        anyhow::bail!("usage_subject.subject must be 1..=256 characters");
    }
    if value.chars().any(char::is_control) {
        anyhow::bail!("usage_subject.subject must not contain control characters");
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreadUsage {
    pub completed_turns: u32,
    pub input_tokens: u64,
    pub output_tokens: u64,
    /// Exact fixed-point USD, serialized as a canonical decimal string. A
    /// JSON number is rejected at decode — same contract as every other money
    /// wire field.
    pub spend_usd: ryeos_accounting::UsdNanos,
    pub spawns_used: u32,
    pub started_at: String,
    pub settled_at: String,
    pub last_settled_turn_seq: u64,
    pub elapsed_ms: u64,
    /// How much of the real usage the cumulative figures above account for.
    /// A run that had a turn it could not fully measure carries `Partial` or
    /// `Unavailable` here at every later settlement, so a resumed run seeds
    /// its cost with the status the earlier turns earned instead of
    /// presenting the carried-over figure as complete. Absent means complete.
    #[serde(
        default,
        skip_serializing_if = "ryeos_accounting::UsageStatus::is_complete"
    )]
    pub usage_status: ryeos_accounting::UsageStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
}

impl ThreadUsage {
    pub fn validate(&self) -> anyhow::Result<()> {
        let started_at = parse_canonical_timestamp(&self.started_at)
            .map_err(|error| anyhow::anyhow!("invalid thread usage started_at: {error:#}"))?;
        let settled_at = parse_canonical_timestamp(&self.settled_at)
            .map_err(|error| anyhow::anyhow!("invalid thread usage settled_at: {error:#}"))?;
        if settled_at < started_at {
            anyhow::bail!("thread usage settled_at must not precede started_at");
        }
        // `spend_usd` is `UsdNanos`: finite and non-negative by construction.
        Ok(())
    }

    /// Name the first cumulative figure that is lower than in `previous`, or
    /// `None` when this settlement carries every figure forward or higher.
    /// A thread's settlements are cumulative, so a lower figure is a
    /// regression and not a later reading.
    pub fn cumulative_regression_from(&self, previous: &ThreadUsage) -> Option<&'static str> {
        if self.completed_turns < previous.completed_turns {
            Some("completed_turns")
        } else if self.input_tokens < previous.input_tokens {
            Some("input_tokens")
        } else if self.output_tokens < previous.output_tokens {
            Some("output_tokens")
        } else if self.spend_usd < previous.spend_usd {
            Some("spend_usd")
        } else if self.spawns_used < previous.spawns_used {
            Some("spawns_used")
        } else if self.last_settled_turn_seq < previous.last_settled_turn_seq {
            Some("last_settled_turn_seq")
        } else {
            None
        }
    }
}

/// Parse the one canonical timestamp spelling accepted by authoritative state:
/// whole-second UTC `YYYY-MM-DDTHH:MM:SSZ`, from the Unix epoch through year
/// 9999 inclusive. Callers compare the returned values for chronology rather
/// than reparsing timestamps with a broader RFC 3339 grammar. The result is
/// the instant as Unix seconds.
pub fn parse_canonical_timestamp(value: &str) -> anyhow::Result<i64> {
    let bytes = value.as_bytes();
    let separators_are_canonical = bytes.len() == 20
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes[10] == b'T'
        && bytes[13] == b':'
        && bytes[16] == b':'
        && bytes[19] == b'Z';
    let digits_are_ascii = separators_are_canonical
        && [0..4, 5..7, 8..10, 11..13, 14..16, 17..19]
            .into_iter()
            .flatten()
            .all(|index| bytes[index].is_ascii_digit());
    if !digits_are_ascii {
        anyhow::bail!("timestamp must use canonical whole-second UTC YYYY-MM-DDTHH:MM:SSZ form");
    }
    if value[17..19].parse::<u8>().is_ok_and(|second| second > 59) {
        anyhow::bail!("timestamp seconds must be within 00..=59");
    }

    let timestamp = ryeos_effect_contract::rfc3339::parse_unix_seconds(value).map_err(|error| {
        anyhow::anyhow!("timestamp is not a valid UTC calendar instant: {error}")
    })?;
    let year: u16 = value[..4]
        .parse()
        .map_err(|_| anyhow::anyhow!("timestamp year is invalid"))?;
    if !(1970..=9999).contains(&year) {
        anyhow::bail!("timestamp must be within 1970-01-01T00:00:00Z..=9999-12-31T23:59:59Z");
    }
    Ok(timestamp)
}

pub fn validate_canonical_hash(label: &str, value: &str) -> anyhow::Result<()> {
    if !lillux::valid_hash(value) || value.bytes().any(|byte| byte.is_ascii_uppercase()) {
        anyhow::bail!("{label} is not a canonical lowercase hash: {value}");
    }
    Ok(())
}

/// Deserialize a nullable field while still requiring its key to be present.
/// Serde otherwise treats a missing `Option<T>` as `None`, which would make
/// schema-2 objects silently accept incomplete older wire shapes.
fn deserialize_required_option<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

/// Validate the engine's kind-agnostic canonical-ref grammar without
/// resolving the kind against any registry. Authoritative state must reject a
/// malformed captured subject during every typed load/rebuild.
pub(crate) fn validate_canonical_item_ref(value: &str) -> anyhow::Result<()> {
    let (kind, remainder) = value
        .split_once(':')
        .ok_or_else(|| anyhow::anyhow!("bare refs are not canonical"))?;
    if kind.is_empty()
        || !kind.chars().all(|character| {
            character.is_ascii_lowercase()
                || character.is_ascii_digit()
                || matches!(character, '_' | '-')
        })
    {
        anyhow::bail!("kind prefix is empty or contains invalid characters");
    }
    if remainder.is_empty() {
        anyhow::bail!("bare item ID is empty");
    }
    let (bare_id, suffix) = remainder
        .split_once('@')
        .map_or((remainder, None), |(bare_id, suffix)| {
            (bare_id, Some(suffix))
        });
    if bare_id.is_empty()
        || !bare_id.chars().all(|character| {
            character.is_alphanumeric() || matches!(character, '/' | '-' | '_' | '.')
        })
        || bare_id.starts_with('/')
        || bare_id.ends_with('/')
        || bare_id
            .split('/')
            .any(|segment| segment.is_empty() || matches!(segment, "." | ".."))
    {
        anyhow::bail!("bare item ID is not canonical");
    }
    let Some(suffix) = suffix else {
        return Ok(());
    };
    if let Some(rest) = suffix.strip_prefix("cap:") {
        let parts = rest.splitn(3, ':').collect::<Vec<_>>();
        if parts.len() == 3 && parts.iter().all(|part| !part.is_empty()) {
            return Ok(());
        }
        anyhow::bail!("cap suffix requires three non-empty fields");
    }
    if let Some(rest) = suffix.strip_prefix("sig:") {
        let parts = rest.splitn(2, ':').collect::<Vec<_>>();
        if parts.len() == 2 && parts.iter().all(|part| !part.is_empty()) {
            return Ok(());
        }
        anyhow::bail!("sig suffix requires two non-empty fields");
    }
    if suffix
        .strip_prefix("t:")
        .is_some_and(|timestamp| !timestamp.is_empty())
    {
        return Ok(());
    }
    anyhow::bail!("canonical ref suffix is unknown or incomplete")
}

/// Generic, kind-agnostic retention carried by authoritative root history.
/// Every current-format root must carry an explicit captured policy; Durable
/// is represented by the enum value, never inferred from a missing field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case", deny_unknown_fields)]
pub enum ThreadHistoryRetention {
    Durable,
    TerminalFor { seconds: u64 },
}

/// Largest whole-second terminal retention accepted by the authoritative
/// state wire contract. The canonical timestamp domain ends at Unix second
/// 253,402,300,799 (`9999-12-31T23:59:59Z`), so this is the exact largest
/// duration whose deadline remains representable by signed whole-second
/// projection arithmetic for every accepted terminal instant.
pub const MAX_TERMINAL_DURATION_SECONDS: u64 = (i64::MAX as u64) - 253_402_300_799;

impl ThreadHistoryRetention {
    fn validate(&self) -> anyhow::Result<()> {
        if let Self::TerminalFor { seconds } = self {
            if *seconds == 0 {
                anyhow::bail!("captured history terminal retention must be positive");
            }
            if *seconds > MAX_TERMINAL_DURATION_SECONDS {
                anyhow::bail!(
                    "captured history terminal retention exceeds the maximum of \
                     {MAX_TERMINAL_DURATION_SECONDS} seconds"
                );
            }
        }
        Ok(())
    }
}

/// Signature verification result for the exact item bytes whose history
/// policy was captured.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum CapturedItemTrustClass {
    Trusted,
    Untrusted,
    Unsigned,
}

/// Effective trust of the final composed value that supplied an authored
/// history override.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum CapturedEffectiveTrustClass {
    TrustedBundle,
    TrustedProject,
    UntrustedProject,
    Unsigned,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum CapturedItemSpace {
    Project,
    Bundle,
    Node,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapturedNodeHistoryPolicyProvenance {
    pub path: PathBuf,
    pub space: CapturedItemSpace,
    pub content_hash: String,
    pub signer_fingerprint: String,
}

impl CapturedNodeHistoryPolicyProvenance {
    fn validate(&self) -> anyhow::Result<()> {
        if self.path != Path::new(".ryeos/node/policies/thread_history.yaml") {
            anyhow::bail!(
                "captured node history policy path must be exactly .ryeos/node/policies/thread_history.yaml"
            );
        }
        validate_canonical_hash(
            "captured node history policy content_hash",
            &self.content_hash,
        )?;
        validate_canonical_hash(
            "captured node history policy signer_fingerprint",
            &self.signer_fingerprint,
        )?;
        Ok(())
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn test_policy() -> Self {
        Self {
            path: PathBuf::from(".ryeos/node/policies/thread_history.yaml"),
            space: CapturedItemSpace::Node,
            content_hash: "44".repeat(32),
            signer_fingerprint: "55".repeat(32),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapturedThreadHistoryMinimumClamp {
    pub requested_seconds: u64,
    pub minimum_seconds: u64,
}

/// Auditable reason why the captured concrete retention was selected.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum CapturedPolicyProvenance {
    NodeDefault {
        node_policy: CapturedNodeHistoryPolicyProvenance,
    },
    ItemAuthored {
        composed_path: String,
        requested_seconds: u64,
        effective_trust_class: CapturedEffectiveTrustClass,
        #[serde(deserialize_with = "deserialize_required_option")]
        minimum_clamp: Option<CapturedThreadHistoryMinimumClamp>,
        node_policy: CapturedNodeHistoryPolicyProvenance,
    },
}

impl CapturedPolicyProvenance {
    fn validate(
        &self,
        retention: &ThreadHistoryRetention,
        item_trust_class: CapturedItemTrustClass,
    ) -> anyhow::Result<()> {
        match self {
            Self::NodeDefault { node_policy } => {
                node_policy.validate()?;
                Ok(())
            }
            Self::ItemAuthored {
                composed_path,
                requested_seconds,
                effective_trust_class,
                minimum_clamp,
                node_policy,
            } => {
                node_policy.validate()?;
                if composed_path.is_empty()
                    || composed_path.trim() != composed_path
                    || composed_path.chars().any(char::is_control)
                {
                    anyhow::bail!(
                        "captured item-authored history composed_path must be non-empty, trimmed, and free of control characters"
                    );
                }
                if item_trust_class != CapturedItemTrustClass::Trusted {
                    anyhow::bail!("item-authored history requires a trusted item signature");
                }
                if !matches!(
                    effective_trust_class,
                    CapturedEffectiveTrustClass::TrustedBundle
                        | CapturedEffectiveTrustClass::TrustedProject
                ) {
                    anyhow::bail!("item-authored history requires trusted effective composition");
                }
                if *requested_seconds == 0 || *requested_seconds > MAX_TERMINAL_DURATION_SECONDS {
                    anyhow::bail!(
                        "captured item-authored requested_seconds must be within the supported positive duration range"
                    );
                }
                let ThreadHistoryRetention::TerminalFor { seconds } = retention else {
                    anyhow::bail!("item-authored history must resolve to terminal retention");
                };
                match minimum_clamp {
                    None if seconds != requested_seconds => anyhow::bail!(
                        "unclamped item-authored retention must equal requested_seconds"
                    ),
                    Some(clamp) => {
                        if clamp.requested_seconds != *requested_seconds {
                            anyhow::bail!(
                                "captured history clamp requested_seconds does not match provenance"
                            );
                        }
                        if clamp.minimum_seconds <= clamp.requested_seconds
                            || clamp.minimum_seconds > MAX_TERMINAL_DURATION_SECONDS
                        {
                            anyhow::bail!(
                                "captured history clamp must raise the request to a supported larger minimum"
                            );
                        }
                        if *seconds != clamp.minimum_seconds {
                            anyhow::bail!(
                                "captured terminal retention does not equal the recorded clamp minimum"
                            );
                        }
                    }
                    None => {}
                }
                Ok(())
            }
        }
    }
}

/// Verified execution policy captured once when a chain root is created.
/// Continuation members omit this field and inherit the root's policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapturedThreadHistoryPolicy {
    pub retention: ThreadHistoryRetention,
    pub canonical_item_ref: String,
    pub item_content_hash: String,
    #[serde(deserialize_with = "deserialize_required_option")]
    pub item_signer_fingerprint: Option<String>,
    pub item_trust_class: CapturedItemTrustClass,
    pub kind_schema_content_hash: String,
    pub resolved_from: CapturedPolicyProvenance,
}

impl CapturedThreadHistoryPolicy {
    pub fn validate(&self) -> anyhow::Result<()> {
        self.retention.validate()?;
        validate_canonical_item_ref(&self.canonical_item_ref).map_err(|error| {
            anyhow::anyhow!("invalid captured history canonical_item_ref: {error:#}")
        })?;
        for (label, value) in [
            ("item_content_hash", self.item_content_hash.as_str()),
            (
                "kind_schema_content_hash",
                self.kind_schema_content_hash.as_str(),
            ),
        ] {
            validate_canonical_hash(&format!("captured history {label}"), value)?;
        }
        match (self.item_trust_class, &self.item_signer_fingerprint) {
            (CapturedItemTrustClass::Unsigned, None) => {}
            (CapturedItemTrustClass::Unsigned, Some(_)) => {
                anyhow::bail!("unsigned captured history policy cannot name an item signer")
            }
            (
                CapturedItemTrustClass::Trusted | CapturedItemTrustClass::Untrusted,
                Some(signer_fingerprint),
            ) => {
                validate_canonical_hash(
                    "captured history item_signer_fingerprint",
                    signer_fingerprint,
                )?;
            }
            (CapturedItemTrustClass::Trusted | CapturedItemTrustClass::Untrusted, None) => {
                anyhow::bail!("signed captured history policy must name an item signer")
            }
        }
        self.resolved_from
            .validate(&self.retention, self.item_trust_class)?;
        Ok(())
    }
}

/// Thread status enum — must match the CHECK constraint in db.rs exactly:
/// created, running, completed, failed, cancelled, killed, timed_out, continued
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ThreadStatus {
    Created,
    Running,
    Completed,
    Failed,
    Cancelled,
    Killed,
    TimedOut,
    Continued,
}

impl ThreadStatus {
    /// Convert to the string representation used in the database CHECK constraint.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Running => "running",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
            Self::Killed => "killed",
            Self::TimedOut => "timed_out",
            Self::Continued => "continued",
        }
    }

    /// Parse from the database string representation.
    pub fn from_str_lossy(s: &str) -> Option<Self> {
        match s {
            "created" => Some(Self::Created),
            "running" => Some(Self::Running),
            "completed" => Some(Self::Completed),
            "failed" => Some(Self::Failed),
            "cancelled" => Some(Self::Cancelled),
            "killed" => Some(Self::Killed),
            "timed_out" => Some(Self::TimedOut),
            "continued" => Some(Self::Continued),
            _ => None,
        }
    }

    /// Whether this is a terminal status (no further transitions possible).
    pub fn is_terminal(&self) -> bool {
        matches!(
            self,
            Self::Completed
                | Self::Failed
                | Self::Cancelled
                | Self::Killed
                | Self::TimedOut
                | Self::Continued
        )
    }

    /// A terminal status that ended in failure (carries a cause), as opposed to
    /// a successful or operator-driven terminal (`Completed`/`Continued`/
    /// `Cancelled`). Drives where a thread's terminal payload is recorded — the
    /// `error` field for failures, `result` otherwise.
    pub fn is_failure(&self) -> bool {
        matches!(self, Self::Failed | Self::Killed | Self::TimedOut)
    }
}

impl std::fmt::Display for ThreadStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Current durable state of one thread.
///
/// Matches the JSON schema from ARCHITECTURE.md §3:
/// ```json
/// {
///   "schema": 9,
///   "kind": "thread_snapshot",
///   "thread_id": "T-root",
///   "chain_root_id": "T-root",
///   "status": "running",
///   "kind_name": "agent",
///   "item_ref": "directive:foo/bar",
///   "executor_ref": "native:directive-runtime",
///   "launch_mode": "wait",
///   "current_site_id": "site:host",
///   "origin_site_id": "site:host",
///   "upstream_thread_id": null,
///   "requested_by": "user:alice",
///   "captured_history_policy": {
///     "retention": { "mode": "durable" },
///     "canonical_item_ref": "directive:foo/bar",
///     "item_content_hash": "1111111111111111111111111111111111111111111111111111111111111111",
///     "item_signer_fingerprint": "2222222222222222222222222222222222222222222222222222222222222222",
///     "item_trust_class": "trusted",
///     "kind_schema_content_hash": "3333333333333333333333333333333333333333333333333333333333333333",
///     "resolved_from": {"node_default": {"node_policy": "missing_config"}}
///   },
///   "created_at": "...",
///   "updated_at": "...",
///   "started_at": "...",
///   "finished_at": null,
///   "result": null,
///   "outcome_code": null,
///   "error": null,
///   "budget": { ... },
///   "artifacts": [ ... ],
///   "managed_runtime_terminal": null,
///   "recording_depth": null,
///   "turn_metrics": null,
///   "facets": { ... },
///   "last_event_hash": "<hash>",
///   "last_chain_seq": 7,
///   "last_thread_seq": 2
/// }
/// ```
/// What the daemon counted among a thread's stored events when it settled.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordingObservation {
    /// Every event stored for the thread, the terminal event excluded.
    pub stored_events: u64,
    /// The stored events that record something the run did (a tool call, an
    /// approval, a command, a graph step), by the daemon's closed list. Model
    /// input and output do not count.
    pub typed_events: u64,
}

/// How much of a run was recorded: the depth its admitted protocol declared,
/// against what the daemon observed at settle. Written once, with the
/// terminal status. A run that is not a hosted program (an in-process
/// handler) has no protocol and records none.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordingDepthRecord {
    /// `opaque`, `captured`, `signalled` or `structured`.
    pub declared: String,
    pub observed: RecordingObservation,
}

/// Why `checks` is null: no event type or producer records a check yet.
pub const TURN_CHECKS_NOT_RECORDED: &str = "check_not_recorded";
/// Why `context_left_out` is null: no runtime reports a context budget yet.
pub const TURN_CONTEXT_BUDGET_NOT_REPORTED: &str = "context_budget_not_reported";

/// What the daemon measured of one run's turn when it settled. Written once,
/// with the terminal status, on every thread, whether or not it has a
/// `ThreadUsage`. Every count is the daemon's own, from its stored events and
/// its own clock; none is a runtime's report.
///
/// All times are whole seconds multiplied by 1000: the daemon's timestamps
/// have second resolution, so a value is exact to the second and never finer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TurnMetrics {
    /// The settle instant minus `started_at` (`created_at` when the thread
    /// never recorded a start), in milliseconds, a multiple of 1000. The
    /// settle instant is `finished_at`, except that the chain moves a stamp
    /// forward, never back, after a wall-clock rollback; the record is not
    /// recomputed then and decode does not cross-check it.
    pub elapsed_ms: u64,
    /// Time the run waited on a person's approval, inside the elapsed time:
    /// from the hosted approval request to the person's recorded decision or
    /// to the approval's expiry, whichever came first. A run with no approval
    /// mechanism records 0.
    pub paused_ms: u64,
    /// True when an approval was still open at settle; its wait is counted
    /// to `finished_at` in `paused_ms`.
    pub pause_open_at_settle: bool,
    /// The run's steps: the stored `tool_call_start` and `graph_step_started`
    /// events. Model turns are not steps; they stay in `completed_turns`.
    pub steps: u64,
    /// The stored `cognition_compaction` events.
    pub compactions: u64,
    /// Checks the run made. Null while no producer records them.
    #[serde(deserialize_with = "deserialize_required_option")]
    pub checks: Option<u64>,
    /// Why `checks` is null; null exactly when `checks` is present.
    #[serde(deserialize_with = "deserialize_required_option")]
    pub checks_reason: Option<String>,
    /// Context left out because the run was over its context budget. Null
    /// while no runtime reports one.
    #[serde(deserialize_with = "deserialize_required_option")]
    pub context_left_out: Option<u64>,
    /// Why `context_left_out` is null; null exactly when it is present.
    #[serde(deserialize_with = "deserialize_required_option")]
    pub context_left_out_reason: Option<String>,
}

impl TurnMetrics {
    /// The record this release writes: `checks` and `context_left_out` stay
    /// null with their stated reasons.
    pub fn new(
        elapsed_ms: u64,
        paused_ms: u64,
        pause_open_at_settle: bool,
        steps: u64,
        compactions: u64,
    ) -> Self {
        Self {
            elapsed_ms,
            paused_ms,
            pause_open_at_settle,
            steps,
            compactions,
            checks: None,
            checks_reason: Some(TURN_CHECKS_NOT_RECORDED.to_owned()),
            context_left_out: None,
            context_left_out_reason: Some(TURN_CONTEXT_BUDGET_NOT_REPORTED.to_owned()),
        }
    }

    fn validate(&self) -> anyhow::Result<()> {
        if self.paused_ms > self.elapsed_ms {
            anyhow::bail!("turn_metrics paused_ms exceeds elapsed_ms");
        }
        if !self.elapsed_ms.is_multiple_of(1000) || !self.paused_ms.is_multiple_of(1000) {
            anyhow::bail!("turn_metrics times are whole seconds");
        }
        if self.checks.is_some() == self.checks_reason.is_some() {
            anyhow::bail!("turn_metrics checks_reason is present exactly when checks is null");
        }
        if self.context_left_out.is_some() == self.context_left_out_reason.is_some() {
            anyhow::bail!(
                "turn_metrics context_left_out_reason is present exactly when context_left_out is null"
            );
        }
        Ok(())
    }
}

impl RecordingDepthRecord {
    /// A structured run that recorded no typed event. Shown by readers; it
    /// never changes the declared depth.
    pub fn declared_exceeds_observed(&self) -> bool {
        self.declared == "structured" && self.observed.typed_events == 0
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreadSnapshot {
    pub schema: u32,
    pub kind: String,
    pub thread_id: String,
    pub chain_root_id: String,
    pub status: ThreadStatus,
    /// The thread kind (e.g. "agent", "tool", "graph").
    pub kind_name: String,
    /// The item reference being executed (e.g. "directive:foo/bar").
    pub item_ref: String,
    /// The executor reference (e.g. "native:directive-runtime").
    pub executor_ref: String,
    /// Dispatch mode: "wait" or "detached".
    pub launch_mode: String,
    /// Current execution site (e.g. "site:host").
    pub current_site_id: String,
    /// Origin site where the thread was created.
    pub origin_site_id: String,
    /// The thread that spawned or continued this thread (if any).
    #[serde(deserialize_with = "deserialize_required_option")]
    pub upstream_thread_id: Option<String>,
    /// The launching principal: the acting key's fingerprint, fixed at launch
    /// and never rewritten. It is distinct from the owner of the work, which
    /// the `thread_created` event stamps.
    #[serde(deserialize_with = "deserialize_required_option")]
    pub requested_by: Option<String>,
    /// Normalized local project root captured at execution creation. Remote and
    /// snapshot-backed project contexts intentionally remain unattributed.
    #[serde(deserialize_with = "deserialize_required_option")]
    pub project_root: Option<PathBuf>,
    /// Immutable admitted project authority. `project_root` and the base
    /// snapshot projection must agree with it. Terminal result coordinates
    /// below are established separately and never rewrite this launch contract.
    pub project_authority: super::ExecutionProjectAuthority,
    /// CAS object sealing the exact admitted program, runtime, project,
    /// lifecycle, capability, and isolation authority used to launch this
    /// thread. It is attached in the created -> running commit.
    #[serde(deserialize_with = "deserialize_required_option")]
    pub admitted_launch_capsule_hash: Option<String>,
    /// History policy captured from verified, typed execution resolution. Only
    /// roots may carry it; every root must carry it in the current format.
    #[serde(deserialize_with = "deserialize_required_option")]
    pub captured_history_policy: Option<CapturedThreadHistoryPolicy>,
    /// The project snapshot hash at the start of execution.
    /// Set when execution begins against a specific project state. A
    /// continuation successor may inherit its captured launch pin while still
    /// in `created` state so its project identity is durable at handoff.
    /// Immutable for this thread. Null for non-CS executions.
    #[serde(deserialize_with = "deserialize_required_option")]
    pub base_project_snapshot_hash: Option<String>,
    /// The project snapshot hash after fold-back.
    /// Set on finalization if the working directory changed.
    /// Null if no changes or not applicable.
    #[serde(deserialize_with = "deserialize_required_option")]
    pub result_project_snapshot_hash: Option<String>,
    /// Lossless outputs paired with the terminal source generation. This is
    /// result authority, never a mutation of the admitted project authority.
    #[serde(deserialize_with = "deserialize_required_option")]
    pub result_workspace_output_capture_hash: Option<String>,
    pub created_at: String,
    pub updated_at: String,
    #[serde(deserialize_with = "deserialize_required_option")]
    pub started_at: Option<String>,
    #[serde(deserialize_with = "deserialize_required_option")]
    pub finished_at: Option<String>,
    /// Final result payload (set on terminal snapshots).
    #[serde(deserialize_with = "deserialize_required_option")]
    pub result: Option<serde_json::Value>,
    /// Terminal outcome code (e.g. "success", "required_secret_missing").
    #[serde(deserialize_with = "deserialize_required_option")]
    pub outcome_code: Option<String>,
    /// Error payload (set on failed snapshots).
    #[serde(deserialize_with = "deserialize_required_option")]
    pub error: Option<serde_json::Value>,
    /// Budget / usage information (typed ThreadUsage).
    #[serde(deserialize_with = "deserialize_required_option")]
    pub budget: Option<ThreadUsage>,
    /// Published artifacts.
    pub artifacts: Vec<serde_json::Value>,
    /// Non-derivable managed-runtime terminal fields. Required as an explicit
    /// nullable field in schema 9; generic terminals do not carry it.
    #[serde(deserialize_with = "deserialize_required_option")]
    pub managed_runtime_terminal: Option<ManagedRuntimeTerminalSupplement>,
    /// The recording depth the run declared against what was observed, set
    /// once at terminal settle; explicit null before then and for a run with
    /// no protocol (schema 15).
    #[serde(deserialize_with = "deserialize_required_option")]
    pub recording_depth: Option<RecordingDepthRecord>,
    /// The daemon's measure of the run's turn, set once at terminal settle;
    /// explicit null before then and for a thread that ended without a
    /// finalize (schema 16).
    #[serde(deserialize_with = "deserialize_required_option")]
    pub turn_metrics: Option<TurnMetrics>,
    /// Key-value facets (e.g. cost annotations). Uses BTreeMap for deterministic serialization.
    #[serde(
        serialize_with = "serialize_btreemap",
        deserialize_with = "deserialize_btreemap"
    )]
    pub facets: BTreeMap<String, String>,
    /// Hash of the last event in this thread.
    #[serde(deserialize_with = "deserialize_required_option")]
    pub last_event_hash: Option<String>,
    /// Last chain sequence number at the time of this snapshot.
    pub last_chain_seq: u64,
    /// Last thread sequence number at the time of this snapshot.
    pub last_thread_seq: u64,
}

fn serialize_btreemap<S: serde::Serializer>(
    map: &BTreeMap<String, String>,
    s: S,
) -> Result<S::Ok, S::Error> {
    use serde::ser::SerializeMap;
    let mut seq = s.serialize_map(Some(map.len()))?;
    for (k, v) in map {
        seq.serialize_entry(k, v)?;
    }
    seq.end()
}

fn deserialize_btreemap<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<BTreeMap<String, String>, D::Error> {
    let map: std::collections::HashMap<String, String> = serde::Deserialize::deserialize(d)?;
    Ok(map.into_iter().collect())
}

impl ThreadSnapshot {
    /// Decode only the exact current CAS wire contract.
    ///
    /// The wire identity is inspected before typed deserialization so an
    /// older nested authority shape is rejected at the snapshot epoch
    /// boundary instead of surfacing as an incidental serde field error.
    pub fn from_current_value(value: serde_json::Value) -> anyhow::Result<Self> {
        let object = value
            .as_object()
            .ok_or_else(|| anyhow::anyhow!("thread snapshot must be an object"))?;
        let kind = object
            .get("kind")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| anyhow::anyhow!("thread snapshot has no string kind"))?;
        if kind != "thread_snapshot" {
            anyhow::bail!("unexpected thread snapshot kind: {kind}");
        }
        let schema = object
            .get("schema")
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| anyhow::anyhow!("thread snapshot has no numeric schema"))?;
        if schema != u64::from(THREAD_SNAPSHOT_SCHEMA_VERSION) {
            return Err(super::IncompatibleCurrentObjectSchema::new(
                "thread snapshot",
                schema,
                THREAD_SNAPSHOT_SCHEMA_VERSION,
            )
            .into());
        }
        let snapshot: Self =
            serde_json::from_value(value).context("deserialize current thread snapshot")?;
        snapshot.validate()?;
        Ok(snapshot)
    }

    /// Validate this snapshot's invariants.
    pub fn validate(&self) -> anyhow::Result<()> {
        validate_object_kind(&self.kind, "thread_snapshot")?;
        if self.schema != THREAD_SNAPSHOT_SCHEMA_VERSION {
            anyhow::bail!("unexpected schema version: {}", self.schema);
        }
        if self.thread_id.is_empty() {
            anyhow::bail!("thread_id must not be empty");
        }
        if self.chain_root_id.is_empty() {
            anyhow::bail!("chain_root_id must not be empty");
        }
        if self.kind_name.is_empty() {
            anyhow::bail!("kind_name must not be empty");
        }
        if self.item_ref.is_empty() {
            anyhow::bail!("item_ref must not be empty");
        }
        if self.executor_ref.is_empty() {
            anyhow::bail!("executor_ref must not be empty");
        }
        if !matches!(self.launch_mode.as_str(), "wait" | "detached") {
            anyhow::bail!(
                "invalid launch_mode: '{}' (expected 'wait' or 'detached')",
                self.launch_mode
            );
        }
        if self.current_site_id.is_empty() {
            anyhow::bail!("current_site_id must not be empty");
        }
        if self.origin_site_id.is_empty() {
            anyhow::bail!("origin_site_id must not be empty");
        }
        if self.thread_id == self.chain_root_id && self.captured_history_policy.is_none() {
            anyhow::bail!("chain root snapshot is missing captured_history_policy");
        }
        if self.thread_id != self.chain_root_id && self.captured_history_policy.is_some() {
            anyhow::bail!("captured_history_policy is valid only on a chain root snapshot");
        }
        if let Some(policy) = &self.captured_history_policy {
            policy.validate()?;
            if policy.canonical_item_ref != self.item_ref {
                anyhow::bail!(
                    "captured history policy subject '{}' does not match root item_ref '{}'",
                    policy.canonical_item_ref,
                    self.item_ref
                );
            }
        }
        self.project_authority.validate()?;
        self.validate_result_workspace_output_shape()?;
        if self.project_root.as_deref() != self.project_authority.project_root_projection() {
            anyhow::bail!("project_root projection contradicts project_authority");
        }
        if self.base_project_snapshot_hash.as_deref()
            != self.project_authority.operational_snapshot_projection()
        {
            anyhow::bail!("base_project_snapshot_hash projection contradicts project_authority");
        }
        let created_at = parse_canonical_timestamp(&self.created_at)
            .map_err(|error| anyhow::anyhow!("invalid created_at: {error:#}"))?;
        let updated_at = parse_canonical_timestamp(&self.updated_at)
            .map_err(|error| anyhow::anyhow!("invalid updated_at: {error:#}"))?;
        if updated_at < created_at {
            anyhow::bail!("updated_at must not precede created_at");
        }
        let started_at = self
            .started_at
            .as_deref()
            .map(parse_canonical_timestamp)
            .transpose()
            .map_err(|error| anyhow::anyhow!("invalid started_at: {error:#}"))?;
        let finished_at = self
            .finished_at
            .as_deref()
            .map(parse_canonical_timestamp)
            .transpose()
            .map_err(|error| anyhow::anyhow!("invalid finished_at: {error:#}"))?;
        if started_at
            .as_ref()
            .is_some_and(|started_at| *started_at < created_at || *started_at > updated_at)
        {
            anyhow::bail!("started_at must be within created_at..=updated_at");
        }
        if finished_at.as_ref().is_some_and(|finished_at| {
            *finished_at < created_at
                || *finished_at > updated_at
                || started_at
                    .as_ref()
                    .is_some_and(|started_at| finished_at < started_at)
        }) {
            anyhow::bail!(
                "finished_at must be within created_at..=updated_at and not precede started_at"
            );
        }
        match self.status {
            ThreadStatus::Created if self.started_at.is_some() || self.finished_at.is_some() => {
                anyhow::bail!("created snapshot cannot have started_at or finished_at")
            }
            ThreadStatus::Running if self.started_at.is_none() || self.finished_at.is_some() => {
                anyhow::bail!("running snapshot requires started_at and cannot have finished_at")
            }
            status if status.is_terminal() && self.finished_at.is_none() => {
                anyhow::bail!("terminal snapshot requires finished_at")
            }
            _ => {}
        }
        if let Some(usage) = &self.budget {
            usage.validate()?;
        }
        if let Some(metrics) = &self.turn_metrics {
            if !self.status.is_terminal() {
                anyhow::bail!("turn_metrics requires a terminal snapshot");
            }
            metrics.validate()?;
        }
        let (result_bytes, error_bytes) =
            validate_thread_result_content(self.result.as_ref(), self.error.as_ref())?;
        if let Some(supplement) = self.managed_runtime_terminal.as_ref() {
            if !self.status.is_terminal() {
                anyhow::bail!("managed runtime terminal supplement requires a terminal snapshot");
            }
            let remaining = MAX_THREAD_RESULT_CONTENT_BYTES
                .checked_sub(result_bytes)
                .and_then(|bytes| bytes.checked_sub(error_bytes))
                .context("managed runtime terminal content byte count overflow")?;
            serialized_json_size_bounded(
                supplement,
                remaining,
                "managed runtime terminal content",
            )?;
        }
        for (label, hash) in [
            (
                "base_project_snapshot_hash",
                self.base_project_snapshot_hash.as_deref(),
            ),
            (
                "result_project_snapshot_hash",
                self.result_project_snapshot_hash.as_deref(),
            ),
            (
                "result_workspace_output_capture_hash",
                self.result_workspace_output_capture_hash.as_deref(),
            ),
            (
                "admitted_launch_capsule_hash",
                self.admitted_launch_capsule_hash.as_deref(),
            ),
            ("last_event_hash", self.last_event_hash.as_deref()),
        ] {
            if let Some(hash) = hash {
                validate_canonical_hash(label, hash)?;
            }
        }
        Ok(())
    }

    fn validate_result_workspace_output_shape(&self) -> anyhow::Result<()> {
        let capture = self.result_workspace_output_capture_hash.as_ref();
        if capture.is_some()
            && (!self.status.is_terminal() || self.result_project_snapshot_hash.is_none())
        {
            anyhow::bail!("terminal workspace outputs require a terminal source result generation");
        }
        let partition = self.project_authority.workspace_outputs();
        if capture.is_some()
            && (partition.is_none()
                || !self.project_authority.records_terminal_project_generation())
        {
            anyhow::bail!("terminal workspace outputs require admitted retained output authority");
        }
        if self.result_project_snapshot_hash.is_some() && partition.is_some() && capture.is_none() {
            anyhow::bail!(
                "output-bearing terminal source generation is missing its paired capture"
            );
        }
        Ok(())
    }

    /// Verify the result edge against its exact immutable producer and source
    /// coordinates before publishing or replaying an authoritative chain head.
    pub fn verify_result_workspace_output_capture(
        &self,
        cas: &lillux::CasStore,
    ) -> anyhow::Result<()> {
        self.verify_result_workspace_output_capture_inner(cas, None)
    }

    pub(crate) fn verify_result_workspace_output_capture_with_budget(
        &self,
        cas: &lillux::CasStore,
        budget: &mut crate::object_closure::BoundedCasObjectReadBudget,
    ) -> anyhow::Result<()> {
        self.verify_result_workspace_output_capture_inner(cas, Some(budget))
    }

    fn verify_result_workspace_output_capture_inner(
        &self,
        cas: &lillux::CasStore,
        mut budget: Option<&mut crate::object_closure::BoundedCasObjectReadBudget>,
    ) -> anyhow::Result<()> {
        self.validate_result_workspace_output_shape()?;
        let Some(hash) = self.result_workspace_output_capture_hash.as_deref() else {
            return Ok(());
        };
        let capture_maximum =
            super::workspace_output_capture::MAX_WORKSPACE_OUTPUT_CAPTURE_BYTES as u64;
        let value = match budget.as_deref_mut() {
            Some(budget) => budget
                .get_object(cas, hash, capture_maximum)?
                .ok_or_else(|| anyhow::anyhow!("workspace output capture {hash} is missing"))?,
            None => {
                crate::object_closure::load_exact_cas_object_with_cas(cas, hash, capture_maximum)?
            }
        };
        let capture = super::WorkspaceOutputCapture::from_value(&value)?;
        let admitted = self
            .project_authority
            .workspace_outputs()
            .context("terminal output partition is missing")?;
        if capture.producer_chain_root_id != self.chain_root_id
            || capture.producer_thread_id != self.thread_id
            || Some(capture.admitted_launch_capsule_hash.as_str())
                != self.admitted_launch_capsule_hash.as_deref()
            || Some(capture.base_project_snapshot_hash.as_str())
                != self.base_project_snapshot_hash.as_deref()
            || Some(capture.result_project_snapshot_hash.as_str())
                != self.result_project_snapshot_hash.as_deref()
            || capture.partition != admitted.partition
        {
            anyhow::bail!(
                "terminal workspace output capture contradicts its exact admitted producer or generation"
            );
        }
        let base = match budget.as_deref_mut() {
            Some(budget) => {
                crate::project_materialization::load_project_snapshot_bounded_with_budget(
                    cas,
                    &capture.base_project_snapshot_hash,
                    budget,
                )?
            }
            None => crate::project_materialization::load_project_snapshot_bounded(
                cas,
                &capture.base_project_snapshot_hash,
            )?,
        }
        .context("terminal workspace output base snapshot is missing")?;
        let result = match budget.as_deref_mut() {
            Some(budget) => {
                crate::project_materialization::load_project_snapshot_bounded_with_budget(
                    cas,
                    &capture.result_project_snapshot_hash,
                    budget,
                )?
            }
            None => crate::project_materialization::load_project_snapshot_bounded(
                cas,
                &capture.result_project_snapshot_hash,
            )?,
        }
        .context("terminal workspace output result snapshot is missing")?;
        let policy = match budget {
            Some(budget) => {
                crate::project_materialization::load_project_policy_bounded_with_budget(
                    cas,
                    &capture.partition.project_snapshot_policy_hash,
                    budget,
                )?
            }
            None => crate::project_materialization::load_project_policy_bounded(
                cas,
                &capture.partition.project_snapshot_policy_hash,
            )?,
        }
        .context("terminal workspace output policy is missing")?;
        capture
            .partition
            .validate_source_output_pair(&base, &result, &policy)?;
        Ok(())
    }

    /// Convert to a `serde_json::Value` for CAS storage.
    pub fn to_value(&self) -> serde_json::Value {
        serde_json::to_value(self).expect("ThreadSnapshot serialization cannot fail")
    }
}

/// Compute the CAS content hash of a [`ThreadSnapshot`] using canonical JSON.
pub fn hash_snapshot(snapshot: &ThreadSnapshot) -> Result<String, lillux::CanonicalJsonError> {
    let value = snapshot.to_value();
    let canonical = lillux::canonical_json(&value)?;
    Ok(lillux::sha256_hex(canonical.as_bytes()))
}

/// Fluent builder for constructing [`ThreadSnapshot`] instances.
pub struct ThreadSnapshotBuilder {
    thread_id: String,
    chain_root_id: String,
    status: ThreadStatus,
    kind_name: String,
    item_ref: String,
    executor_ref: String,
    launch_mode: String,
    current_site_id: String,
    origin_site_id: String,
    upstream_thread_id: Option<String>,
    requested_by: Option<String>,
    project_root: Option<PathBuf>,
    project_authority: super::ExecutionProjectAuthority,
    admitted_launch_capsule_hash: Option<String>,
    captured_history_policy: Option<CapturedThreadHistoryPolicy>,
    base_project_snapshot_hash: Option<String>,
    result_project_snapshot_hash: Option<String>,
    result_workspace_output_capture_hash: Option<String>,
    created_at: String,
    updated_at: String,
    started_at: Option<String>,
    finished_at: Option<String>,
    result: Option<serde_json::Value>,
    outcome_code: Option<String>,
    error: Option<serde_json::Value>,
    budget: Option<ThreadUsage>,
    artifacts: Vec<serde_json::Value>,
    managed_runtime_terminal: Option<ManagedRuntimeTerminalSupplement>,
    recording_depth: Option<RecordingDepthRecord>,
    turn_metrics: Option<TurnMetrics>,
    facets: BTreeMap<String, String>,
    last_event_hash: Option<String>,
    last_chain_seq: u64,
    last_thread_seq: u64,
}

impl ThreadSnapshotBuilder {
    /// Start building a new thread snapshot with required fields.
    /// Start a projectless snapshot. Project-backed callers must replace the
    /// authority explicitly with [`Self::project_authority`]; the builder never
    /// reconstructs authority from projection fields.
    pub fn new(
        thread_id: impl Into<String>,
        chain_root_id: impl Into<String>,
        kind_name: impl Into<String>,
        item_ref: impl Into<String>,
        executor_ref: impl Into<String>,
    ) -> Self {
        let now = lillux::time::iso8601_now();
        Self {
            thread_id: thread_id.into(),
            chain_root_id: chain_root_id.into(),
            status: ThreadStatus::Created,
            kind_name: kind_name.into(),
            item_ref: item_ref.into(),
            executor_ref: executor_ref.into(),
            launch_mode: "wait".to_string(),
            current_site_id: "site:host".to_string(),
            origin_site_id: "site:host".to_string(),
            upstream_thread_id: None,
            requested_by: None,
            project_root: None,
            project_authority: super::ExecutionProjectAuthority::PROJECTLESS,
            admitted_launch_capsule_hash: None,
            captured_history_policy: None,
            base_project_snapshot_hash: None,
            result_project_snapshot_hash: None,
            result_workspace_output_capture_hash: None,
            created_at: now.clone(),
            updated_at: now,
            started_at: None,
            finished_at: None,
            result: None,
            outcome_code: None,
            error: None,
            budget: None,
            artifacts: Vec::new(),
            managed_runtime_terminal: None,
            recording_depth: None,
            turn_metrics: None,
            facets: BTreeMap::new(),
            last_event_hash: None,
            last_chain_seq: 0,
            last_thread_seq: 0,
        }
    }

    pub fn status(mut self, status: ThreadStatus) -> Self {
        self.status = status;
        self
    }

    pub fn launch_mode(mut self, mode: impl Into<String>) -> Self {
        self.launch_mode = mode.into();
        self
    }

    pub fn current_site_id(mut self, site: impl Into<String>) -> Self {
        self.current_site_id = site.into();
        self
    }

    pub fn origin_site_id(mut self, site: impl Into<String>) -> Self {
        self.origin_site_id = site.into();
        self
    }

    pub fn upstream_thread_id(mut self, id: Option<String>) -> Self {
        self.upstream_thread_id = id;
        self
    }

    pub fn requested_by(mut self, who: Option<String>) -> Self {
        self.requested_by = who;
        self
    }

    pub fn project_root(mut self, root: Option<PathBuf>) -> Self {
        self.project_root = root;
        self
    }

    pub fn project_authority(mut self, authority: super::ExecutionProjectAuthority) -> Self {
        self.project_authority = authority;
        self
    }

    pub fn admitted_launch_capsule_hash(mut self, hash: impl Into<String>) -> Self {
        self.admitted_launch_capsule_hash = Some(hash.into());
        self
    }

    pub fn captured_history_policy(mut self, policy: Option<CapturedThreadHistoryPolicy>) -> Self {
        self.captured_history_policy = policy;
        self
    }

    pub fn base_project_snapshot_hash(mut self, hash: impl Into<String>) -> Self {
        self.base_project_snapshot_hash = Some(hash.into());
        self
    }

    pub fn result_project_snapshot_hash(mut self, hash: impl Into<String>) -> Self {
        self.result_project_snapshot_hash = Some(hash.into());
        self
    }

    pub fn result_workspace_output_capture_hash(mut self, hash: impl Into<String>) -> Self {
        self.result_workspace_output_capture_hash = Some(hash.into());
        self
    }

    pub fn started_at(mut self, ts: Option<String>) -> Self {
        self.started_at = ts;
        self
    }

    pub fn finished_at(mut self, ts: Option<String>) -> Self {
        self.finished_at = ts;
        self
    }

    pub fn result(mut self, result: Option<serde_json::Value>) -> Self {
        self.result = result;
        self
    }

    pub fn outcome_code(mut self, outcome_code: Option<String>) -> Self {
        self.outcome_code = outcome_code;
        self
    }

    pub fn error(mut self, error: Option<serde_json::Value>) -> Self {
        self.error = error;
        self
    }

    pub fn budget(mut self, budget: Option<ThreadUsage>) -> Self {
        self.budget = budget;
        self
    }

    pub fn artifacts(mut self, artifacts: Vec<serde_json::Value>) -> Self {
        self.artifacts = artifacts;
        self
    }

    pub fn managed_runtime_terminal(
        mut self,
        supplement: Option<ManagedRuntimeTerminalSupplement>,
    ) -> Self {
        self.managed_runtime_terminal = supplement;
        self
    }

    pub fn facets(mut self, facets: BTreeMap<String, String>) -> Self {
        self.facets = facets;
        self
    }

    pub fn last_event_hash(mut self, hash: Option<String>) -> Self {
        self.last_event_hash = hash;
        self
    }

    pub fn last_chain_seq(mut self, seq: u64) -> Self {
        self.last_chain_seq = seq;
        self
    }

    pub fn last_thread_seq(mut self, seq: u64) -> Self {
        self.last_thread_seq = seq;
        self
    }

    pub fn created_at(mut self, ts: String) -> Self {
        self.created_at = ts;
        self
    }

    pub fn updated_at(mut self, ts: String) -> Self {
        self.updated_at = ts;
        self
    }

    /// Build the [`ThreadSnapshot`].
    pub fn build(self) -> ThreadSnapshot {
        ThreadSnapshot {
            schema: THREAD_SNAPSHOT_SCHEMA_VERSION,
            kind: "thread_snapshot".to_string(),
            thread_id: self.thread_id,
            chain_root_id: self.chain_root_id,
            status: self.status,
            kind_name: self.kind_name,
            item_ref: self.item_ref,
            executor_ref: self.executor_ref,
            launch_mode: self.launch_mode,
            current_site_id: self.current_site_id,
            origin_site_id: self.origin_site_id,
            upstream_thread_id: self.upstream_thread_id,
            requested_by: self.requested_by,
            project_root: self.project_root,
            project_authority: self.project_authority,
            admitted_launch_capsule_hash: self.admitted_launch_capsule_hash,
            captured_history_policy: self.captured_history_policy,
            base_project_snapshot_hash: self.base_project_snapshot_hash,
            result_project_snapshot_hash: self.result_project_snapshot_hash,
            result_workspace_output_capture_hash: self.result_workspace_output_capture_hash,
            created_at: self.created_at,
            updated_at: self.updated_at,
            started_at: self.started_at,
            finished_at: self.finished_at,
            result: self.result,
            outcome_code: self.outcome_code,
            error: self.error,
            budget: self.budget,
            artifacts: self.artifacts,
            managed_runtime_terminal: self.managed_runtime_terminal,
            recording_depth: self.recording_depth,
            turn_metrics: self.turn_metrics,
            facets: self.facets,
            last_event_hash: self.last_event_hash,
            last_chain_seq: self.last_chain_seq,
            last_thread_seq: self.last_thread_seq,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn durable_policy() -> CapturedThreadHistoryPolicy {
        CapturedThreadHistoryPolicy {
            retention: ThreadHistoryRetention::Durable,
            canonical_item_ref: "directive:test".to_string(),
            item_content_hash: "11".repeat(32),
            item_signer_fingerprint: Some("22".repeat(32)),
            item_trust_class: CapturedItemTrustClass::Trusted,
            kind_schema_content_hash: "33".repeat(32),
            resolved_from: CapturedPolicyProvenance::NodeDefault {
                node_policy: CapturedNodeHistoryPolicyProvenance::test_policy(),
            },
        }
    }

    fn signed_node_policy() -> CapturedNodeHistoryPolicyProvenance {
        CapturedNodeHistoryPolicyProvenance::test_policy()
    }

    fn child_snapshot() -> ThreadSnapshot {
        ThreadSnapshotBuilder::new(
            "T-child",
            "T-root",
            "agent",
            "directive:test",
            "native:directive-runtime",
        )
        .created_at("2026-04-21T12:00:00Z".to_string())
        .updated_at("2026-04-21T12:00:00Z".to_string())
        .build()
    }

    fn output_result_fixture(
        cas: &lillux::CasStore,
    ) -> (ThreadSnapshot, super::super::WorkspaceOutputCapture) {
        use super::super::{
            EnvironmentAuthority, ExecutionProjectAuthority, PinnedProjectRealization,
            PinnedTerminalPublication, ProjectSnapshot, ProjectSnapshotPolicy,
            WORKSPACE_OUTPUT_CAPTURE_KIND, WORKSPACE_OUTPUT_CAPTURE_SCHEMA,
            WORKSPACE_OUTPUT_PARTITION_SCHEMA, WorkspaceOutputCapture, WorkspaceOutputCaptureState,
            WorkspaceOutputPartition, WorkspaceOutputRoot,
        };
        use crate::external_content::products::{ProductBounds, ProductStorage};
        use crate::project_sync::ProjectSyncScope;
        let policy = ProjectSnapshotPolicy::new(
            ProjectSyncScope::FullProject,
            Vec::new(),
            Vec::new(),
            BTreeMap::new(),
        )
        .unwrap();
        let policy_hash = cas.store_object(&policy.to_value()).unwrap();
        let base = ProjectSnapshot {
            project_tree_hash: "a".repeat(64),
            effective_policy_hash: policy_hash.clone(),
            parent_hashes: Vec::new(),
            message: None,
            source: "test".into(),
            created_at: "2026-04-21T12:00:00Z".into(),
            restored_from: None,
        };
        let base_hash = cas.store_object(&base.to_value()).unwrap();
        let result = ProjectSnapshot {
            parent_hashes: vec![base_hash.clone()],
            ..base
        };
        let result_hash = cas.store_object(&result.to_value()).unwrap();
        let bounds = ProductBounds {
            maximum_entries: 8,
            maximum_depth: 4,
            maximum_file_bytes: 1024,
            maximum_total_bytes: 4096,
        };
        let mut partition = WorkspaceOutputPartition {
            schema: WORKSPACE_OUTPUT_PARTITION_SCHEMA.into(),
            recipe_binding: "product_recipe".into(),
            recipe_ref: "config:test/products".into(),
            recipe_raw_content_digest: "b".repeat(64),
            declarations_hash: "c".repeat(64),
            project_snapshot_policy_hash: policy_hash,
            roots: vec![WorkspaceOutputRoot {
                name: "runtime".into(),
                path: "products/runtime".into(),
                storage: ProductStorage::Content,
                declared_bounds: bounds.clone(),
                effective_bounds: bounds,
                effective_blob_file_bytes: 32 * 1024 * 1024,
                effective_manifest_bytes: 1024 * 1024,
            }],
            products: Vec::new(),
            partition_identity: String::new(),
            capture_policy_digest: String::new(),
        };
        partition.partition_identity = partition.derived_partition_identity().unwrap();
        partition.capture_policy_digest = partition.derived_capture_policy_digest(&policy).unwrap();
        let authority = ExecutionProjectAuthority::pinned(
            format!("snapshot:{base_hash}"),
            None,
            base_hash.clone(),
            PinnedProjectRealization::Cow {
                terminal_publication: PinnedTerminalPublication::RetainResult,
            },
            EnvironmentAuthority::None,
            Vec::new(),
        )
        .unwrap()
        .condition_initial_workspace_outputs(partition.clone())
        .unwrap();
        let mut snapshot = child_snapshot();
        snapshot.project_authority = authority;
        snapshot.base_project_snapshot_hash = Some(base_hash.clone());
        snapshot.admitted_launch_capsule_hash = Some("d".repeat(64));
        snapshot.result_project_snapshot_hash = Some(result_hash.clone());
        snapshot.status = ThreadStatus::Completed;
        snapshot.finished_at = Some(snapshot.updated_at.clone());
        let capture = WorkspaceOutputCapture {
            schema: WORKSPACE_OUTPUT_CAPTURE_SCHEMA.into(),
            kind: WORKSPACE_OUTPUT_CAPTURE_KIND.into(),
            producer_chain_root_id: snapshot.chain_root_id.clone(),
            producer_thread_id: snapshot.thread_id.clone(),
            admitted_launch_capsule_hash: snapshot.admitted_launch_capsule_hash.clone().unwrap(),
            base_project_snapshot_hash: base_hash,
            result_project_snapshot_hash: result_hash,
            partition,
            outputs: BTreeMap::from([(
                "runtime".into(),
                WorkspaceOutputCaptureState::EmptyDirectory,
            )]),
        };
        snapshot.result_workspace_output_capture_hash =
            Some(cas.store_object(&capture.to_value().unwrap()).unwrap());
        (snapshot, capture)
    }

    #[test]
    fn terminal_output_capture_is_required_nullable_and_exactly_paired() {
        let temporary = tempfile::tempdir().unwrap();
        let cas = lillux::CasStore::new(temporary.path().join("cas"));
        let (snapshot, _) = output_result_fixture(&cas);
        snapshot.validate().unwrap();
        snapshot
            .verify_result_workspace_output_capture(&cas)
            .unwrap();
        let admitted = snapshot.project_authority.clone();
        assert_eq!(
            admitted.workspace_outputs().unwrap().capture_hash,
            None,
            "terminal result does not rewrite admission"
        );
        let mut wire = snapshot.to_value();
        wire.as_object_mut()
            .unwrap()
            .remove("result_workspace_output_capture_hash");
        assert!(ThreadSnapshot::from_current_value(wire).is_err());
        let mut changed = snapshot.clone();
        changed.result_workspace_output_capture_hash = None;
        assert!(
            changed.validate().is_err(),
            "source-only publication cannot drop an admitted output partition"
        );
        changed = snapshot.clone();
        changed.result_project_snapshot_hash = None;
        assert!(changed.validate().is_err());
        changed.result_workspace_output_capture_hash = None;
        changed.validate().unwrap(); // Failure before capture may retain neither.
        changed = snapshot.clone();
        changed.status = ThreadStatus::Running;
        changed.finished_at = None;
        assert!(changed.validate().is_err());
        let mut ordinary = child_snapshot();
        ordinary.status = ThreadStatus::Completed;
        ordinary.finished_at = Some(ordinary.updated_at.clone());
        ordinary.result_project_snapshot_hash = snapshot.result_project_snapshot_hash;
        ordinary.result_workspace_output_capture_hash =
            snapshot.result_workspace_output_capture_hash;
        assert!(
            ordinary.validate().is_err(),
            "ordinary execution cannot acquire output authority at terminal"
        );
    }

    #[test]
    fn terminal_output_capture_rejects_wrong_producer_capsule_partition_and_generation() {
        let temporary = tempfile::tempdir().unwrap();
        let cas = lillux::CasStore::new(temporary.path().join("cas"));
        let (snapshot, capture) = output_result_fixture(&cas);
        for mutate in [
            (|c: &mut super::super::WorkspaceOutputCapture| c.producer_thread_id = "T-other".into())
                as fn(&mut super::super::WorkspaceOutputCapture),
            |c| c.producer_chain_root_id = "T-other-root".into(),
            |c| c.admitted_launch_capsule_hash = "e".repeat(64),
            |c| c.base_project_snapshot_hash = "e".repeat(64),
            |c| c.result_project_snapshot_hash = "e".repeat(64),
            |c| {
                c.partition.recipe_raw_content_digest = "e".repeat(64);
                c.partition.partition_identity = c.partition.derived_partition_identity().unwrap();
            },
        ] {
            let mut wrong = capture.clone();
            mutate(&mut wrong);
            let mut terminal = snapshot.clone();
            terminal.result_workspace_output_capture_hash =
                Some(cas.store_object(&wrong.to_value().unwrap()).unwrap());
            assert!(
                terminal
                    .verify_result_workspace_output_capture(&cas)
                    .is_err()
            );
        }
    }

    #[test]
    fn canonical_timestamp_accepts_only_whole_second_utc_epoch_domain() {
        assert_eq!(
            parse_canonical_timestamp("1970-01-01T00:00:00Z").unwrap(),
            0
        );
        assert_eq!(
            parse_canonical_timestamp("9999-12-31T23:59:59Z").unwrap(),
            253_402_300_799
        );
        assert_eq!(
            parse_canonical_timestamp("2026-11-15T00:10:00Z").unwrap(),
            1_794_701_400
        );
        assert!(parse_canonical_timestamp("2026-02-30T00:00:00Z").is_err());
        assert!(parse_canonical_timestamp("2025-02-29T00:00:00Z").is_err());
        assert!(parse_canonical_timestamp("2024-02-29T00:00:00Z").is_ok());
        for invalid in [
            "1969-12-31T23:59:59Z",
            "2026-04-21T12:00:00.000Z",
            "2026-04-21T12:00:00+00:00",
            "2026-4-21T12:00:00Z",
            "2026-04-21 12:00:00Z",
            "2026-04-21T12:00:60Z",
            "10000-01-01T00:00:00Z",
        ] {
            assert!(parse_canonical_timestamp(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn captured_policy_rejects_unknown_fields_and_noncanonical_trust() {
        let value = serde_json::json!({
            "retention": { "mode": "durable" },
            "canonical_item_ref": "directive:test",
            "item_content_hash": "11".repeat(32),
            "item_signer_fingerprint": null,
            "item_trust_class": "unsigned",
            "kind_schema_content_hash": "33".repeat(32),
            "resolved_from": {
                "node_default": { "node_policy": "missing_config" }
            },
            "unexpected": true,
        });
        assert!(serde_json::from_value::<CapturedThreadHistoryPolicy>(value).is_err());

        let mut policy = durable_policy();
        policy.item_content_hash = "AA".repeat(32);
        assert!(policy.validate().is_err());
        policy.item_content_hash = "11".repeat(32);
        policy.item_signer_fingerprint = Some("AA".repeat(32));
        assert!(policy.validate().is_err());
        policy.item_signer_fingerprint = Some("22".repeat(32));
        policy.item_trust_class = CapturedItemTrustClass::Unsigned;
        assert!(policy.validate().is_err());
        policy.item_signer_fingerprint = None;
        assert!(policy.validate().is_ok());

        policy.item_trust_class = CapturedItemTrustClass::Trusted;
        assert!(policy.validate().is_err());
        policy.item_trust_class = CapturedItemTrustClass::Unsigned;

        let mut missing_signer = serde_json::to_value(&policy).unwrap();
        missing_signer
            .as_object_mut()
            .unwrap()
            .remove("item_signer_fingerprint");
        assert!(
            serde_json::from_value::<CapturedThreadHistoryPolicy>(missing_signer).is_err(),
            "nullable signer must remain an explicit schema-2 wire field"
        );

        for malformed in [
            "directive",
            "Directive:test",
            "directive:",
            "directive:/absolute",
            "directive:../escape",
            "directive:test//item",
            "directive:test@unknown:value",
        ] {
            let mut policy = durable_policy();
            policy.canonical_item_ref = malformed.to_string();
            assert!(
                policy.validate().is_err(),
                "accepted malformed ref {malformed}"
            );
        }
    }

    #[test]
    fn signed_node_policy_requires_the_exact_current_relative_path() {
        let mut policy = signed_node_policy();
        assert!(policy.validate().is_ok());
        policy.path = PathBuf::from("/app/.ryeos/node/policies/thread_history.yaml");
        assert!(policy.validate().is_err());
    }

    #[test]
    fn item_authored_policy_requires_exact_trusted_clamp_provenance() {
        let mut policy = durable_policy();
        policy.retention = ThreadHistoryRetention::TerminalFor { seconds: 60 };
        policy.resolved_from = CapturedPolicyProvenance::ItemAuthored {
            composed_path: "history".to_string(),
            requested_seconds: 30,
            effective_trust_class: CapturedEffectiveTrustClass::TrustedProject,
            minimum_clamp: Some(CapturedThreadHistoryMinimumClamp {
                requested_seconds: 30,
                minimum_seconds: 60,
            }),
            node_policy: signed_node_policy(),
        };
        assert!(policy.validate().is_ok());
        let mut wire = serde_json::to_value(&policy).unwrap();
        wire["resolved_from"]["item_authored"]
            .as_object_mut()
            .unwrap()
            .remove("minimum_clamp");
        assert!(serde_json::from_value::<CapturedThreadHistoryPolicy>(wire).is_err());

        policy.item_trust_class = CapturedItemTrustClass::Untrusted;
        assert!(policy.validate().is_err());
        policy.item_trust_class = CapturedItemTrustClass::Trusted;
        policy.resolved_from = CapturedPolicyProvenance::ItemAuthored {
            composed_path: "history".to_string(),
            requested_seconds: 30,
            effective_trust_class: CapturedEffectiveTrustClass::TrustedProject,
            minimum_clamp: Some(CapturedThreadHistoryMinimumClamp {
                requested_seconds: 30,
                minimum_seconds: 61,
            }),
            node_policy: signed_node_policy(),
        };
        assert!(policy.validate().is_err());
    }

    #[test]
    fn signed_node_policy_can_authorize_a_finite_node_default() {
        let mut policy = durable_policy();
        policy.retention = ThreadHistoryRetention::TerminalFor { seconds: 60 };
        assert!(policy.validate().is_ok());
    }

    #[test]
    fn snapshot_validates_status_timestamp_shape_and_lowercase_hashes() {
        let mut snapshot = child_snapshot();
        snapshot.status = ThreadStatus::Running;
        assert!(snapshot.validate().is_err());

        snapshot.started_at = Some("2026-04-21T12:00:01Z".to_string());
        snapshot.updated_at = "2026-04-21T12:00:01Z".to_string();
        assert!(snapshot.validate().is_ok());

        snapshot.status = ThreadStatus::Completed;
        assert!(snapshot.validate().is_err());
        snapshot.finished_at = Some("2026-04-21T12:00:02Z".to_string());
        snapshot.updated_at = "2026-04-21T12:00:02Z".to_string();
        assert!(snapshot.validate().is_ok());

        snapshot.last_event_hash = Some("AA".repeat(32));
        assert!(snapshot.validate().is_err());
    }

    #[test]
    fn thread_usage_names_its_status_only_when_it_is_not_complete() {
        use ryeos_accounting::UsageStatus;
        let usage = |usage_status| ThreadUsage {
            completed_turns: 1,
            input_tokens: 2,
            output_tokens: 3,
            spend_usd: ryeos_accounting::UsdNanos::parse_canonical("0.5").unwrap(),
            spawns_used: 0,
            started_at: "2026-04-21T12:00:00Z".to_string(),
            settled_at: "2026-04-21T12:00:01Z".to_string(),
            last_settled_turn_seq: 1,
            elapsed_ms: 1_000,
            usage_status,
            provider_id: None,
            model: None,
            profile: None,
        };
        let complete = serde_json::to_value(usage(UsageStatus::Complete)).unwrap();
        assert!(complete.get("usage_status").is_none());
        let round: ThreadUsage = serde_json::from_value(complete).unwrap();
        assert_eq!(round.usage_status, UsageStatus::Complete);
        for status in [UsageStatus::Partial, UsageStatus::Unavailable] {
            let value = serde_json::to_value(usage(status)).unwrap();
            assert_eq!(value["usage_status"], status.as_str());
            let round: ThreadUsage = serde_json::from_value(value).unwrap();
            assert_eq!(round.usage_status, status);
        }
    }

    #[test]
    fn thread_usage_requires_canonical_chronology_and_string_money() {
        let mut usage = ThreadUsage {
            completed_turns: 1,
            input_tokens: 2,
            output_tokens: 3,
            spend_usd: ryeos_accounting::UsdNanos::parse_canonical("0.5").unwrap(),
            spawns_used: 0,
            started_at: "2026-04-21T12:00:00Z".to_string(),
            settled_at: "2026-04-21T12:00:01Z".to_string(),
            last_settled_turn_seq: 1,
            elapsed_ms: 1_000,
            usage_status: Default::default(),
            provider_id: None,
            model: None,
            profile: None,
        };
        assert!(usage.validate().is_ok());
        usage.settled_at = "2026-04-21T11:59:59Z".to_string();
        assert!(usage.validate().is_err());

        // Non-finite and negative spend are unrepresentable in `UsdNanos`;
        // the boundary moved to decode: JSON-number money is rejected.
        let mut numeric_spend = serde_json::to_value(&usage).unwrap();
        numeric_spend["spend_usd"] = serde_json::json!(0.5);
        assert!(serde_json::from_value::<ThreadUsage>(numeric_spend).is_err());
    }

    #[test]
    fn snapshot_builder_defaults() {
        let snap = ThreadSnapshotBuilder::new(
            "T-1",
            "T-root",
            "agent",
            "directive:test",
            "native:directive-runtime",
        )
        .created_at("2026-04-21T12:00:00Z".to_string())
        .updated_at("2026-04-21T12:00:00Z".to_string())
        .build();

        assert_eq!(snap.schema, THREAD_SNAPSHOT_SCHEMA_VERSION);
        assert_eq!(snap.kind, "thread_snapshot");
        assert_eq!(snap.thread_id, "T-1");
        assert_eq!(snap.chain_root_id, "T-root");
        assert_eq!(snap.status, ThreadStatus::Created);
        assert_eq!(snap.launch_mode, "wait");
        assert_eq!(snap.current_site_id, "site:host");
        assert!(snap.upstream_thread_id.is_none());
        assert!(snap.requested_by.is_none());
        assert!(snap.captured_history_policy.is_none());
        assert!(snap.started_at.is_none());
        assert!(snap.finished_at.is_none());
        assert!(snap.result.is_none());
        assert!(snap.error.is_none());
        assert!(snap.budget.is_none());
        assert!(snap.artifacts.is_empty());
        assert!(snap.managed_runtime_terminal.is_none());
        assert!(snap.facets.is_empty());
        assert!(snap.last_event_hash.is_none());
        assert_eq!(snap.last_chain_seq, 0);
        assert_eq!(snap.last_thread_seq, 0);
    }

    #[test]
    fn schema_9_inventory_contains_capsule_identity_but_no_definition_identity() {
        let value = child_snapshot().to_value();
        let fields = value.as_object().expect("thread snapshot is an object");
        assert_eq!(
            fields.get("schema"),
            Some(&serde_json::json!(THREAD_SNAPSHOT_SCHEMA_VERSION))
        );
        assert!(fields.contains_key("admitted_launch_capsule_hash"));
        for excluded in [
            "definition_hash",
            "effective_definition_digest",
            "root_raw_content_digest",
            "sealed_invocation",
            "exact_program",
        ] {
            assert!(
                !fields.contains_key(excluded),
                "thread snapshot unexpectedly embeds `{excluded}`"
            );
        }
    }

    #[test]
    fn current_decoder_rejects_predecessor_epoch_before_nested_authority_decode() {
        let mut value = child_snapshot().to_value();
        let object = value.as_object_mut().unwrap();
        object.insert(
            "schema".to_string(),
            serde_json::json!(THREAD_SNAPSHOT_SCHEMA_VERSION - 1),
        );
        object.insert(
            "project_authority".to_string(),
            serde_json::json!({"authority": "predecessor_shape"}),
        );

        let error = ThreadSnapshot::from_current_value(value).unwrap_err();
        assert!(
            error
                .downcast_ref::<crate::objects::IncompatibleCurrentObjectSchema>()
                .is_some()
        );
        assert!(
            error.to_string().contains("not the exact current contract"),
            "unexpected error: {error:#}"
        );
    }

    #[test]
    fn current_decoder_accepts_valid_current_snapshot() {
        let expected = child_snapshot();
        let decoded = ThreadSnapshot::from_current_value(expected.to_value()).unwrap();
        assert_eq!(decoded.thread_id, expected.thread_id);
        assert_eq!(decoded.schema, THREAD_SNAPSHOT_SCHEMA_VERSION);
    }

    #[test]
    fn current_decoder_requires_numeric_epoch_before_typed_decode() {
        let mut value = child_snapshot().to_value();
        value.as_object_mut().unwrap().insert(
            "schema".to_string(),
            serde_json::json!(THREAD_SNAPSHOT_SCHEMA_VERSION.to_string()),
        );

        let error = ThreadSnapshot::from_current_value(value).unwrap_err();
        assert!(
            error.to_string().contains("no numeric schema"),
            "unexpected error: {error:#}"
        );
    }

    #[test]
    fn schema_9_requires_current_wire_fields() {
        for field in [
            "upstream_thread_id",
            "requested_by",
            "project_root",
            "project_authority",
            "admitted_launch_capsule_hash",
            "captured_history_policy",
            "base_project_snapshot_hash",
            "result_project_snapshot_hash",
            "started_at",
            "finished_at",
            "result",
            "outcome_code",
            "error",
            "budget",
            "managed_runtime_terminal",
            "turn_metrics",
            "last_event_hash",
        ] {
            let mut value = serde_json::to_value(child_snapshot()).unwrap();
            value.as_object_mut().unwrap().remove(field);
            assert!(
                serde_json::from_value::<ThreadSnapshot>(value).is_err(),
                "missing {field} was accepted"
            );
        }
    }

    /// A completed snapshot that started at 12:00:03 and settled at 12:00:10, so
    /// 7 s elapsed.
    fn settled_snapshot(metrics: Option<TurnMetrics>) -> ThreadSnapshot {
        let mut snapshot = ThreadSnapshotBuilder::new(
            "T-child",
            "T-root",
            "agent",
            "directive:test",
            "native:directive-runtime",
        )
        .created_at("2026-04-21T12:00:00Z".to_string())
        .updated_at("2026-04-21T12:00:10Z".to_string())
        .status(ThreadStatus::Completed)
        .build();
        snapshot.started_at = Some("2026-04-21T12:00:03Z".to_string());
        snapshot.finished_at = Some("2026-04-21T12:00:10Z".to_string());
        snapshot.turn_metrics = metrics;
        snapshot
    }

    #[test]
    fn turn_metrics_round_trip_through_the_current_decoder() {
        let metrics = TurnMetrics::new(7_000, 2_000, true, 5, 1);
        let snapshot = settled_snapshot(Some(metrics.clone()));
        snapshot.validate().unwrap();
        let decoded = ThreadSnapshot::from_current_value(snapshot.to_value()).unwrap();
        assert_eq!(decoded.turn_metrics, Some(metrics));
        let wire = snapshot.to_value();
        let written = &wire["turn_metrics"];
        assert_eq!(written["elapsed_ms"], 7_000);
        assert_eq!(written["paused_ms"], 2_000);
        assert_eq!(written["pause_open_at_settle"], true);
        assert_eq!(written["steps"], 5);
        assert_eq!(written["compactions"], 1);
        assert!(written["checks"].is_null());
        assert_eq!(written["checks_reason"], "check_not_recorded");
        assert!(written["context_left_out"].is_null());
        assert_eq!(
            written["context_left_out_reason"],
            "context_budget_not_reported"
        );
        // A running thread has none; the key is still written, as null.
        assert!(child_snapshot().to_value()["turn_metrics"].is_null());
    }

    #[test]
    fn turn_metrics_refuse_unknown_and_missing_fields() {
        let snapshot = settled_snapshot(Some(TurnMetrics::new(7_000, 0, false, 0, 0)));
        let mut extra = snapshot.to_value();
        extra["turn_metrics"]["tokens_per_second"] = serde_json::json!(1);
        assert!(ThreadSnapshot::from_current_value(extra).is_err());
        for field in [
            "elapsed_ms",
            "paused_ms",
            "pause_open_at_settle",
            "steps",
            "compactions",
            "checks",
            "checks_reason",
            "context_left_out",
            "context_left_out_reason",
        ] {
            let mut value = snapshot.to_value();
            value["turn_metrics"].as_object_mut().unwrap().remove(field);
            assert!(
                ThreadSnapshot::from_current_value(value).is_err(),
                "missing {field} was accepted"
            );
        }
    }

    #[test]
    fn turn_metrics_must_agree_with_themselves_and_need_a_terminal_snapshot() {
        // Paused time sits inside elapsed time and is whole seconds.
        assert!(
            settled_snapshot(Some(TurnMetrics::new(7_000, 8_000, false, 0, 0)))
                .validate()
                .is_err()
        );
        assert!(
            settled_snapshot(Some(TurnMetrics::new(7_000, 1_500, false, 0, 0)))
                .validate()
                .is_err()
        );
        // A null needs its reason and a value takes it away.
        let mut metrics = TurnMetrics::new(7_000, 0, false, 0, 0);
        metrics.checks_reason = None;
        assert!(settled_snapshot(Some(metrics)).validate().is_err());
        let mut metrics = TurnMetrics::new(7_000, 0, false, 0, 0);
        metrics.context_left_out = Some(3);
        assert!(settled_snapshot(Some(metrics)).validate().is_err());
        let mut metrics = TurnMetrics::new(7_000, 0, false, 0, 0);
        metrics.context_left_out = Some(3);
        metrics.context_left_out_reason = None;
        settled_snapshot(Some(metrics)).validate().unwrap();
        // Only a terminal snapshot carries them.
        let mut running = child_snapshot();
        running.turn_metrics = Some(TurnMetrics::new(0, 0, false, 0, 0));
        assert!(running.validate().is_err());
    }

    #[test]
    fn snapshot_without_captured_history_policy_is_invalid() {
        let snap = ThreadSnapshotBuilder::new(
            "T-root",
            "T-root",
            "agent",
            "directive:test",
            "native:directive-runtime",
        )
        .build();
        let mut value = serde_json::to_value(&snap).unwrap();
        value
            .as_object_mut()
            .unwrap()
            .remove("captured_history_policy");
        assert!(serde_json::from_value::<ThreadSnapshot>(value).is_err());
    }

    #[test]
    fn root_history_policy_must_name_the_snapshot_item() {
        let snapshot = ThreadSnapshotBuilder::new(
            "T-root",
            "T-root",
            "agent",
            "directive:other",
            "native:directive-runtime",
        )
        .captured_history_policy(Some(durable_policy()))
        .build();

        assert!(snapshot.validate().is_err());
    }

    #[test]
    fn continuation_cannot_capture_root_history_policy() {
        let hash = "a".repeat(64);
        let policy = CapturedThreadHistoryPolicy {
            retention: ThreadHistoryRetention::TerminalFor { seconds: 60 },
            canonical_item_ref: "directive:test".into(),
            item_content_hash: hash.clone(),
            item_signer_fingerprint: Some(hash.clone()),
            item_trust_class: CapturedItemTrustClass::Trusted,
            kind_schema_content_hash: hash,
            resolved_from: CapturedPolicyProvenance::NodeDefault {
                node_policy: signed_node_policy(),
            },
        };
        let snap = ThreadSnapshotBuilder::new(
            "T-child",
            "T-root",
            "agent",
            "directive:test",
            "native:directive-runtime",
        )
        .captured_history_policy(Some(policy))
        .build();
        assert!(snap.validate().is_err());
    }

    #[test]
    fn captured_history_policy_enforces_state_duration_bound() {
        let hash = "a".repeat(64);
        let mut policy = CapturedThreadHistoryPolicy {
            retention: ThreadHistoryRetention::TerminalFor {
                seconds: MAX_TERMINAL_DURATION_SECONDS,
            },
            canonical_item_ref: "directive:test".into(),
            item_content_hash: hash.clone(),
            item_signer_fingerprint: Some(hash.clone()),
            item_trust_class: CapturedItemTrustClass::Trusted,
            kind_schema_content_hash: hash,
            resolved_from: CapturedPolicyProvenance::NodeDefault {
                node_policy: signed_node_policy(),
            },
        };
        policy.validate().unwrap();

        policy.retention = ThreadHistoryRetention::TerminalFor {
            seconds: MAX_TERMINAL_DURATION_SECONDS + 1,
        };
        assert!(policy.validate().is_err());
    }

    #[test]
    fn snapshot_builder_fluent() {
        let mut facets = BTreeMap::new();
        facets.insert("cost.spend".to_string(), "0.12".to_string());
        facets.insert("cost.tokens".to_string(), "1500".to_string());

        let snap = ThreadSnapshotBuilder::new(
            "T-child",
            "T-root",
            "agent",
            "directive:foo/bar",
            "native:directive-runtime",
        )
        .status(ThreadStatus::Completed)
        .launch_mode("detached")
        .upstream_thread_id(Some("T-root".to_string()))
        .requested_by(Some("user:alice".to_string()))
        .started_at(Some("2026-04-21T12:00:01Z".to_string()))
        .finished_at(Some("2026-04-21T12:05:00Z".to_string()))
        .result(Some(serde_json::json!({"output": "done"})))
        .facets(facets)
        .last_chain_seq(7)
        .last_thread_seq(3)
        .created_at("2026-04-21T12:00:00Z".to_string())
        .updated_at("2026-04-21T12:05:00Z".to_string())
        .build();

        assert_eq!(snap.status, ThreadStatus::Completed);
        assert_eq!(snap.launch_mode, "detached");
        assert_eq!(snap.upstream_thread_id.as_deref(), Some("T-root"));
        assert_eq!(snap.requested_by.as_deref(), Some("user:alice"));
        assert_eq!(snap.facets.get("cost.spend").unwrap(), "0.12");
        assert_eq!(snap.facets.get("cost.tokens").unwrap(), "1500");
        assert_eq!(snap.last_chain_seq, 7);
        assert_eq!(snap.last_thread_seq, 3);
    }

    #[test]
    fn snapshot_validation_passes() {
        let snap = ThreadSnapshotBuilder::new(
            "T-1",
            "T-root",
            "agent",
            "directive:test",
            "native:directive-runtime",
        )
        .created_at("2026-04-21T12:00:00Z".to_string())
        .updated_at("2026-04-21T12:00:00Z".to_string())
        .build();
        assert!(snap.validate().is_ok());
    }

    #[test]
    fn snapshot_validation_rejects_bad_kind() {
        let mut snap = ThreadSnapshotBuilder::new(
            "T-1",
            "T-root",
            "agent",
            "directive:test",
            "native:directive-runtime",
        )
        .created_at("2026-04-21T12:00:00Z".to_string())
        .updated_at("2026-04-21T12:00:00Z".to_string())
        .build();
        snap.kind = "wrong".to_string();
        assert!(snap.validate().is_err());
    }

    #[test]
    fn snapshot_validation_rejects_invalid_launch_mode() {
        let snap = ThreadSnapshotBuilder::new(
            "T-1",
            "T-root",
            "agent",
            "directive:test",
            "native:directive-runtime",
        )
        .launch_mode("invalid_mode")
        .created_at("2026-04-21T12:00:00Z".to_string())
        .updated_at("2026-04-21T12:00:00Z".to_string())
        .build();
        assert!(snap.validate().is_err());
    }

    #[test]
    fn snapshot_validation_rejects_invalid_event_hash() {
        let snap = ThreadSnapshotBuilder::new(
            "T-1",
            "T-root",
            "agent",
            "directive:test",
            "native:directive-runtime",
        )
        .last_event_hash(Some("bad-hash".to_string()))
        .created_at("2026-04-21T12:00:00Z".to_string())
        .updated_at("2026-04-21T12:00:00Z".to_string())
        .build();
        assert!(snap.validate().is_err());
    }

    #[test]
    fn snapshot_serialization_roundtrip() {
        let snap = ThreadSnapshotBuilder::new(
            "T-1",
            "T-root",
            "agent",
            "directive:test",
            "native:directive-runtime",
        )
        .status(ThreadStatus::Failed)
        .error(Some(serde_json::json!({"message": "oom"})))
        .created_at("2026-04-21T12:00:00Z".to_string())
        .updated_at("2026-04-21T12:05:00Z".to_string())
        .finished_at(Some("2026-04-21T12:05:00Z".to_string()))
        .build();

        let json = serde_json::to_value(&snap).unwrap();
        let deserialized: ThreadSnapshot = serde_json::from_value(json).unwrap();
        assert_eq!(snap.thread_id, deserialized.thread_id);
        assert_eq!(snap.status, deserialized.status);
        assert_eq!(snap.error, deserialized.error);
    }

    #[test]
    fn snapshot_canonical_json_determinism() {
        let mut facets = BTreeMap::new();
        facets.insert("z_key".to_string(), "3".to_string());
        facets.insert("a_key".to_string(), "1".to_string());

        let snap = ThreadSnapshotBuilder::new(
            "T-1",
            "T-root",
            "agent",
            "directive:test",
            "native:directive-runtime",
        )
        .facets(facets)
        .created_at("2026-04-21T12:00:00Z".to_string())
        .updated_at("2026-04-21T12:00:00Z".to_string())
        .build();

        let hash1 = hash_snapshot(&snap).unwrap();
        let hash2 = hash_snapshot(&snap).unwrap();
        assert_eq!(hash1, hash2, "canonical JSON must be deterministic");
        assert!(lillux::valid_hash(&hash1));
    }

    #[test]
    fn thread_status_matches_db_values() {
        // These must exactly match the CHECK constraint in db.rs
        assert_eq!(ThreadStatus::Created.as_str(), "created");
        assert_eq!(ThreadStatus::Running.as_str(), "running");
        assert_eq!(ThreadStatus::Completed.as_str(), "completed");
        assert_eq!(ThreadStatus::Failed.as_str(), "failed");
        assert_eq!(ThreadStatus::Cancelled.as_str(), "cancelled");
        assert_eq!(ThreadStatus::Killed.as_str(), "killed");
        assert_eq!(ThreadStatus::TimedOut.as_str(), "timed_out");
        assert_eq!(ThreadStatus::Continued.as_str(), "continued");
    }

    #[test]
    fn thread_status_from_str_lossy_roundtrip() {
        for status in [
            ThreadStatus::Created,
            ThreadStatus::Running,
            ThreadStatus::Completed,
            ThreadStatus::Failed,
            ThreadStatus::Cancelled,
            ThreadStatus::Killed,
            ThreadStatus::TimedOut,
            ThreadStatus::Continued,
        ] {
            let s = status.as_str();
            let back = ThreadStatus::from_str_lossy(s).unwrap();
            assert_eq!(status, back);
        }
    }

    #[test]
    fn thread_status_from_str_lossy_unknown() {
        assert!(ThreadStatus::from_str_lossy("unknown_status").is_none());
    }

    #[test]
    fn thread_status_is_terminal() {
        assert!(!ThreadStatus::Created.is_terminal());
        assert!(!ThreadStatus::Running.is_terminal());
        assert!(ThreadStatus::Completed.is_terminal());
        assert!(ThreadStatus::Failed.is_terminal());
        assert!(ThreadStatus::Cancelled.is_terminal());
        assert!(ThreadStatus::Killed.is_terminal());
        assert!(ThreadStatus::TimedOut.is_terminal());
        assert!(ThreadStatus::Continued.is_terminal());
    }

    #[test]
    fn thread_status_serde_roundtrip() {
        for status in [
            ThreadStatus::Created,
            ThreadStatus::Running,
            ThreadStatus::Completed,
            ThreadStatus::Failed,
            ThreadStatus::Cancelled,
            ThreadStatus::Killed,
            ThreadStatus::TimedOut,
            ThreadStatus::Continued,
        ] {
            let json = serde_json::to_value(status).unwrap();
            let back: ThreadStatus = serde_json::from_value(json).unwrap();
            assert_eq!(status, back);
        }
    }

    #[test]
    fn snapshot_detached_launch_mode_validates() {
        let snap = ThreadSnapshotBuilder::new(
            "T-1",
            "T-root",
            "agent",
            "directive:test",
            "native:directive-runtime",
        )
        .launch_mode("detached")
        .created_at("2026-04-21T12:00:00Z".to_string())
        .updated_at("2026-04-21T12:00:00Z".to_string())
        .build();
        assert!(snap.validate().is_ok());
    }

    #[test]
    fn snapshot_with_result_and_error_serializes() {
        let snap = ThreadSnapshotBuilder::new(
            "T-1",
            "T-root",
            "agent",
            "directive:test",
            "native:directive-runtime",
        )
        .status(ThreadStatus::Completed)
        .result(Some(serde_json::json!({"answer": 42})))
        .created_at("2026-04-21T12:00:00Z".to_string())
        .updated_at("2026-04-21T12:05:00Z".to_string())
        .finished_at(Some("2026-04-21T12:05:00Z".to_string()))
        .build();

        let json = serde_json::to_string(&snap).unwrap();
        let deserialized: ThreadSnapshot = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized.result.unwrap()["answer"], 42);
    }

    #[test]
    fn snapshot_result_has_a_dedicated_larger_than_event_ceiling() {
        let accepted = ThreadSnapshotBuilder::new(
            "T-result",
            "T-root",
            "graph",
            "graph:test/large-result",
            "native:ryeos-graph-runtime",
        )
        .status(ThreadStatus::Completed)
        .result(Some(serde_json::json!({
            "state": "x".repeat(super::super::MAX_THREAD_EVENT_SERIALIZED_BYTES)
        })))
        .created_at("2026-04-21T12:00:00Z".to_string())
        .updated_at("2026-04-21T12:05:00Z".to_string())
        .finished_at(Some("2026-04-21T12:05:00Z".to_string()))
        .build();
        assert!(accepted.validate().is_ok());

        let rejected = ThreadSnapshotBuilder::new(
            "T-oversized",
            "T-root",
            "graph",
            "graph:test/large-result",
            "native:ryeos-graph-runtime",
        )
        .status(ThreadStatus::Completed)
        .result(Some(serde_json::json!(
            "x".repeat(MAX_THREAD_RESULT_CONTENT_BYTES)
        )))
        .created_at("2026-04-21T12:00:00Z".to_string())
        .updated_at("2026-04-21T12:05:00Z".to_string())
        .finished_at(Some("2026-04-21T12:05:00Z".to_string()))
        .build();
        assert!(
            rejected
                .validate()
                .unwrap_err()
                .to_string()
                .contains("thread result")
        );
    }

    #[test]
    fn managed_terminal_supplement_is_terminal_and_shares_the_content_ceiling() {
        let supplement = ManagedRuntimeTerminalSupplement {
            outputs: serde_json::json!({"summary": "x".repeat(256)}),
            warnings: Vec::new(),
        };
        let nonterminal = ThreadSnapshotBuilder::new(
            "T-running",
            "T-root",
            "tool",
            "tool:test/managed",
            "native:test",
        )
        .managed_runtime_terminal(Some(supplement.clone()))
        .created_at("2026-04-21T12:00:00Z".to_string())
        .updated_at("2026-04-21T12:00:00Z".to_string())
        .build();
        assert!(
            nonterminal
                .validate()
                .unwrap_err()
                .to_string()
                .contains("requires a terminal snapshot")
        );

        let oversized_combination = ThreadSnapshotBuilder::new(
            "T-terminal",
            "T-root",
            "tool",
            "tool:test/managed",
            "native:test",
        )
        .status(ThreadStatus::Completed)
        .result(Some(serde_json::json!(
            "x".repeat(MAX_THREAD_RESULT_CONTENT_BYTES - 128)
        )))
        .managed_runtime_terminal(Some(supplement))
        .created_at("2026-04-21T12:00:00Z".to_string())
        .updated_at("2026-04-21T12:05:00Z".to_string())
        .finished_at(Some("2026-04-21T12:05:00Z".to_string()))
        .build();
        assert!(oversized_combination.validate().is_err());
    }
}
