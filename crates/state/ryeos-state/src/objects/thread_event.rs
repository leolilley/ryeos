//! ThreadEvent — immutable journal fact stored in CAS.
//!
//! Events are hash-linked per-chain and per-thread for tamper detection.
//! Once written, an event is immutable.

use std::collections::BTreeMap;

use anyhow::Context;
use serde::{Deserialize, Serialize};

use super::thread_snapshot::{parse_canonical_timestamp, validate_canonical_hash};
use super::{SCHEMA_VERSION, validate_object_kind};

/// Maximum canonical JSON size of one thread event stored or emitted by the
/// daemon. This limit is enforced on the complete event object, not only its
/// payload, so every writer shares the same resource ceiling.
pub const MAX_THREAD_EVENT_SERIALIZED_BYTES: usize = 512 * 1024;
/// Exact serialized JSON ceiling for a worker observation batch before the
/// daemon wraps it in a root-chain event.  The reserved 128 KiB covers every
/// bounded root-event identity/hash field and keeps the resulting event below
/// [`MAX_THREAD_EVENT_SERIALIZED_BYTES`].
pub const MAX_STRUCTURED_OBSERVATION_BATCH_BYTES: usize = 384 * 1024;
/// Hard cumulative ceiling for worker events accepted by one hosted session
/// across all of its worker epochs. This bounds root-chain and projection
/// growth independently of the seven-day lifetime ceiling.
pub const MAX_HOSTED_SESSION_OBSERVATION_EVENTS: u64 = 1_048_576;
pub const REMOTE_CONTINUATION_AUTHORITY_SCHEMA: u32 = 4;
/// Reserved payload field naming the attachment objects an event refers to,
/// whatever its event type. The closure walker follows exactly this list.
pub const ATTACHMENT_REFS_FIELD: &str = "attachment_refs";
/// Most attachment objects one event may name.
pub const MAX_THREAD_EVENT_ATTACHMENT_REFS: usize = 64;
pub const ACCOUNTING_ALLOWANCE_TRANSFER_KIND: &str = "accounting_allowance_transfer";
pub const ACCOUNTING_ALLOWANCE_TRANSFER_SCHEMA: u32 = 2;

/// Irreversible source-ledger debit that conserves one placement's remaining
/// allowance across a writer handoff. The source ledger commits and anchors
/// this object before the source node publishes the continuation edge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountingAllowanceTransfer {
    pub kind: String,
    pub schema: u32,
    pub operation_id: String,
    pub request_digest: String,
    pub source_budget_authority_site_id: String,
    pub source_ledger_epoch: u64,
    pub source_chain_root_id: String,
    pub source_placement_thread_id: String,
    pub source_scope: super::AdmittedAccountingScope,
    pub allocation_mode: String,
    pub source_financial_high_water_before: u64,
    pub source_financial_sequence: u64,
    pub source_financial_chain_digest: String,
    pub source_charged_usd_nanos: u64,
    #[serde(deserialize_with = "super::deserialize_required_nullable")]
    pub source_execution_available_before_usd_nanos: Option<u64>,
    #[serde(deserialize_with = "super::deserialize_required_nullable")]
    pub source_directive_available_before_usd_nanos: Option<u64>,
    #[serde(deserialize_with = "super::deserialize_required_nullable")]
    pub source_execution_debit_usd_nanos: Option<u64>,
    #[serde(deserialize_with = "super::deserialize_required_nullable")]
    pub source_directive_debit_usd_nanos: Option<u64>,
    pub source_execution_state_after: String,
    #[serde(deserialize_with = "super::deserialize_required_nullable")]
    pub source_directive_state_after: Option<String>,
    pub target_scope: super::AdmittedAccountingScope,
    #[serde(deserialize_with = "super::deserialize_required_nullable")]
    pub target_cap_usd_nanos: Option<u64>,
    #[serde(deserialize_with = "super::deserialize_required_nullable")]
    pub target_directive_cap_usd_nanos: Option<u64>,
}

impl AccountingAllowanceTransfer {
    pub fn validate(&self) -> anyhow::Result<()> {
        validate_object_kind(&self.kind, ACCOUNTING_ALLOWANCE_TRANSFER_KIND)?;
        if self.schema != ACCOUNTING_ALLOWANCE_TRANSFER_SCHEMA {
            anyhow::bail!("accounting allowance transfer is not the current schema");
        }
        for (label, value) in [
            ("accounting transfer operation", self.operation_id.as_str()),
            ("accounting transfer request", self.request_digest.as_str()),
            (
                "accounting transfer financial chain",
                self.source_financial_chain_digest.as_str(),
            ),
        ] {
            validate_canonical_hash(label, value)?;
        }
        for (label, value) in [
            (
                "accounting transfer source site",
                self.source_budget_authority_site_id.as_str(),
            ),
            (
                "accounting transfer source chain",
                self.source_chain_root_id.as_str(),
            ),
            (
                "accounting transfer source placement",
                self.source_placement_thread_id.as_str(),
            ),
        ] {
            if value.is_empty()
                || value.len() > 4096
                || value.trim() != value
                || value.bytes().any(|byte| byte.is_ascii_control())
            {
                anyhow::bail!("{label} is not a bounded canonical label");
            }
        }
        if self.source_ledger_epoch == 0
            || self.source_financial_sequence
                != self
                    .source_financial_high_water_before
                    .checked_add(1)
                    .ok_or_else(|| anyhow::anyhow!("accounting transfer sequence overflow"))?
        {
            anyhow::bail!("accounting transfer carries an invalid ledger coordinate");
        }
        self.source_scope.validate()?;
        self.target_scope.validate()?;
        if self.source_scope.budget_authority_site_id != self.source_budget_authority_site_id
            || self.source_scope.ledger_epoch != self.source_ledger_epoch
            || self.target_scope.budget_authority_site_id == self.source_budget_authority_site_id
        {
            anyhow::bail!("accounting transfer scope contradicts its source and target sites");
        }
        match self.allocation_mode.as_str() {
            "exclusive_execution" => {
                if self.source_scope.directive_budget_id.is_some()
                    || self.target_scope.directive_budget_id.is_some()
                    || self.source_execution_state_after != "closed"
                    || self.source_directive_state_after.is_some()
                    || self.source_directive_available_before_usd_nanos.is_some()
                    || self.source_directive_debit_usd_nanos.is_some()
                    || self.target_directive_cap_usd_nanos.is_some()
                {
                    anyhow::bail!("exclusive accounting transfer did not close its source");
                }
                let execution_available = self
                    .source_execution_available_before_usd_nanos
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "exclusive accounting transfer source allowance is not finite"
                        )
                    })?;
                if self.source_execution_debit_usd_nanos != Some(execution_available) {
                    anyhow::bail!(
                        "exclusive accounting transfer did not move the complete source remainder"
                    );
                }
            }
            "directive_slice" => {
                if self.source_scope.directive_budget_id.is_none()
                    || self.target_scope.directive_budget_id.is_none()
                    || self.source_execution_state_after != "active"
                    || self.source_directive_state_after.as_deref() != Some("closed")
                    || self.target_cap_usd_nanos != self.target_directive_cap_usd_nanos
                    || self.source_execution_debit_usd_nanos
                        != self.source_directive_debit_usd_nanos
                {
                    anyhow::bail!("directive-slice accounting transfer is not conserved");
                }
                let directive_available = self
                    .source_directive_available_before_usd_nanos
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "directive accounting transfer source allowance is not finite"
                        )
                    })?;
                let expected_debit = self
                    .source_execution_available_before_usd_nanos
                    .map_or(directive_available, |execution| {
                        execution.min(directive_available)
                    });
                if self.source_execution_debit_usd_nanos != Some(expected_debit) {
                    anyhow::bail!(
                        "directive accounting transfer did not move the exact finite slice"
                    );
                }
            }
            _ => anyhow::bail!("accounting transfer has an unknown allocation mode"),
        }
        if self.source_scope.directive_budget_id.is_some()
            != self.source_directive_state_after.is_some()
            || self.source_scope.directive_budget_id.is_some()
                != self.target_scope.directive_budget_id.is_some()
        {
            anyhow::bail!("accounting transfer directive scope is incomplete");
        }
        if self.source_execution_debit_usd_nanos != self.target_cap_usd_nanos
            || self.source_directive_debit_usd_nanos != self.target_directive_cap_usd_nanos
        {
            anyhow::bail!("accounting transfer target caps differ from source debits");
        }
        let execution_debit = self
            .source_execution_debit_usd_nanos
            .ok_or_else(|| anyhow::anyhow!("accounting transfer execution debit is not finite"))?;
        if self
            .source_execution_available_before_usd_nanos
            .is_some_and(|execution_available| execution_debit > execution_available)
        {
            anyhow::bail!("accounting transfer execution debit exceeds source availability");
        }
        if self.allocation_mode == "directive_slice" {
            let directive_available = self
                .source_directive_available_before_usd_nanos
                .ok_or_else(|| {
                    anyhow::anyhow!("accounting transfer source directive allowance is not finite")
                })?;
            let directive_debit = self.source_directive_debit_usd_nanos.ok_or_else(|| {
                anyhow::anyhow!("accounting transfer directive debit is not finite")
            })?;
            if directive_debit > directive_available {
                anyhow::bail!("accounting transfer directive debit exceeds source availability");
            }
        }
        Ok(())
    }

    pub fn content_hash(&self) -> anyhow::Result<String> {
        self.validate()?;
        super::canonical_value_digest(&serde_json::to_value(self)?)
    }
}

/// Typed authority retained on a cross-site `thread_continued` edge.
///
/// These are explicit object edges, not hashes scraped from opaque
/// attestation evidence. They therefore drive transfer completeness,
/// verification, reachability, and GC through the ordinary event braid.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteContinuationAuthority {
    pub schema: u32,
    pub operation_id: String,
    pub preflight_id: String,
    pub preflight_attestation_hash: String,
    pub follow_delivery_reservation_attestation_hash: Option<String>,
    pub source_chain_head_hash: String,
    pub source_last_event_hash: String,
    pub checkpoint_manifest_hash: String,
    pub target_placement_attestation_hash: String,
    pub chain_writer_grant_hash: String,
    pub target_launch_capsule_hash: String,
    pub target_runtime_seed_hash: String,
    #[serde(deserialize_with = "super::deserialize_required_nullable")]
    pub source_accounting_transfer_hash: Option<String>,
    pub source_site_id: String,
    pub target_site_id: String,
    pub target_node_signer_fingerprint: String,
    pub successor_thread_id: String,
}

impl RemoteContinuationAuthority {
    pub fn validate(&self) -> anyhow::Result<()> {
        if self.schema != REMOTE_CONTINUATION_AUTHORITY_SCHEMA {
            anyhow::bail!("remote continuation authority is not the current schema");
        }
        for (label, value) in [
            ("remote continuation operation", self.operation_id.as_str()),
            ("remote continuation preflight", self.preflight_id.as_str()),
            (
                "remote continuation preflight attestation",
                self.preflight_attestation_hash.as_str(),
            ),
            (
                "remote continuation source head",
                self.source_chain_head_hash.as_str(),
            ),
            (
                "remote continuation source event",
                self.source_last_event_hash.as_str(),
            ),
            (
                "remote continuation checkpoint",
                self.checkpoint_manifest_hash.as_str(),
            ),
            (
                "remote continuation placement attestation",
                self.target_placement_attestation_hash.as_str(),
            ),
            (
                "remote continuation writer grant",
                self.chain_writer_grant_hash.as_str(),
            ),
            (
                "remote continuation launch capsule",
                self.target_launch_capsule_hash.as_str(),
            ),
            (
                "remote continuation runtime seed",
                self.target_runtime_seed_hash.as_str(),
            ),
        ] {
            validate_canonical_hash(label, value)?;
        }
        if let Some(value) = &self.follow_delivery_reservation_attestation_hash {
            validate_canonical_hash("remote follow delivery reservation", value)?;
        }
        if let Some(value) = &self.source_accounting_transfer_hash {
            validate_canonical_hash("remote accounting allowance transfer", value)?;
        }
        for (label, value) in [
            (
                "remote continuation source site",
                self.source_site_id.as_str(),
            ),
            (
                "remote continuation target site",
                self.target_site_id.as_str(),
            ),
            (
                "remote continuation successor",
                self.successor_thread_id.as_str(),
            ),
        ] {
            if value.is_empty()
                || value.len() > 4096
                || value.trim() != value
                || value.bytes().any(|byte| byte.is_ascii_control())
            {
                anyhow::bail!("{label} is not a bounded canonical label");
            }
        }
        if self.source_site_id == self.target_site_id {
            anyhow::bail!("remote continuation must change current site");
        }
        if let Err(error) = lillux::crypto::Fingerprint::parse(&self.target_node_signer_fingerprint)
        {
            anyhow::bail!("remote continuation target signer is not canonical: {error}");
        }
        Ok(())
    }
}

/// Event durability classes.
///
/// | Class      | CAS stored | Projection indexed | Survives crash | Use case                    |
/// |------------|------------|--------------------| ---------------|-----------------------------|
/// | `Durable`  | Yes        | Yes                | Yes            | State changes, artifacts    |
/// | `Journal`  | Yes        | No                 | Yes            | Audit trail, tool calls     |
/// | `Ephemeral`| No         | No                 | No             | Token deltas, streaming logs|
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase", deny_unknown_fields)]
pub enum EventDurability {
    Durable,
    Journal,
    Ephemeral,
}

impl std::fmt::Display for EventDurability {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Durable => write!(f, "durable"),
            Self::Journal => write!(f, "journal"),
            Self::Ephemeral => write!(f, "ephemeral"),
        }
    }
}

impl EventDurability {
    /// Whether this durability class should be stored in CAS.
    pub fn is_cas_stored(&self) -> bool {
        matches!(self, Self::Durable | Self::Journal)
    }

    /// Whether this durability class should be indexed in the projection.
    pub fn is_projection_indexed(&self) -> bool {
        matches!(self, Self::Durable)
    }
}

/// An immutable event in the execution chain.
///
/// Matches the JSON schema from ARCHITECTURE.md §3:
/// ```json
/// {
///   "schema": 1,
///   "kind": "thread_event",
///   "chain_root_id": "T-root",
///   "chain_seq": 7,
///   "thread_id": "T-child",
///   "thread_seq": 2,
///   "event_type": "artifact_published",
///   "durability": "durable",
///   "ts": "2026-04-21T12:34:56Z",
///   "prev_chain_event_hash": "<hash-or-null>",
///   "prev_thread_event_hash": "<hash-or-null>",
///   "payload": { ... }
/// }
/// ```
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreadEvent {
    pub schema: u32,
    pub kind: String,
    pub chain_root_id: String,
    pub chain_seq: u64,
    pub thread_id: String,
    pub thread_seq: u64,
    pub event_type: String,
    pub durability: EventDurability,
    pub ts: String,
    /// Hash of the previous event in this chain (null for the first event).
    pub prev_chain_event_hash: Option<String>,
    /// Hash of the previous event for this thread (null for the first event in this thread).
    pub prev_thread_event_hash: Option<String>,
    /// Arbitrary event payload as a JSON object.
    pub payload: serde_json::Value,
}

/// The attachment object hashes a payload names through its reserved
/// `attachment_refs` field: absent means none; present it must be an array of
/// at most [`MAX_THREAD_EVENT_ATTACHMENT_REFS`] distinct canonical hashes.
pub fn payload_attachment_refs(payload: &serde_json::Value) -> anyhow::Result<Vec<&str>> {
    let Some(field) = payload.get(ATTACHMENT_REFS_FIELD) else {
        return Ok(Vec::new());
    };
    let list = field
        .as_array()
        .with_context(|| format!("payload {ATTACHMENT_REFS_FIELD} must be an array"))?;
    if list.len() > MAX_THREAD_EVENT_ATTACHMENT_REFS {
        anyhow::bail!(
            "payload {ATTACHMENT_REFS_FIELD} names {} attachments (max {MAX_THREAD_EVENT_ATTACHMENT_REFS})",
            list.len()
        );
    }
    let mut hashes = Vec::with_capacity(list.len());
    for entry in list {
        let hash = entry
            .as_str()
            .with_context(|| format!("payload {ATTACHMENT_REFS_FIELD} entries must be strings"))?;
        validate_canonical_hash("payload attachment_refs entry", hash)?;
        if hashes.contains(&hash) {
            anyhow::bail!("payload {ATTACHMENT_REFS_FIELD} names {hash} twice");
        }
        hashes.push(hash);
    }
    Ok(hashes)
}

impl ThreadEvent {
    /// Validate this event's invariants.
    pub fn validate(&self) -> anyhow::Result<()> {
        validate_object_kind(&self.kind, "thread_event")?;
        if self.schema != SCHEMA_VERSION {
            anyhow::bail!("unexpected schema version: {}", self.schema);
        }
        if self.chain_root_id.is_empty() {
            anyhow::bail!("chain_root_id must not be empty");
        }
        if self.thread_id.is_empty() {
            anyhow::bail!("thread_id must not be empty");
        }
        if self.event_type.is_empty() {
            anyhow::bail!("event_type must not be empty");
        }
        parse_canonical_timestamp(&self.ts)
            .map_err(|error| anyhow::anyhow!("invalid thread event ts: {error:#}"))?;
        if let Some(hash) = &self.prev_chain_event_hash {
            validate_canonical_hash("prev_chain_event_hash", hash)?;
        }
        if let Some(hash) = &self.prev_thread_event_hash {
            validate_canonical_hash("prev_thread_event_hash", hash)?;
        }
        if self.event_type == "thread_continued"
            && let Some(remote) = self.payload.get("remote_adoption")
        {
            let remote: RemoteContinuationAuthority = serde_json::from_value(remote.clone())
                .context("decode remote continuation authority")?;
            remote.validate()?;
            if self
                .payload
                .get("successor_thread_id")
                .and_then(|value| value.as_str())
                != Some(remote.successor_thread_id.as_str())
            {
                anyhow::bail!("remote continuation successor contradicts its event edge");
            }
            if self.prev_thread_event_hash.as_deref()
                != Some(remote.source_last_event_hash.as_str())
            {
                anyhow::bail!("remote continuation source event is not its thread predecessor");
            }
        }
        payload_attachment_refs(&self.payload)?;
        let serialized_bytes = lillux::canonical_json(&self.to_value())
            .context("failed to canonicalize thread event")?
            .len();
        if serialized_bytes > MAX_THREAD_EVENT_SERIALIZED_BYTES {
            anyhow::bail!(
                "thread event is {} serialized bytes (max {})",
                serialized_bytes,
                MAX_THREAD_EVENT_SERIALIZED_BYTES
            );
        }
        Ok(())
    }

    /// Convert to a `serde_json::Value` for CAS storage.
    pub fn to_value(&self) -> serde_json::Value {
        serde_json::to_value(self).expect("ThreadEvent serialization cannot fail")
    }
}

/// Builder for constructing new [`ThreadEvent`] instances.
pub struct NewEvent {
    chain_root_id: String,
    chain_seq: u64,
    thread_id: String,
    thread_seq: u64,
    event_type: String,
    durability: EventDurability,
    prev_chain_event_hash: Option<String>,
    prev_thread_event_hash: Option<String>,
    payload: serde_json::Value,
}

impl NewEvent {
    /// Create a new event builder for a durable event.
    pub fn new(
        chain_root_id: impl Into<String>,
        thread_id: impl Into<String>,
        event_type: impl Into<String>,
    ) -> Self {
        Self {
            chain_root_id: chain_root_id.into(),
            chain_seq: 0,
            thread_id: thread_id.into(),
            thread_seq: 0,
            event_type: event_type.into(),
            durability: EventDurability::Durable,
            prev_chain_event_hash: None,
            prev_thread_event_hash: None,
            payload: serde_json::Value::Object(Default::default()),
        }
    }

    pub fn chain_seq(mut self, seq: u64) -> Self {
        self.chain_seq = seq;
        self
    }

    pub fn thread_seq(mut self, seq: u64) -> Self {
        self.thread_seq = seq;
        self
    }

    pub fn durability(mut self, durability: EventDurability) -> Self {
        self.durability = durability;
        self
    }

    pub fn prev_chain_event_hash(mut self, hash: Option<String>) -> Self {
        self.prev_chain_event_hash = hash;
        self
    }

    pub fn prev_thread_event_hash(mut self, hash: Option<String>) -> Self {
        self.prev_thread_event_hash = hash;
        self
    }

    pub fn payload(mut self, payload: serde_json::Value) -> Self {
        self.payload = payload;
        self
    }

    /// Build the [`ThreadEvent`], setting `ts` to the current UTC time.
    pub fn build(self) -> ThreadEvent {
        ThreadEvent {
            schema: SCHEMA_VERSION,
            kind: "thread_event".to_string(),
            chain_root_id: self.chain_root_id,
            chain_seq: self.chain_seq,
            thread_id: self.thread_id,
            thread_seq: self.thread_seq,
            event_type: self.event_type,
            durability: self.durability,
            ts: lillux::time::iso8601_now(),
            prev_chain_event_hash: self.prev_chain_event_hash,
            prev_thread_event_hash: self.prev_thread_event_hash,
            payload: self.payload,
        }
    }

    /// Build the [`ThreadEvent`] with an explicit timestamp (for testing / replay).
    pub fn build_with_ts(self, ts: String) -> ThreadEvent {
        ThreadEvent {
            schema: SCHEMA_VERSION,
            kind: "thread_event".to_string(),
            chain_root_id: self.chain_root_id,
            chain_seq: self.chain_seq,
            thread_id: self.thread_id,
            thread_seq: self.thread_seq,
            event_type: self.event_type,
            durability: self.durability,
            ts,
            prev_chain_event_hash: self.prev_chain_event_hash,
            prev_thread_event_hash: self.prev_thread_event_hash,
            payload: self.payload,
        }
    }
}

/// Compute the CAS content hash of a [`ThreadEvent`] using canonical JSON.
pub fn hash_event(event: &ThreadEvent) -> Result<String, lillux::CanonicalJsonError> {
    let value = event.to_value();
    let canonical = lillux::canonical_json(&value)?;
    Ok(lillux::sha256_hex(canonical.as_bytes()))
}

/// Compute the CAS content hash of a [`serde_json::Value`] as a deterministic map.
///
/// `serde_json::Value::Object` uses `BTreeMap` under the hood since serde_json 1.0.85+,
/// but this helper guarantees deterministic ordering by sorting keys explicitly.
pub fn sorted_object_value(value: &serde_json::Value) -> serde_json::Value {
    match value {
        serde_json::Value::Object(map) => {
            let sorted: BTreeMap<String, serde_json::Value> = map
                .iter()
                .map(|(k, v)| (k.clone(), sorted_object_value(v)))
                .collect();
            serde_json::Value::Object(sorted.into_iter().collect())
        }
        serde_json::Value::Array(arr) => {
            serde_json::Value::Array(arr.iter().map(sorted_object_value).collect())
        }
        other => other.clone(),
    }
}

#[cfg(test)]
mod remote_continuation_tests {
    use super::*;

    #[test]
    fn uppercase_target_signer_fingerprint_is_refused() {
        let mut remote = authority();
        remote.target_node_signer_fingerprint = "AB".repeat(32);
        let error = remote.validate().unwrap_err().to_string();
        assert!(
            error.contains("remote continuation target signer is not canonical"),
            "{error}"
        );
        assert!(error.contains("64 lowercase hex"), "{error}");
    }

    fn authority() -> RemoteContinuationAuthority {
        RemoteContinuationAuthority {
            schema: REMOTE_CONTINUATION_AUTHORITY_SCHEMA,
            operation_id: "1".repeat(64),
            preflight_id: "a".repeat(64),
            preflight_attestation_hash: "b".repeat(64),
            follow_delivery_reservation_attestation_hash: Some("c".repeat(64)),
            source_chain_head_hash: "2".repeat(64),
            source_last_event_hash: "3".repeat(64),
            checkpoint_manifest_hash: "4".repeat(64),
            target_placement_attestation_hash: "5".repeat(64),
            chain_writer_grant_hash: "6".repeat(64),
            target_launch_capsule_hash: "7".repeat(64),
            target_runtime_seed_hash: "9".repeat(64),
            source_accounting_transfer_hash: None,
            source_site_id: "site:a".into(),
            target_site_id: "site:b".into(),
            target_node_signer_fingerprint: "8".repeat(64),
            successor_thread_id: "T-target".into(),
        }
    }

    #[test]
    fn remote_edge_is_bound_to_its_actual_thread_predecessor_and_successor() {
        let remote = authority();
        let mut event = NewEvent::new("T-root", "T-source", "thread_continued")
            .prev_thread_event_hash(Some(remote.source_last_event_hash.clone()))
            .payload(serde_json::json!({
                "successor_thread_id":"T-target",
                "reason":"remote_adoption",
                "remote_adoption":remote,
            }))
            .build();
        event.validate().unwrap();
        event.payload["successor_thread_id"] = serde_json::json!("T-other");
        assert!(event.validate().is_err());
    }

    #[test]
    fn remote_continuation_requires_explicit_nullable_accounting_transfer() {
        let mut value = serde_json::to_value(authority()).unwrap();
        value
            .as_object_mut()
            .unwrap()
            .remove("source_accounting_transfer_hash");
        let error = serde_json::from_value::<RemoteContinuationAuthority>(value).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("source_accounting_transfer_hash"),
            "unexpected error: {error}"
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn event_builder_defaults() {
        let event = NewEvent::new("chain-1", "thread-1", "test_event").build();
        assert_eq!(event.schema, SCHEMA_VERSION);
        assert_eq!(event.kind, "thread_event");
        assert_eq!(event.chain_root_id, "chain-1");
        assert_eq!(event.thread_id, "thread-1");
        assert_eq!(event.event_type, "test_event");
        assert_eq!(event.durability, EventDurability::Durable);
        assert_eq!(event.chain_seq, 0);
        assert_eq!(event.thread_seq, 0);
        assert!(event.prev_chain_event_hash.is_none());
        assert!(event.prev_thread_event_hash.is_none());
        assert!(!event.ts.is_empty());
    }

    #[test]
    fn event_builder_fluent() {
        let event = NewEvent::new("chain-1", "thread-1", "tool_call")
            .chain_seq(5)
            .thread_seq(3)
            .durability(EventDurability::Journal)
            .prev_chain_event_hash(Some("a".repeat(64)))
            .prev_thread_event_hash(Some("b".repeat(64)))
            .payload(serde_json::json!({"tool": "bash", "cmd": "ls"}))
            .build_with_ts("2026-04-21T12:34:56Z".to_string());

        assert_eq!(event.chain_seq, 5);
        assert_eq!(event.thread_seq, 3);
        assert_eq!(event.durability, EventDurability::Journal);
        assert_eq!(event.prev_chain_event_hash, Some("a".repeat(64)));
        assert_eq!(event.prev_thread_event_hash, Some("b".repeat(64)));
        assert_eq!(event.payload["tool"], "bash");
        assert_eq!(event.ts, "2026-04-21T12:34:56Z");
    }

    #[test]
    fn event_validation_passes() {
        let event = NewEvent::new("chain-1", "thread-1", "test")
            .build_with_ts("2026-04-21T12:34:56Z".to_string());
        assert!(event.validate().is_ok());
    }

    #[test]
    fn event_validation_rejects_bad_kind() {
        let mut event = NewEvent::new("chain-1", "thread-1", "test")
            .build_with_ts("2026-04-21T12:34:56Z".to_string());
        event.kind = "wrong_kind".to_string();
        assert!(event.validate().is_err());
    }

    #[test]
    fn event_validation_rejects_bad_schema() {
        let mut event = NewEvent::new("chain-1", "thread-1", "test")
            .build_with_ts("2026-04-21T12:34:56Z".to_string());
        event.schema = 99;
        assert!(event.validate().is_err());
    }

    #[test]
    fn event_validation_rejects_empty_chain_root_id() {
        let mut event = NewEvent::new("chain-1", "thread-1", "test")
            .build_with_ts("2026-04-21T12:34:56Z".to_string());
        event.chain_root_id = String::new();
        assert!(event.validate().is_err());
    }

    #[test]
    fn event_validation_rejects_empty_thread_id() {
        let mut event = NewEvent::new("chain-1", "thread-1", "test")
            .build_with_ts("2026-04-21T12:34:56Z".to_string());
        event.thread_id = String::new();
        assert!(event.validate().is_err());
    }

    #[test]
    fn event_validation_rejects_empty_event_type() {
        let mut event = NewEvent::new("chain-1", "thread-1", "test")
            .build_with_ts("2026-04-21T12:34:56Z".to_string());
        event.event_type = String::new();
        assert!(event.validate().is_err());
    }

    #[test]
    fn event_validation_rejects_invalid_prev_hash() {
        let event = NewEvent::new("chain-1", "thread-1", "test")
            .prev_chain_event_hash(Some("not-a-valid-hash".to_string()))
            .build_with_ts("2026-04-21T12:34:56Z".to_string());
        assert!(event.validate().is_err());
    }

    #[test]
    fn event_validation_rejects_noncanonical_timestamp_and_uppercase_link() {
        let fractional = NewEvent::new("chain-1", "thread-1", "test")
            .build_with_ts("2026-04-21T12:34:56.000Z".to_string());
        assert!(fractional.validate().is_err());

        let uppercase = NewEvent::new("chain-1", "thread-1", "test")
            .prev_thread_event_hash(Some("AA".repeat(32)))
            .build_with_ts("2026-04-21T12:34:56Z".to_string());
        assert!(uppercase.validate().is_err());
    }

    #[test]
    fn event_serialization_roundtrip() {
        let event = NewEvent::new("chain-1", "thread-1", "tool_call")
            .chain_seq(7)
            .thread_seq(2)
            .durability(EventDurability::Durable)
            .payload(serde_json::json!({"key": "value"}))
            .build_with_ts("2026-04-21T12:34:56Z".to_string());

        let json = serde_json::to_value(&event).unwrap();
        let deserialized: ThreadEvent = serde_json::from_value(json).unwrap();
        assert_eq!(event.chain_root_id, deserialized.chain_root_id);
        assert_eq!(event.chain_seq, deserialized.chain_seq);
        assert_eq!(event.thread_id, deserialized.thread_id);
        assert_eq!(event.thread_seq, deserialized.thread_seq);
        assert_eq!(event.event_type, deserialized.event_type);
        assert_eq!(event.durability, deserialized.durability);
        assert_eq!(event.ts, deserialized.ts);
        assert_eq!(event.payload, deserialized.payload);
    }

    #[test]
    fn event_canonical_json_determinism() {
        let event = NewEvent::new("chain-1", "thread-1", "test")
            .chain_seq(1)
            .thread_seq(1)
            .payload(serde_json::json!({"z": 1, "a": 2, "m": 3}))
            .build_with_ts("2026-04-21T12:34:56Z".to_string());

        let hash1 = hash_event(&event).unwrap();
        let hash2 = hash_event(&event).unwrap();
        assert_eq!(hash1, hash2, "canonical JSON must be deterministic");
        assert!(lillux::valid_hash(&hash1), "hash must be 64 hex chars");
    }

    #[test]
    fn event_different_payloads_produce_different_hashes() {
        let event_a = NewEvent::new("chain-1", "thread-1", "test")
            .chain_seq(1)
            .thread_seq(1)
            .payload(serde_json::json!({"key": "value_a"}))
            .build_with_ts("2026-04-21T12:34:56Z".to_string());

        let event_b = NewEvent::new("chain-1", "thread-1", "test")
            .chain_seq(1)
            .thread_seq(1)
            .payload(serde_json::json!({"key": "value_b"}))
            .build_with_ts("2026-04-21T12:34:56Z".to_string());

        assert_ne!(hash_event(&event_a).unwrap(), hash_event(&event_b).unwrap());
    }

    #[test]
    fn durability_cas_stored() {
        assert!(EventDurability::Durable.is_cas_stored());
        assert!(EventDurability::Journal.is_cas_stored());
        assert!(!EventDurability::Ephemeral.is_cas_stored());
    }

    #[test]
    fn durability_projection_indexed() {
        assert!(EventDurability::Durable.is_projection_indexed());
        assert!(!EventDurability::Journal.is_projection_indexed());
        assert!(!EventDurability::Ephemeral.is_projection_indexed());
    }

    #[test]
    fn durability_serde_roundtrip() {
        for d in [
            EventDurability::Durable,
            EventDurability::Journal,
            EventDurability::Ephemeral,
        ] {
            let json = serde_json::to_value(d).unwrap();
            let back: EventDurability = serde_json::from_value(json).unwrap();
            assert_eq!(d, back);
        }
    }

    #[test]
    fn to_value_returns_valid_json() {
        let event = NewEvent::new("chain-1", "thread-1", "test")
            .build_with_ts("2026-04-21T12:34:56Z".to_string());
        let value = event.to_value();
        assert!(value.is_object());
        assert_eq!(value["schema"], SCHEMA_VERSION);
        assert_eq!(value["kind"], "thread_event");
    }

    fn exclusive_accounting_transfer() -> AccountingAllowanceTransfer {
        AccountingAllowanceTransfer {
            kind: ACCOUNTING_ALLOWANCE_TRANSFER_KIND.to_owned(),
            schema: ACCOUNTING_ALLOWANCE_TRANSFER_SCHEMA,
            operation_id: "1".repeat(64),
            request_digest: "2".repeat(64),
            source_budget_authority_site_id: "site:source".into(),
            source_ledger_epoch: 1,
            source_chain_root_id: "T-root".into(),
            source_placement_thread_id: "T-source".into(),
            source_scope: crate::objects::AdmittedAccountingScope {
                budget_authority_site_id: "site:source".into(),
                ledger_epoch: 1,
                execution_budget_id: "budget:source".into(),
                directive_budget_id: None,
            },
            allocation_mode: "exclusive_execution".into(),
            source_financial_high_water_before: 3,
            source_financial_sequence: 4,
            source_financial_chain_digest: "3".repeat(64),
            source_charged_usd_nanos: 7,
            source_execution_available_before_usd_nanos: Some(100),
            source_directive_available_before_usd_nanos: None,
            source_execution_debit_usd_nanos: Some(100),
            source_directive_debit_usd_nanos: None,
            source_execution_state_after: "closed".into(),
            source_directive_state_after: None,
            target_scope: crate::objects::AdmittedAccountingScope {
                budget_authority_site_id: "site:target".into(),
                ledger_epoch: 2,
                execution_budget_id: "budget:target".into(),
                directive_budget_id: None,
            },
            target_cap_usd_nanos: Some(100),
            target_directive_cap_usd_nanos: None,
        }
    }

    #[test]
    fn accounting_transfer_rejects_unbounded_inflated_and_mode_crossed_authority() {
        let transfer = exclusive_accounting_transfer();
        transfer.validate().unwrap();

        let mut unbounded = transfer.clone();
        unbounded.source_execution_available_before_usd_nanos = None;
        unbounded.source_execution_debit_usd_nanos = None;
        unbounded.target_cap_usd_nanos = None;
        assert!(unbounded.validate().is_err());

        let mut inflated = transfer.clone();
        inflated.source_execution_debit_usd_nanos = Some(101);
        inflated.target_cap_usd_nanos = Some(101);
        assert!(inflated.validate().is_err());

        let mut shrunken = transfer.clone();
        shrunken.source_execution_debit_usd_nanos = Some(80);
        shrunken.target_cap_usd_nanos = Some(80);
        assert!(shrunken.validate().is_err());

        let mut crossed = transfer;
        crossed.source_scope.directive_budget_id = Some("directive:source".into());
        crossed.target_scope.directive_budget_id = Some("directive:target".into());
        crossed.source_directive_state_after = Some("closed".into());
        crossed.source_directive_available_before_usd_nanos = Some(50);
        crossed.source_directive_debit_usd_nanos = Some(50);
        crossed.target_directive_cap_usd_nanos = Some(50);
        assert!(crossed.validate().is_err());
    }

    #[test]
    fn accounting_transfer_requires_every_nullable_current_wire_field() {
        for field in [
            "source_execution_available_before_usd_nanos",
            "source_directive_available_before_usd_nanos",
            "source_execution_debit_usd_nanos",
            "source_directive_debit_usd_nanos",
            "source_directive_state_after",
            "target_cap_usd_nanos",
            "target_directive_cap_usd_nanos",
        ] {
            let mut value = serde_json::to_value(exclusive_accounting_transfer()).unwrap();
            value.as_object_mut().unwrap().remove(field);
            let error = serde_json::from_value::<AccountingAllowanceTransfer>(value).unwrap_err();
            assert!(
                error.to_string().contains(field),
                "missing {field} produced unexpected error: {error}"
            );
        }
    }
}
